import asyncio
import os
import re
import html
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from urllib.parse import urlparse, urljoin, quote

from fastapi import FastAPI, Depends, HTTPException, Query, Header, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse, Response, HTMLResponse, JSONResponse
from starlette.middleware.gzip import GZipMiddleware, DEFAULT_EXCLUDED_CONTENT_TYPES
from sqlalchemy import select, func, or_, and_, delete, cast, String
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings, get_legacy_ssl_context
from backend.database import (
    get_db,
    init_db,
    CameraFeedModel,
    CameraPreviewModel,
    get_stored_preview,
    upsert_stored_preview,
    upsert_stored_previews_batch,
    get_stored_preview_endpoints,
    get_stored_preview_endpoints_for_ips,
    delete_stored_previews_for_endpoints,
)
from backend.models import (
    CameraFeedResponse, CameraFeedCreate, CameraFeedUpdate, BatchDeleteRequest,
    FilterQuery, FacetSummary, FacetItem,
    StreamStartRequest, StreamResponse, ResolveRtspRequest, ResolveRtspResponse,
    RetryCredentialsRequest, RetryCredentialsResponse, FeedAvailabilityUpdate,
    ShodanSearchQuery, ShodanKeyRequest,
    EducationArticle,
    TorConfigRequest, TorStatusResponse
)
from backend.security import (
    SecurityWAFMiddleware,
    generate_csrf_token,
    verify_csrf_token,
    verify_admin_token_constant_time,
    rate_limiter,
    get_client_ip,
    get_effective_host,
    is_https_request,
    validate_safe_identifier,
    escape_sql_like,
    sanitize_text_field,
    validate_camera_ip,
    validate_camera_url,
    is_https_camera_port,
    is_web_camera_port,
    inspect_stream_chunk_safety,
    extract_stream_sources_from_html,
)
from backend.services.mediamtx_service import mediamtx_service
from backend.services.shodan_service import shodan_service
from backend.services.education_service import get_education_articles, get_checklist_items
from backend.services.rtsp_resolver import rtsp_resolver
from backend.services.tor_service import tor_service, TorSocksConnectError
from backend.services.visual_classifier import (
    VISUAL_CONTEXT_LABELS,
    get_visual_context_label,
    get_visual_context_catalog,
    visual_classifier,
)

# Configure logging (keep third-party libraries at INFO/WARNING so aiosqlite/asyncio don't spam)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
if settings.STREAM_DEBUG:
    logging.getLogger("worldcams").setLevel(logging.DEBUG)
else:
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("worldcams.main")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: initialize database and start MediaMTX
    logger.info("Initializing database...")
    await init_db()

    logger.info("Starting MediaMTX streaming bridge...")
    await mediamtx_service.start()

    yield

    # Shutdown: clean up background processes
    logger.info("Shutting down Tor bridges & MediaMTX...")
    await tor_service.shutdown()
    await shodan_service.aclose()
    await mediamtx_service.aclose()
    mediamtx_service.stop()

app = FastAPI(
    title="WorldCams - Exposed Camera Intelligence & Awareness",
    description="OSINT and Security Awareness Platform for Indexing Exposed RTSP Camera Feeds via Shodan and MediaMTX",
    version="1.0.0",
    lifespan=lifespan
)

# CORS middleware (restricted to same-origin / local deployment; cross-site credentials disabled)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        f"http://localhost:{settings.APP_PORT}",
        f"http://127.0.0.1:{settings.APP_PORT}",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-Admin-Token", "X-CSRF-Token", "X-Requested-With"],
)

# WAF, Anti-Bot, Path Traversal, SQLi/XSS & CSRF Protection Middleware
app.add_middleware(SecurityWAFMiddleware)

# Compress JSON / static text responses (skipping live MJPEG & binary media)
app.add_middleware(
    GZipMiddleware,
    minimum_size=1024,
    compresslevel=5,
    exclude_content_types=(*DEFAULT_EXCLUDED_CONTENT_TYPES, "multipart/x-mixed-replace"),
)

@app.middleware("http")
async def add_no_cache_headers(request, call_next):
    response = await call_next(request)
    if request.url.path.endswith((".js", ".css", ".html", "/")) or request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response


@app.get("/api/security/csrf")
async def get_csrf_token_endpoint(request: Request):
    """Issue a signed CSRF token and report active security isolation status."""
    existing = request.cookies.get("worldcams_csrf")
    token = existing if (existing and verify_csrf_token(existing)) else generate_csrf_token()
    resp = JSONResponse({
        "csrf_token": token,
        "portal_isolation": "strict_no_exec",
        "waf_protection": "enabled"
    })
    resp.set_cookie(
        key="worldcams_csrf",
        value=token,
        httponly=False,
        samesite="lax",
        secure=is_https_request(request),
        path="/"
    )
    return resp


# ==========================================
# Camera Feeds Endpoints
# ==========================================

def _build_feed_conditions(
    country: Optional[str] = None,
    org: Optional[str] = None,
    port: Optional[int] = None,
    product: Optional[str] = None,
    risk_level: Optional[str] = None,
    auth_status: Optional[str] = None,
    is_favorite: Optional[bool] = None,
    visual_context: Optional[str] = None,
    search: Optional[str] = None,
    exclude_dim: Optional[str] = None,
) -> List[Any]:
    """Build SQLAlchemy WHERE conditions for chained filtering (and self-excluded facet counts)."""
    conditions: List[Any] = []

    if country and exclude_dim != "country":
        safe_country = validate_safe_identifier(country, "country").upper()
        conditions.append(CameraFeedModel.country_code == safe_country)
    if org and exclude_dim != "org":
        escape_sql_like(org, max_len=120)
        org_exact = org.strip()[:120]
        if org_exact.lower() == "unknown":
            conditions.append(
                or_(
                    CameraFeedModel.org.is_(None),
                    CameraFeedModel.org == "",
                    CameraFeedModel.org == org_exact,
                )
            )
        else:
            conditions.append(CameraFeedModel.org == org_exact)
    if port and exclude_dim != "port":
        conditions.append(CameraFeedModel.port == port)
    if product and exclude_dim != "product":
        escape_sql_like(product, max_len=120)
        prod_exact = product.strip()[:120]
        if prod_exact.lower() == "generic rtsp":
            conditions.append(
                or_(
                    CameraFeedModel.product.is_(None),
                    CameraFeedModel.product == "",
                    CameraFeedModel.product == prod_exact,
                )
            )
        else:
            conditions.append(CameraFeedModel.product == prod_exact)
    if risk_level and exclude_dim != "risk_level":
        safe_risk = validate_safe_identifier(risk_level, "risk_level").lower()
        conditions.append(CameraFeedModel.risk_level == safe_risk)
    if auth_status and exclude_dim != "auth_status":
        safe_auth = validate_safe_identifier(auth_status, "auth_status").lower()
        conditions.append(CameraFeedModel.auth_status == safe_auth)
    if is_favorite is not None and exclude_dim != "is_favorite":
        conditions.append(CameraFeedModel.is_favorite == is_favorite)
    if visual_context and exclude_dim != "visual_context":
        safe_ctx = validate_safe_identifier(visual_context, "visual_context").lower()
        if safe_ctx == "unclassified":
            conditions.append(CameraFeedModel.visual_context.is_(None))
        else:
            conditions.append(CameraFeedModel.visual_context == safe_ctx)

    if search and exclude_dim != "search":
        # Validate full query first to preserve multi-word SQLi/XSS WAF detection
        escape_sql_like(search, max_len=120)
        tokens = [t for t in search.strip()[:120].split() if t][:6]
        for tok in tokens:
            safe_tok = escape_sql_like(tok, max_len=120)
            tok_lower = tok.lower()

            # Match human-readable visual context labels (e.g. "home" -> residential_interior)
            matched_ctx_slugs = []
            for slug, label in VISUAL_CONTEXT_LABELS.items():
                label_words = re.split(r"[^a-z0-9]+", label.lower())
                slug_words = slug.lower().split("_")
                if len(tok_lower) <= 2:
                    if tok_lower in label_words or tok_lower in slug_words:
                        matched_ctx_slugs.append(slug)
                else:
                    if tok_lower in label.lower() or tok_lower in slug.lower():
                        matched_ctx_slugs.append(slug)

            # 2-letter alphabetic tokens (e.g. "IT", "US", "DE", "ir", "ui", "VB"):
            # match exact country code / product / org / context keyword instead of banner substrings
            if len(tok) == 2 and tok.isalpha():
                tok_clauses = [
                    CameraFeedModel.country_code == tok.upper(),
                    func.lower(CameraFeedModel.product) == tok_lower,
                    func.lower(CameraFeedModel.org) == tok_lower,
                ]
                if matched_ctx_slugs:
                    tok_clauses.append(CameraFeedModel.visual_context.in_(matched_ctx_slugs))
                conditions.append(or_(*tok_clauses))
            # Pure integer tokens (e.g. "80", "554", "8080"):
            # match exact port or exact IP octet instead of port/banner substrings (8080, 1080p)
            elif tok.isdigit():
                port_num = int(tok)
                tok_clauses = [
                    CameraFeedModel.ip == tok,
                    CameraFeedModel.ip.like(f"{safe_tok}.%", escape="\\"),
                    CameraFeedModel.ip.like(f"%.{safe_tok}.%", escape="\\"),
                    CameraFeedModel.ip.like(f"%.{safe_tok}", escape="\\"),
                ]
                if 1 <= port_num <= 65535:
                    tok_clauses.append(CameraFeedModel.port == port_num)
                conditions.append(or_(*tok_clauses))
            else:
                tok_clauses = [
                    CameraFeedModel.ip.ilike(f"%{safe_tok}%", escape="\\"),
                    CameraFeedModel.country_code.ilike(f"%{safe_tok}%", escape="\\"),
                    CameraFeedModel.city.ilike(f"%{safe_tok}%", escape="\\"),
                    CameraFeedModel.country_name.ilike(f"%{safe_tok}%", escape="\\"),
                    CameraFeedModel.org.ilike(f"%{safe_tok}%", escape="\\"),
                    CameraFeedModel.product.ilike(f"%{safe_tok}%", escape="\\"),
                    CameraFeedModel.banner.ilike(f"%{safe_tok}%", escape="\\"),
                    CameraFeedModel.notes.ilike(f"%{safe_tok}%", escape="\\"),
                    CameraFeedModel.visual_context.ilike(f"%{safe_tok}%", escape="\\"),
                    cast(CameraFeedModel.port, String).ilike(f"%{safe_tok}%", escape="\\"),
                ]
                if matched_ctx_slugs:
                    tok_clauses.append(CameraFeedModel.visual_context.in_(matched_ctx_slugs))
                conditions.append(or_(*tok_clauses))

    return conditions


@app.get("/api/feeds", response_model=Dict[str, Any])
async def list_feeds(
    request: Request,
    country: Optional[str] = Query(None, max_length=8, description="Country code (e.g. US, DE)"),
    org: Optional[str] = Query(None, max_length=120, description="Organization / ISP name"),
    port: Optional[int] = Query(None, ge=1, le=65535, description="Port number (e.g. 554, 8554)"),
    product: Optional[str] = Query(None, max_length=120, description="Product / Vendor name"),
    risk_level: Optional[str] = Query(None, max_length=32, description="Risk level (critical, high, medium, low)"),
    auth_status: Optional[str] = Query(None, max_length=64, description="Auth status (unauthenticated, default_creds, etc.)"),
    search: Optional[str] = Query(None, max_length=120, description="Full-text search keyword"),
    is_favorite: Optional[bool] = Query(None, description="Filter favorites (Admin Only)"),
    visual_context: Optional[str] = Query(None, max_length=64, description="Visual context category slug (or 'unclassified')"),
    limit: int = Query(50000, ge=1, le=100000),
    offset: int = Query(0, ge=0),
    progressive: bool = Query(False, description="Honor small exact limits for progressive chunked loading"),
    compact: bool = Query(False, description="Omit large banner/notes/tags fields for lightweight progressive chunks"),
    x_admin_token: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if is_favorite is not None:
        check_admin_token(x_admin_token, request)
    is_admin = verify_admin_token_constant_time(x_admin_token)

    # Ensure all cameras load even if an older cached browser sends limit=100,
    # while allowing exact slices when progressive=true or offset > 0.
    if limit < 1000 and not progressive and offset == 0:
        limit = 50000

    query = select(CameraFeedModel)
    conditions = _build_feed_conditions(
        country=country,
        org=org,
        port=port,
        product=product,
        risk_level=risk_level,
        auth_status=auth_status,
        is_favorite=is_favorite,
        visual_context=visual_context,
        search=search,
    )

    if conditions:
        query = query.where(and_(*conditions))

    # Total count for filtered query
    count_query = select(func.count(CameraFeedModel.id))
    if conditions:
        count_query = count_query.where(and_(*conditions))
    total_res = await db.execute(count_query)
    total = total_res.scalar() or 0

    # Sort newest scans first so fresh feeds appear on early pages ahead of stale dynamic IPs
    query = query.order_by(
        func.coalesce(CameraFeedModel.last_seen, "").desc(),
        CameraFeedModel.created_at.desc(),
        CameraFeedModel.id.asc(),
    ).offset(offset).limit(limit)
    res = await db.execute(query)
    records = res.scalars().all()

    if len(records) <= 3000:
        stored_preview_endpoints = await get_stored_preview_endpoints_for_ips(
            db, [r.ip for r in records if r.ip]
        )
    else:
        stored_preview_endpoints = await get_stored_preview_endpoints(db)

    items = []
    for record in records:
        d = record.to_dict()
        d["has_preview"] = (record.ip, int(record.port or 0)) in stored_preview_endpoints
        if compact:
            d["banner"] = None
            d["notes"] = None
            d["tags"] = []
            d["_compact"] = True
        if not is_admin:
            d["is_favorite"] = False
        items.append(d)
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": items
    }

@app.get("/api/feeds/random")
async def get_random_feed(
    request: Request,
    country: Optional[str] = Query(None, max_length=8),
    org: Optional[str] = Query(None, max_length=120),
    port: Optional[int] = Query(None, ge=1, le=65535),
    product: Optional[str] = Query(None, max_length=120),
    risk_level: Optional[str] = Query(None, max_length=32),
    auth_status: Optional[str] = Query(None, max_length=64),
    search: Optional[str] = Query(None, max_length=120),
    is_favorite: Optional[bool] = Query(None),
    visual_context: Optional[str] = Query(None, max_length=64),
    x_admin_token: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db),
):
    """Return a single random camera feed matching the active filter chain (or entire DB)."""
    if is_favorite is not None:
        check_admin_token(x_admin_token, request)
    conditions = _build_feed_conditions(
        country=country,
        org=org,
        port=port,
        product=product,
        risk_level=risk_level,
        auth_status=auth_status,
        is_favorite=is_favorite,
        visual_context=visual_context,
        search=search,
    )
    query = select(CameraFeedModel)
    if conditions:
        query = query.where(and_(*conditions))
    query = query.order_by(func.random()).limit(1)
    res = await db.execute(query)
    record = res.scalar_one_or_none()
    if not record:
        raise HTTPException(status_code=404, detail="No camera feeds available matching active filters")
    d = record.to_dict()
    d["has_preview"] = (await get_stored_preview(db, record.ip, int(record.port or 0))) is not None
    if not verify_admin_token_constant_time(x_admin_token):
        d["is_favorite"] = False
    return d

@app.get("/api/feeds/{feed_id}")
async def get_feed(feed_id: str, x_admin_token: Optional[str] = Header(None), db: AsyncSession = Depends(get_db)):
    safe_id = validate_safe_identifier(feed_id, "feed_id")
    res = await db.execute(select(CameraFeedModel).where(CameraFeedModel.id == safe_id))
    record = res.scalar_one_or_none()
    if not record:
        raise HTTPException(status_code=404, detail="Camera feed not found")
    d = record.to_dict()
    d["has_preview"] = (await get_stored_preview(db, record.ip, int(record.port or 0))) is not None
    if not verify_admin_token_constant_time(x_admin_token):
        d["is_favorite"] = False
    return d

@app.patch("/api/feeds/{feed_id}")
async def update_feed(
    feed_id: str,
    payload: CameraFeedUpdate,
    request: Request,
    x_admin_token: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if payload.is_favorite is not None:
        check_admin_token(x_admin_token, request)

    safe_id = validate_safe_identifier(feed_id, "feed_id")
    res = await db.execute(select(CameraFeedModel).where(CameraFeedModel.id == safe_id))
    record = res.scalar_one_or_none()
    if not record:
        raise HTTPException(status_code=404, detail="Camera feed not found")

    if payload.is_favorite is not None:
        record.is_favorite = payload.is_favorite
    if payload.notes is not None:
        record.notes = sanitize_text_field(payload.notes, max_len=1000)
    if payload.rtsp_url is not None:
        record.rtsp_url = validate_camera_url(payload.rtsp_url)

    await db.commit()
    await db.refresh(record)
    return record.to_dict()

@app.post("/api/feeds/{feed_id}/availability")
async def report_feed_availability(
    feed_id: str,
    payload: FeedAvailabilityUpdate,
    db: AsyncSession = Depends(get_db),
):
    """Persist runtime-detected camera unavailability reported by player/proxy checks."""
    safe_id = validate_safe_identifier(feed_id, "feed_id")
    res = await db.execute(select(CameraFeedModel).where(CameraFeedModel.id == safe_id))
    record = res.scalar_one_or_none()
    if not record:
        raise HTTPException(status_code=404, detail="Camera feed not found")
    if _is_demo_camera_target(record.ip) or _is_demo_camera_target(record.rtsp_url):
        return {
            "feed_id": record.id,
            "availability_status": record.availability_status or "unknown",
        }
    new_status = await _set_feed_availability(db, record, payload.availability_status)
    return {"feed_id": record.id, "availability_status": new_status}

def check_admin_token(x_admin_token: Optional[str], request: Optional[Request] = None):
    """Validate administrator access token with constant-time comparison and brute-force lockout."""
    client_ip = get_client_ip(request)
    if rate_limiter.is_auth_locked_out(client_ip):
        raise HTTPException(
            status_code=429,
            detail="Too many failed administrator authentication attempts. Try again in 60 seconds."
        )
    if not verify_admin_token_constant_time(x_admin_token):
        rate_limiter.record_auth_failure(client_ip)
        raise HTTPException(
            status_code=401,
            detail="Unauthorized: Valid Administrator Access Token (X-Admin-Token) required."
        )
    rate_limiter.clear_auth_failures(client_ip)

@app.post("/api/admin/verify")
async def verify_admin(request: Request, x_admin_token: Optional[str] = Header(None)):
    """Verify administrator access key."""
    check_admin_token(x_admin_token, request)
    return {"status": "authorized", "valid": True, "message": "Admin privileges verified"}

@app.delete("/api/feeds/{feed_id}")
async def delete_feed(
    feed_id: str,
    request: Request,
    x_admin_token: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db)
):
    """
    Remove a camera feed from the database (Requires Admin Token).
    """
    check_admin_token(x_admin_token, request)
    safe_id = validate_safe_identifier(feed_id, "feed_id")

    res = await db.execute(select(CameraFeedModel).where(CameraFeedModel.id == safe_id))
    record = res.scalar_one_or_none()
    if not record:
        raise HTTPException(status_code=404, detail="Camera feed not found")

    cam_identifier = f"{record.ip}:{record.port}"
    del_ip, del_port = record.ip, int(record.port or 0)
    await db.delete(record)
    await db.commit()
    await delete_stored_previews_for_endpoints(db, [(del_ip, del_port)])
    logger.info(f"Admin deleted camera feed {safe_id} [{cam_identifier}].")
    return {
        "status": "deleted",
        "feed_id": safe_id,
        "message": f"Camera feed {cam_identifier} successfully removed from database."
    }

@app.post("/api/feeds/batch-delete")
async def batch_delete_feeds(
    payload: BatchDeleteRequest,
    request: Request,
    x_admin_token: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db)
):
    """
    Remove multiple camera feeds from the database at once (Requires Admin Token).
    """
    check_admin_token(x_admin_token, request)

    if not payload.feed_ids:
        return {"status": "success", "deleted_count": 0, "message": "No feed IDs provided"}

    safe_ids = [validate_safe_identifier(fid, "feed_id") for fid in payload.feed_ids[:5000]]
    ep_res = await db.execute(
        select(CameraFeedModel.ip, CameraFeedModel.port).where(CameraFeedModel.id.in_(safe_ids))
    )
    deleted_endpoints = [(r[0], int(r[1])) for r in ep_res.all() if r[0] and r[1] is not None]
    stmt = delete(CameraFeedModel).where(CameraFeedModel.id.in_(safe_ids))
    res = await db.execute(stmt)
    await db.commit()
    await delete_stored_previews_for_endpoints(db, deleted_endpoints)
    deleted_count = res.rowcount or 0
    logger.info(f"Admin batch-deleted {deleted_count} camera feeds.")
    return {
        "status": "success",
        "deleted_count": deleted_count,
        "message": f"Successfully deleted {deleted_count} camera feeds from database."
    }

# ==========================================
# Facets & Filters Data
# ==========================================

@app.get("/api/facets", response_model=FacetSummary)
async def get_facets(
    request: Request,
    country: Optional[str] = Query(None, max_length=8),
    org: Optional[str] = Query(None, max_length=120),
    port: Optional[int] = Query(None, ge=1, le=65535),
    product: Optional[str] = Query(None, max_length=120),
    risk_level: Optional[str] = Query(None, max_length=32),
    auth_status: Optional[str] = Query(None, max_length=64),
    search: Optional[str] = Query(None, max_length=120),
    is_favorite: Optional[bool] = Query(None),
    visual_context: Optional[str] = Query(None, max_length=64),
    x_admin_token: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db),
):
    """Return dynamic cascading facet statistics scoped to active chained filters."""
    if is_favorite is not None:
        check_admin_token(x_admin_token, request)
    is_admin = verify_admin_token_constant_time(x_admin_token)

    def _conds(exclude_dim: Optional[str] = None) -> List[Any]:
        return _build_feed_conditions(
            country=country,
            org=org,
            port=port,
            product=product,
            risk_level=risk_level,
            auth_status=auth_status,
            is_favorite=is_favorite,
            visual_context=visual_context,
            search=search,
            exclude_dim=exclude_dim,
        )

    def _apply(stmt, conds: List[Any]):
        return stmt.where(and_(*conds)) if conds else stmt

    # Country facets (all filters except country; group strictly by country_code to prevent duplicates)
    c_conds = _conds("country") + [
        CameraFeedModel.country_code.isnot(None),
        CameraFeedModel.country_code != "",
    ]
    c_query = (
        select(
            func.max(CameraFeedModel.country_name),
            CameraFeedModel.country_code,
            func.count(CameraFeedModel.id),
        )
        .where(and_(*c_conds))
        .group_by(CameraFeedModel.country_code)
        .order_by(func.count(CameraFeedModel.id).desc())
        .limit(30)
    )
    c_res = await db.execute(c_query)
    countries = [
        FacetItem(name=r[0] or r[1] or "Unknown", code=r[1], count=r[2])
        for r in c_res.all()
        if r[1]
    ]

    # Org facets (all filters except org)
    o_query = _apply(
        select(CameraFeedModel.org, func.count(CameraFeedModel.id)),
        _conds("org"),
    ).group_by(CameraFeedModel.org)\
     .order_by(func.count(CameraFeedModel.id).desc()).limit(20)
    o_res = await db.execute(o_query)
    orgs = [FacetItem(name=r[0] or "Unknown", count=r[1]) for r in o_res.all()]

    # Port facets (all filters except port)
    p_query = _apply(
        select(CameraFeedModel.port, func.count(CameraFeedModel.id)),
        _conds("port"),
    ).group_by(CameraFeedModel.port)\
     .order_by(func.count(CameraFeedModel.id).desc()).limit(15)
    p_res = await db.execute(p_query)
    ports = [FacetItem(name=str(r[0]), count=r[1]) for r in p_res.all()]

    # Product facets (all filters except product)
    prod_query = _apply(
        select(CameraFeedModel.product, func.count(CameraFeedModel.id)),
        _conds("product"),
    ).group_by(CameraFeedModel.product)\
     .order_by(func.count(CameraFeedModel.id).desc()).limit(20)
    prod_res = await db.execute(prod_query)
    products = [FacetItem(name=r[0] or "Generic RTSP", count=r[1]) for r in prod_res.all()]

    # Risk level facets (all filters except risk_level)
    risk_query = _apply(
        select(CameraFeedModel.risk_level, func.count(CameraFeedModel.id)),
        _conds("risk_level"),
    ).group_by(CameraFeedModel.risk_level)\
     .order_by(func.count(CameraFeedModel.id).desc())
    risk_res = await db.execute(risk_query)
    risks = [FacetItem(name=r[0] or "unknown", count=r[1]) for r in risk_res.all()]

    # Visual context facets (all filters except visual_context, including accurate unclassified count)
    vc_base_conds = _conds("visual_context")
    vc_conds = vc_base_conds + [CameraFeedModel.visual_context.isnot(None)]
    vc_query = (
        select(CameraFeedModel.visual_context, func.count(CameraFeedModel.id))
        .where(and_(*vc_conds))
        .group_by(CameraFeedModel.visual_context)
        .order_by(func.count(CameraFeedModel.id).desc())
    )
    vc_res = await db.execute(vc_query)
    visual_contexts = [
        FacetItem(name=get_visual_context_label(r[0]), code=r[0], count=r[1])
        for r in vc_res.all()
        if r[0]
    ]
    unclass_conds = vc_base_conds + [CameraFeedModel.visual_context.is_(None)]
    unclass_count = (
        await db.execute(select(func.count(CameraFeedModel.id)).where(and_(*unclass_conds)))
    ).scalar() or 0
    if unclass_count > 0:
        visual_contexts.append(
            FacetItem(name="Unclassified", code="unclassified", count=unclass_count)
        )

    # Totals scoped to ALL active chained filters
    all_conds = _conds(None)
    total_res = await db.execute(_apply(select(func.count(CameraFeedModel.id)), all_conds))
    total = total_res.scalar() or 0

    unauth_conds = all_conds + [CameraFeedModel.auth_status == "unauthenticated"]
    unauth_res = await db.execute(select(func.count(CameraFeedModel.id)).where(and_(*unauth_conds)))
    unauth_count = unauth_res.scalar() or 0

    if is_admin:
        fav_conds = all_conds + [CameraFeedModel.is_favorite == True]
        fav_res = await db.execute(select(func.count(CameraFeedModel.id)).where(and_(*fav_conds)))
        fav_count = fav_res.scalar() or 0
    else:
        fav_count = 0

    return FacetSummary(
        countries=countries,
        orgs=orgs,
        ports=ports,
        products=products,
        risk_levels=risks,
        visual_contexts=visual_contexts,
        total_cameras=total,
        unauthenticated_count=unauth_count,
        favorites_count=fav_count
    )

# ==========================================
# MediaMTX Streaming Controller
# ==========================================

def _clean_http_url(u: Optional[str]) -> str:
    if not u:
        return ""
    return u.replace("&amp;", "&").strip()


def _is_specific_http_stream_url(u: Optional[str], port: int) -> bool:
    if not u or "unsplash" in u:
        return False
    cleaned = _clean_http_url(u).rstrip("/")
    if cleaned.endswith(f":{port}") or cleaned.endswith("/live") or cleaned.endswith("/onvif1"):
        return False
    return cleaned.startswith(("http://", "https://"))


def _is_demo_camera_target(host_or_url: Optional[str]) -> bool:
    raw = (host_or_url or "").lower()
    return any(k in raw for k in ("rtsp.stream", "pattern", "demo", "simulated", "198.51.100", "203.0.113", "192.0.2"))


def _format_port_unreachable_reason(reason_code: str) -> str:
    return {
        "connection_refused": "connection refused",
        "host_unreachable": "host unreachable",
        "timeout": "connection timed out",
        "tor_exit_rejected": "blocked or unreachable over Tor",
    }.get(reason_code, "port unreachable")


def _is_tor_exit_rejected_error(exc: Optional[BaseException]) -> bool:
    if isinstance(exc, TorSocksConnectError) and getattr(exc, "reply_code", None) == 2:
        return True
    msg = str(exc or "").lower()
    return "reply code 2" in msg or "tor_exit_rejected" in msg


async def _set_feed_availability(
    db: AsyncSession,
    feed: Optional[CameraFeedModel],
    status_value: str,
) -> str:
    if not feed or status_value not in ("unknown", "available", "unavailable"):
        return status_value if status_value in ("unknown", "available", "unavailable") else "unknown"
    prev_status = feed.availability_status or "unknown"
    feed.availability_status = status_value
    feed.availability_checked_at = datetime.now(timezone.utc).isoformat()
    await db.commit()
    logger.debug(f"[AVAILABILITY] {feed.id} ({feed.ip}:{feed.port}): {prev_status} -> {status_value}")
    return status_value


async def _mark_feed_available_if_needed(
    db: AsyncSession,
    feed: Optional[CameraFeedModel],
    current_status: Optional[str] = None,
) -> str:
    """Promote feed availability to 'available' once a live probe or stream succeeds."""
    if not feed:
        return current_status or "unknown"
    status = current_status or feed.availability_status or "unknown"
    if status != "available" and not _is_demo_camera_target(feed.ip):
        return await _set_feed_availability(db, feed, "available")
    return status


@app.post("/api/streams/play", response_model=StreamResponse)
async def play_stream(req: StreamStartRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """
    On-demand RTSP / HTTP streaming proxy controller.
    Automatically resolves working RTSP/HTTP subpaths for camera feeds,
    extracts media sources from isolated web portals without executing code,
    routes WebRTC via MediaMTX, and handles direct HTTP Web camera streams.
    """
    stream_path = validate_safe_identifier(req.stream_name, "stream_name") if req.stream_name else None
    rtsp_url = validate_camera_url(req.rtsp_url) if req.rtsp_url else None
    feed = None

    if req.feed_id:
        safe_feed_id = validate_safe_identifier(req.feed_id, "feed_id")
        res = await db.execute(select(CameraFeedModel).where(CameraFeedModel.id == safe_feed_id))
        feed = res.scalar_one_or_none()
        if not feed:
            raise HTTPException(status_code=404, detail="Feed ID not found")
        rtsp_url = feed.rtsp_url
        stream_path = feed.stream_path

    target_for_tor = (feed.ip if feed else None) or rtsp_url or ""
    if tor_service.should_route_via_tor(target_for_tor):
        if not await tor_service.check_socks_alive():
            raise HTTPException(
                status_code=503,
                detail="Tor proxy is enabled (fail-closed) but currently unreachable.",
            )
        if tor_service.auto_rotate:
            await tor_service.rotate_circuit(
                reason=f"stream_{req.feed_id or 'play'}", verify_ip=False, send_newnym=False
            )

    # Fast TCP Port Reachability Pre-Flight (Direct or Tor SOCKS5):
    # Immediately abort when a camera's IP has changed or its target port (554, 80, 443, 8080, etc.) is unreachable.
    internetdb_status: Optional[str] = None
    preflight_ip = None
    preflight_port = None
    if feed and is_web_camera_port(feed.port) and rtsp_url and rtsp_url.startswith("rtsp://"):
        # Web-port feed with legacy dummy rtsp:// URL: check the actual web port
        preflight_ip = feed.ip
        preflight_port = int(feed.port)
    elif rtsp_url:
        try:
            _pu = urlparse(rtsp_url)
            if _pu.hostname:
                preflight_ip = _pu.hostname
                preflight_port = _pu.port or (
                    443 if _pu.scheme in ("https", "rtsps")
                    else (554 if _pu.scheme == "rtsp" else 80)
                )
        except Exception:
            pass
    if not preflight_ip and feed:
        preflight_ip = feed.ip
    if not preflight_port and feed and feed.port:
        preflight_port = int(feed.port)

    if (
        preflight_ip
        and preflight_port
        and not _is_demo_camera_target(rtsp_url)
        and not _is_demo_camera_target(preflight_ip)
    ):
        import time as _t
        _pf_t0 = _t.monotonic()
        if feed:
            (port_ok, port_reason), internetdb_status = await asyncio.gather(
                tor_service.check_port_reachable(
                    preflight_ip,
                    preflight_port,
                    circuit_key=f"{preflight_ip}:{preflight_port}",
                ),
                shodan_service.check_internetdb_port(preflight_ip, preflight_port),
            )
        else:
            port_ok, port_reason = await tor_service.check_port_reachable(
                preflight_ip,
                preflight_port,
                circuit_key=f"{preflight_ip}:{preflight_port}",
            )
            internetdb_status = None
        _pf_ms = int((_t.monotonic() - _pf_t0) * 1000)
        if await request.is_disconnected():
            raise HTTPException(status_code=499, detail="Client disconnected")

        if feed:
            new_avail: Optional[str] = None
            if not port_ok and port_reason != "tor_exit_rejected":
                new_avail = "unavailable"
            elif not port_ok and port_reason == "tor_exit_rejected" and internetdb_status == "unavailable":
                new_avail = "unavailable"
            elif internetdb_status == "available" and port_ok:
                new_avail = "available"
            if new_avail is not None:
                await _set_feed_availability(db, feed, new_avail)
            logger.debug(
                f"[PREFLIGHT] {preflight_ip}:{preflight_port} feed={feed.id} "
                f"port_ok={port_ok} ({port_reason}) internetdb={internetdb_status} avail={feed.availability_status} ({_pf_ms}ms)"
            )

        if not port_ok:
            reason_label = _format_port_unreachable_reason(port_reason)
            resolved_avail = (feed.availability_status if feed else None) or (
                "unknown" if port_reason == "tor_exit_rejected" else "unavailable"
            )
            is_exit_block_only = port_reason == "tor_exit_rejected" and resolved_avail != "unavailable"
            logger.info(
                f"[PREFLIGHT] {preflight_ip}:{preflight_port} unreachable ({port_reason}, {_pf_ms}ms); stopping immediately."
            )
            is_web = is_web_camera_port(preflight_port) or bool(rtsp_url and rtsp_url.startswith(("http://", "https://")))
            scheme = "https" if is_https_camera_port(preflight_port) or (rtsp_url and rtsp_url.startswith("https://")) else ("http" if is_web else "rtsp")
            return StreamResponse(
                stream_path=stream_path or f"offline_{re.sub(r'[^a-zA-Z0-9_-]', '_', preflight_ip)}_{preflight_port}",
                rtsp_source=rtsp_url or f"{scheme}://{preflight_ip}:{preflight_port}/",
                webrtc_url="",
                webrtc_whep_url="",
                hls_url="",
                hls_manifest_url="",
                status="offline",
                stream_type="tor_exit_rejected" if is_exit_block_only else "port_unreachable",
                web_url=f"{scheme}://{preflight_ip}:{preflight_port}/" if is_web else None,
                tor_routed=tor_service.should_route_via_tor(preflight_ip),
                tor_circuit_id=None,
                availability_status=resolved_avail,
                message=(
                    f"Port {preflight_port} blocked by Tor exit policy — try rotating Tor circuit (camera may still be online)."
                    if is_exit_block_only
                    else f"Port {preflight_port} unreachable ({reason_label}) — camera offline or IP changed."
                ),
            )
        logger.info(f"[PREFLIGHT] {preflight_ip}:{preflight_port} reachable ({_pf_ms}ms, internetdb={internetdb_status})")

    resolved_availability = (feed.availability_status if feed else None) or "unknown"

    if feed:

        # ---------------------------------------------------------------------
        # Case A: Camera on Web Port (80-99 including 81, 82, 83..., 443, 8000-8499, etc.) or HTTP/HTTPS URL
        # ---------------------------------------------------------------------
        if is_web_camera_port(feed.port) or (rtsp_url and rtsp_url.startswith(("http://", "https://"))):
            scheme = "https" if is_https_camera_port(feed.port) or (rtsp_url and rtsp_url.startswith("https://")) else "http"
            # If a web-port camera was previously saved with a dummy rtsp:// URL, normalize it to http(s)://
            if rtsp_url and rtsp_url.startswith("rtsp://"):
                rtsp_url = f"{scheme}://{feed.ip}:{feed.port}/"
                feed.rtsp_url = rtsp_url
                await db.commit()
            has_valid_stream = _is_specific_http_stream_url(feed.screenshot_url, feed.port) or _is_specific_http_stream_url(rtsp_url, feed.port)

            if has_valid_stream:
                clean_shot = _clean_http_url(feed.screenshot_url) if _is_specific_http_stream_url(feed.screenshot_url, feed.port) else None
                clean_rtsp = _clean_http_url(rtsp_url) if _is_specific_http_stream_url(rtsp_url, feed.port) else None
                effective_stream = clean_shot or clean_rtsp
                if effective_stream and effective_stream != feed.rtsp_url:
                    feed.rtsp_url = effective_stream
                    if clean_shot and clean_shot != feed.screenshot_url:
                        feed.screenshot_url = clean_shot
                    await db.commit()
                rtsp_url = effective_stream or rtsp_url

            # Auto-resolve live MJPEG video or JPEG snapshot subpath (or extract from portal HTML)
            if not has_valid_stream:
                product_hint = f"{feed.product or ''} {feed.banner or ''}".strip()
                resolve_res = await rtsp_resolver.resolve_camera(
                    feed.ip, feed.port, product_hint, rtsp_url, skip_port_check=True
                )
                if resolve_res.get("resolved"):
                    stype = resolve_res.get("stream_type", "mjpeg")
                    resolved_url = _clean_http_url(resolve_res["stream_url"])
                    if stype in ("mjpeg", "jpeg") or resolve_res.get("protocol") in ("http", "https"):
                        feed.rtsp_url = resolved_url
                        feed.screenshot_url = resolved_url
                        feed.notes = f"[Auto-Resolved {resolve_res.get('vendor','').upper()}] {resolve_res.get('message','')}"
                        await db.commit()
                        await db.refresh(feed)
                        resolved_availability = await _mark_feed_available_if_needed(db, feed, resolved_availability)
                        return StreamResponse(
                            stream_path=feed.stream_path,
                            rtsp_source=resolved_url,
                            webrtc_url="",
                            webrtc_whep_url="",
                            hls_url="",
                            hls_manifest_url="",
                            status="http_stream",
                            stream_type=stype,
                            web_url=f"{scheme}://{feed.ip}:{feed.port}/",
                            tor_routed=tor_service.enabled,
                            tor_circuit_id=None,
                            availability_status=resolved_availability,
                            message=resolve_res.get("message", f"{scheme.upper()} Live Stream active")
                        )
                    elif stype == "web_ui":
                        resolved_availability = await _mark_feed_available_if_needed(db, feed, resolved_availability)
                        return StreamResponse(
                            stream_path=feed.stream_path,
                            rtsp_source=resolved_url,
                            webrtc_url="",
                            webrtc_whep_url="",
                            hls_url="",
                            hls_manifest_url="",
                            status="web_ui",
                            stream_type="web_ui",
                            web_url=f"{scheme}://{feed.ip}:{feed.port}/",
                            tor_routed=tor_service.enabled,
                            tor_circuit_id=None,
                            availability_status=resolved_availability,
                            message=resolve_res.get("message", "Isolated Camera Web Portal (Code Execution Blocked)")
                        )

            genuine_snapshot = _clean_http_url(feed.screenshot_url) if _is_specific_http_stream_url(feed.screenshot_url, feed.port) else None
            genuine_rtsp = _clean_http_url(rtsp_url) if _is_specific_http_stream_url(rtsp_url, feed.port) else None
            target_stream = genuine_snapshot or genuine_rtsp or f"{scheme}://{feed.ip}:{feed.port}/"

            # If target_stream is generic root, probe root in isolated mode to extract stream source or report isolated portal
            if target_stream.rstrip("/").endswith(f":{feed.port}"):
                schemes_to_try = [scheme]
                if scheme == "https" and feed.port == 443:
                    schemes_to_try.append("http")
                last_http_err = None
                for s in schemes_to_try:
                    verify_arg = get_legacy_ssl_context() if s == "https" else False
                    try:
                        portal_root = f"{s}://{feed.ip}:{feed.port}/"
                        async with await tor_service.create_http_client(
                            portal_root,
                            verify=verify_arg,
                            timeout=2.5,
                            follow_redirects=False,
                            circuit_key=safe_feed_id,
                        ) as client:
                            r_root = await client.get(portal_root)
                            if r_root.status_code in (200, 301, 302, 401):
                                proto_note = "HTTPS" if s == "https" else "Plaintext HTTP"
                                # Attempt static stream source extraction from portal HTML
                                if r_root.status_code == 200 and r_root.text:
                                    extracted = extract_stream_sources_from_html(r_root.text[:262144], portal_root)
                                    for cand_http in extracted.get("http_candidates", []):
                                        cp = urlparse(cand_http)
                                        c_path = (cp.path or "/") + (f"?{cp.query}" if cp.query else "")
                                        ok_c, resolved_c, stype_c = await rtsp_resolver.probe_http_path(
                                            feed.ip, feed.port, c_path, timeout=1.5, is_https=(s == "https")
                                        )
                                        if ok_c:
                                            feed.rtsp_url = resolved_c
                                            feed.screenshot_url = resolved_c
                                            await db.commit()
                                            resolved_availability = await _mark_feed_available_if_needed(db, feed, resolved_availability)
                                            return StreamResponse(
                                                stream_path=feed.stream_path,
                                                rtsp_source=resolved_c,
                                                webrtc_url="",
                                                webrtc_whep_url="",
                                                hls_url="",
                                                hls_manifest_url="",
                                                status="http_stream",
                                                stream_type=stype_c,
                                                web_url=portal_root,
                                                tor_routed=tor_service.enabled,
                                                tor_circuit_id=None,
                                                availability_status=resolved_availability,
                                                message=f"Extracted {stype_c.upper()} stream from isolated web portal ({proto_note})"
                                            )
                                resolved_availability = await _mark_feed_available_if_needed(db, feed, resolved_availability)
                                return StreamResponse(
                                    stream_path=feed.stream_path,
                                    rtsp_source=portal_root,
                                    webrtc_url="",
                                    webrtc_whep_url="",
                                    hls_url="",
                                    hls_manifest_url="",
                                    status="web_ui",
                                    stream_type="web_ui",
                                    web_url=portal_root,
                                    tor_routed=tor_service.enabled,
                                    tor_circuit_id=None,
                                    availability_status=resolved_availability,
                                    message=f"Isolated Camera Web Portal on port {feed.port} ({proto_note}) — Code Execution Blocked"
                                )
                    except HTTPException:
                        raise
                    except Exception as e:
                        last_http_err = e
                        err_str = str(e).lower()
                        if s == "https" and any(k in err_str for k in ["ssl", "record", "version", "handshake", "connect"]):
                            continue
                        break

                is_exit_blocked = _is_tor_exit_rejected_error(last_http_err)
                if not is_exit_blocked and not _is_demo_camera_target(feed.ip):
                    resolved_availability = await _set_feed_availability(db, feed, "unavailable")
                is_exit_block_only = is_exit_blocked and resolved_availability != "unavailable"
                return StreamResponse(
                    stream_path=feed.stream_path,
                    rtsp_source=target_stream,
                    webrtc_url="",
                    webrtc_whep_url="",
                    hls_url="",
                    hls_manifest_url="",
                    status="offline",
                    stream_type="tor_exit_rejected" if is_exit_block_only else "offline",
                    web_url=f"{scheme}://{feed.ip}:{feed.port}/",
                    tor_routed=tor_service.enabled,
                    tor_circuit_id=None,
                    availability_status=resolved_availability,
                    message=(
                        f"Port {feed.port} blocked by Tor exit policy — try rotating Tor circuit (camera may still be online)."
                        if is_exit_block_only
                        else f"Port {feed.port} unreachable or camera offline"
                    ),
                )

            inferred_type = "mjpeg" if any(k in target_stream.lower() for k in ("mjpg", "mjpeg", "nphmotionjpeg", "video.cgi", "faststream", "videostream.cgi")) else "jpeg"
            return StreamResponse(
                stream_path=feed.stream_path,
                rtsp_source=target_stream,
                webrtc_url="",
                webrtc_whep_url="",
                hls_url="",
                hls_manifest_url="",
                status="http_stream",
                stream_type=inferred_type,
                web_url=f"{scheme}://{feed.ip}:{feed.port}/",
                tor_routed=tor_service.enabled,
                tor_circuit_id=None,
                availability_status=resolved_availability,
                message=f"{scheme.upper()} Live Stream / Snapshot endpoint ready"
            )

        # ---------------------------------------------------------------------
        # Case B: Camera on Native RTSP Port (554, 8554, etc.)
        # Always verify the feed's existing saved path first (including /onvif1, /live, /11)
        # so cameras with working paths start in 1 RTT; fall back to adaptive candidate probing if not.
        # ---------------------------------------------------------------------
        parsed_u = urlparse(rtsp_url) if rtsp_url else None
        parsed_p = (parsed_u.path + (f"?{parsed_u.query}" if parsed_u.query else "")) if parsed_u else ""
        existing_creds = (parsed_u.username, parsed_u.password or "") if (parsed_u and parsed_u.username) else None
        product_hint = f"{feed.product or ''} {feed.banner or ''}".strip()
        current_works = False
        already_failed_paths: List[str] = []
        if rtsp_url and parsed_p and parsed_p != "/":
            is_ok, code, target_url, realm, nonce = await rtsp_resolver.probe_rtsp_path(
                feed.ip, feed.port, parsed_p, creds=existing_creds, timeout=2.5
            )
            logger.debug(
                f"[RTSP] initial path check {feed.ip}:{feed.port}{parsed_p} "
                f"(creds={bool(existing_creds)}) -> ok={is_ok} code={code}"
            )
            if is_ok:
                rtsp_url = target_url
                current_works = True
            elif code == 401:
                # Camera requires authentication: retry with default password list based on vendor
                retry_ok, auth_url, used_cred = await rtsp_resolver.retry_rtsp_with_default_creds(
                    ip=feed.ip,
                    port=feed.port,
                    path=parsed_p,
                    product=product_hint,
                    realm=realm,
                    nonce=nonce,
                    timeout=1.5
                )
                if retry_ok and used_cred:
                    rtsp_url = auth_url
                    feed.rtsp_url = auth_url
                    feed.auth_status = "default_creds"
                    feed.notes = f"[Auto-Auth {feed.product or 'Vendor'}] Authenticated with default credentials ({used_cred[0]}:{used_cred[1]})"
                    await db.commit()
                    await db.refresh(feed)
                    current_works = True
            elif code != 0:
                already_failed_paths.append(parsed_p)

        probed_unverified = False
        if not current_works:
            resolve_res = await rtsp_resolver.resolve_camera(
                feed.ip, feed.port, product_hint, rtsp_url, continuous=True,
                disconnect_check=request.is_disconnected,
                exclude_paths=already_failed_paths,
                skip_port_check=True,
            )
            if await request.is_disconnected():
                raise HTTPException(status_code=499, detail="Client disconnected")
            if resolve_res.get("resolved"):
                if resolve_res.get("protocol") == "rtsp":
                    rtsp_url = resolve_res["stream_url"]
                    feed.rtsp_url = rtsp_url
                    feed.notes = f"[Auto-Resolved {resolve_res.get('vendor','').upper()}] {resolve_res.get('message','')}"
                    if resolve_res.get("auth") and resolve_res["auth"] != "unauthenticated":
                        feed.auth_status = "default_creds"
                    await db.commit()
                    await db.refresh(feed)
                elif resolve_res.get("protocol") in ("http", "https"):
                    feed.screenshot_url = resolve_res["stream_url"]
                    feed.rtsp_url = resolve_res["stream_url"]
                    await db.commit()
                    resolved_availability = await _mark_feed_available_if_needed(db, feed, resolved_availability)
                    return StreamResponse(
                        stream_path=feed.stream_path,
                        rtsp_source=resolve_res["stream_url"],
                        webrtc_url="",
                        webrtc_whep_url="",
                        hls_url="",
                        hls_manifest_url="",
                        status="http_stream",
                        tor_routed=tor_service.enabled,
                        tor_circuit_id=None,
                        availability_status=resolved_availability,
                        message=resolve_res.get("message", "HTTP Stream resolved")
                    )
            else:
                probed_unverified = True
                if (resolve_res.get("hard_refused") is True or resolve_res.get("reachable") is False) and not _is_demo_camera_target(rtsp_url):
                    is_exit_blocked = bool(resolve_res.get("tor_exit_rejected"))
                    if not is_exit_blocked:
                        resolved_availability = await _set_feed_availability(db, feed, "unavailable")
                    is_exit_block_only = is_exit_blocked and resolved_availability != "unavailable"
                    return StreamResponse(
                        stream_path=feed.stream_path,
                        rtsp_source=rtsp_url or f"rtsp://{feed.ip}:{feed.port}/",
                        webrtc_url="",
                        webrtc_whep_url="",
                        hls_url="",
                        hls_manifest_url="",
                        status="offline",
                        stream_type="tor_exit_rejected" if is_exit_block_only else "port_unreachable",
                        tor_routed=tor_service.should_route_via_tor(feed.ip),
                        tor_circuit_id=None,
                        availability_status=resolved_availability,
                        message=(
                            f"Port {feed.port} blocked by Tor exit policy — try rotating Tor circuit (camera may still be online)."
                            if is_exit_block_only
                            else f"Port {feed.port} not responding to RTSP — camera offline or IP changed."
                        ),
                    )

    if not rtsp_url:
        raise HTTPException(status_code=400, detail="Missing rtsp_url or feed_id")

    if not stream_path:
        stream_path = f"stream_{abs(hash(rtsp_url)) % 1000000}"

    route_info = await mediamtx_service.register_stream(stream_path, rtsp_url)
    if feed and locals().get("probed_unverified"):
        route_info["status"] = "probed_unverified"

    # Auto-detect HTTPS reverse-proxy deployments even when .env leaves MEDIAMTX_HLS_URL at localhost
    if (settings.MEDIAMTX_PLAYBACK_MODE or "auto").strip().lower() == "auto" and is_https_request(request):
        route_info["playback_mode"] = "hls"

    # Dynamic host resolution for direct LAN/IP access without a reverse proxy:
    # Rewrite 'localhost' or '127.0.0.1' with the trusted effective host used by the client.
    client_host = get_effective_host(request)
    if client_host and client_host not in ("localhost", "127.0.0.1", "0.0.0.0"):
        for k in ("webrtc_url", "webrtc_whep_url", "hls_url", "hls_manifest_url"):
            if route_info.get(k):
                route_info[k] = (
                    route_info[k]
                    .replace("http://localhost:", f"http://{client_host}:")
                    .replace("http://127.0.0.1:", f"http://{client_host}:")
                )

    route_info["tor_routed"] = bool(route_info.get("tor_routed"))
    route_info["tor_circuit_id"] = None
    if feed and not locals().get("probed_unverified"):
        resolved_availability = await _mark_feed_available_if_needed(db, feed, resolved_availability)
    route_info["availability_status"] = resolved_availability
    return StreamResponse(**route_info)


@app.get("/api/proxy/preview")
async def proxy_shodan_preview(
    request: Request,
    feed_id: Optional[str] = Query(None, max_length=128),
    ip: Optional[str] = Query(None, max_length=64),
    port: Optional[int] = Query(None, ge=1, le=65535),
    refresh: bool = Query(False),
    db: AsyncSession = Depends(get_db),
):
    """
    Serve stored preview image bytes from SQLite (`camera_previews`) or fetch from Shodan
    (`https://www.shodan.io/host/{ip}/image?p={port}` with API fallback) and persist
    the validated image bytes into the database.
    """
    target_ip = ip
    target_port = port
    resolved_feed_id: Optional[str] = None

    if feed_id:
        safe_feed_id = validate_safe_identifier(feed_id, "feed_id")
        res = await db.execute(select(CameraFeedModel).where(CameraFeedModel.id == safe_feed_id))
        feed = res.scalar_one_or_none()
        if not feed:
            raise HTTPException(status_code=404, detail="Camera feed not found")
        target_ip = feed.ip
        target_port = feed.port
        resolved_feed_id = feed.id

    if not target_ip:
        raise HTTPException(status_code=400, detail="Missing target feed_id or ip")

    effective_port = int(target_port or 554)
    safe_ip = validate_camera_ip(target_ip, effective_port)
    logger.debug(
        f"[PREVIEW] Request feed_id={resolved_feed_id} target={safe_ip}:{effective_port} refresh={refresh}"
    )

    preview_security_headers = {
        "X-Content-Type-Options": "nosniff",
        "X-Tor-Routed": "false",
        "Content-Security-Policy": (
            "default-src 'none'; img-src 'self' data:; "
            "script-src 'none'; style-src 'none'; object-src 'none'; sandbox"
        ),
    }

    # 1. Serve persisted image bytes from SQLite unless refresh=true
    if not refresh:
        stored = await get_stored_preview(db, safe_ip, effective_port)
        if stored and stored.image_bytes:
            safe_stored_type = shodan_service._detect_valid_image_type(
                stored.image_bytes, stored.content_type or "image/jpeg"
            )
            if safe_stored_type:
                logger.debug(
                    f"[PREVIEW] DB HIT {safe_ip}:{effective_port} feed_id={resolved_feed_id} "
                    f"source={stored.source or 'shodan'} bytes={len(stored.image_bytes)} type={safe_stored_type}"
                )
                return Response(
                    content=stored.image_bytes,
                    status_code=200,
                    media_type=safe_stored_type,
                    headers={
                        **preview_security_headers,
                        "X-Preview-Source": f"database:{stored.source or 'shodan'}",
                    },
                )
            logger.debug(f"[PREVIEW] DB stored bytes failed image validation for {safe_ip}:{effective_port}")
        else:
            logger.debug(f"[PREVIEW] DB MISS for {safe_ip}:{effective_port} feed_id={resolved_feed_id} -> falling back to Shodan")
    else:
        logger.debug(f"[PREVIEW] Bypassing DB due to refresh=true for {safe_ip}:{effective_port}")

    # 2. Fetch from Shodan and persist image bytes into SQLite (rate-limited per client IP on cache misses)
    if not rate_limiter.check_bucket_rate(
        "shodan_preview_upstream", get_client_ip(request), max_requests=30, window=60.0
    ):
        return JSONResponse(
            status_code=429,
            content={"available": False, "detail": "Preview upstream rate limit reached. Please slow down."},
        )

    img_bytes, ctype, status_code = await shodan_service.fetch_shodan_screenshot(
        safe_ip, effective_port, force_refresh=refresh
    )
    logger.debug(
        f"[PREVIEW] Shodan fetch result for {safe_ip}:{effective_port}: status={status_code} "
        f"bytes={len(img_bytes) if img_bytes else 0} ctype={ctype}"
    )

    if status_code == 200 and img_bytes:
        try:
            await upsert_stored_preview(
                db,
                ip=safe_ip,
                port=effective_port,
                image_bytes=img_bytes,
                content_type=ctype,
                source="shodan",
                feed_id=resolved_feed_id,
            )
        except Exception as e:
            logger.warning(f"Failed to persist preview bytes for {safe_ip}:{effective_port}: {e}")

        return Response(
            content=img_bytes,
            status_code=200,
            media_type=ctype,
            headers={
                **preview_security_headers,
                "X-Preview-Source": "shodan",
            },
        )

    if status_code == 429:
        return JSONResponse(
            status_code=429,
            content={"available": False, "detail": "Shodan preview rate limit reached."},
        )

    if status_code == 403:
        return JSONResponse(
            status_code=403,
            content={
                "available": False,
                "reason": "upstream_forbidden",
                "detail": "Shodan blocked this server IP (403 Forbidden). Configure a Shodan API key with host access for API fallback.",
            },
        )

    return JSONResponse(
        status_code=404,
        content={"available": False, "detail": "No Shodan screenshot available for this target."},
    )


@app.get("/api/proxy/stream")
async def proxy_camera_stream(
    feed_id: Optional[str] = Query(None, max_length=128),
    url: Optional[str] = Query(None, max_length=2048),
    ip: Optional[str] = Query(None, max_length=64),
    port: Optional[int] = Query(None, ge=1, le=65535),
    db: AsyncSession = Depends(get_db)
):
    """
    Isolated Media Stream Proxy:
    - Validates target against SSRF and forbidden ports.
    - Never forwards HTML, JavaScript, SVG, or executable binaries to the client (Anti-Honeypot Protection).
    - If the camera responds with a Web Portal HTML page, automatically parses the HTML server-side
      to extract the embedded MJPEG/JPEG stream source and transmits only verified binary frames.
    """
    target_url = _clean_http_url(url) if url else None
    if target_url:
        target_url = validate_camera_url(target_url, allowed_schemes={"http", "https"})

    feed = None
    if feed_id:
        safe_feed_id = validate_safe_identifier(feed_id, "feed_id")
        res = await db.execute(select(CameraFeedModel).where(CameraFeedModel.id == safe_feed_id))
        feed = res.scalar_one_or_none()
        if feed:
            validate_camera_ip(feed.ip, feed.port)
            scheme = "https" if is_https_camera_port(feed.port) or (feed.rtsp_url and feed.rtsp_url.startswith("https://")) else "http"
            if _is_specific_http_stream_url(feed.screenshot_url, feed.port):
                target_url = _clean_http_url(feed.screenshot_url)
            elif _is_specific_http_stream_url(feed.rtsp_url, feed.port):
                target_url = _clean_http_url(feed.rtsp_url)
            else:
                # Auto-resolve live MJPEG or snapshot endpoint on the fly
                product_hint = f"{feed.product or ''} {feed.banner or ''}".strip()
                resolved = await rtsp_resolver.resolve_camera(feed.ip, feed.port, product_hint, feed.rtsp_url)
                if resolved.get("resolved") and resolved.get("stream_type") in ("mjpeg", "jpeg"):
                    target_url = _clean_http_url(resolved["stream_url"])
                    feed.screenshot_url = target_url
                    feed.rtsp_url = target_url
                    await db.commit()
                else:
                    target_url = f"{scheme}://{feed.ip}:{feed.port}/"
    elif not target_url and ip and port:
        safe_ip = validate_camera_ip(ip, port)
        scheme = "https" if port == 443 else "http"
        resolved = await rtsp_resolver.resolve_camera(safe_ip, port)
        if resolved.get("resolved") and resolved.get("stream_type") in ("mjpeg", "jpeg"):
            target_url = _clean_http_url(resolved["stream_url"])
        else:
            target_url = f"{scheme}://{safe_ip}:{port}/"

    if not target_url:
        raise HTTPException(status_code=400, detail="Missing target stream URL or feed_id")

    # Validate final target_url against SSRF
    target_url = validate_camera_url(target_url, allowed_schemes={"http", "https"})

    # Replace dynamic Mobotix/Axis COUNTER token with current timestamp so fresh frames are served
    if "COUNTER" in target_url:
        import time
        target_url = target_url.replace("COUNTER", str(int(time.time() * 1000)))

    candidates = [target_url]
    if target_url.startswith("https://") and (":443" in target_url or (feed_id and feed and feed.port == 443)):
        candidates.append(target_url.replace("https://", "http://", 1))

    async def _open_safe_camera_stream(cand_url: str):
        """Connect to camera URL with same-IP redirect validation (max 2 hops) and optional Tor routing."""
        verify_arg = get_legacy_ssl_context() if cand_url.startswith("https://") else False
        client_inst = await tor_service.create_http_client(
            cand_url,
            verify=verify_arg,
            timeout=10.0,
            follow_redirects=False,
            circuit_key=feed_id or cand_url,
        )
        curr_url = cand_url
        orig_host = (urlparse(cand_url).hostname or "").lower()
        try:
            for _ in range(3):
                req_obj = client_inst.build_request("GET", curr_url)
                resp_obj = await client_inst.send(req_obj, stream=True)
                if resp_obj.status_code in (301, 302, 303, 307, 308):
                    loc = resp_obj.headers.get("location", "")
                    await resp_obj.aclose()
                    if not loc:
                        break
                    next_url = urljoin(curr_url, loc)
                    next_parsed = urlparse(next_url)
                    if next_parsed.scheme not in ("http", "https") or (next_parsed.hostname or "").lower() != orig_host:
                        raise HTTPException(status_code=403, detail="SSRF Protection: Cross-host redirect from camera blocked")
                    curr_url = next_url
                    continue
                return client_inst, resp_obj, curr_url
            await client_inst.aclose()
            return None, None, curr_url
        except Exception:
            await client_inst.aclose()
            raise

    r = None
    client = None
    last_err = None

    for cand in candidates:
        try:
            client, r, target_url = await _open_safe_camera_stream(cand)
            if r is not None:
                break
        except HTTPException:
            raise
        except Exception as e:
            last_err = e
            err_msg = str(e).lower()
            if cand.startswith("https://") and any(k in err_msg for k in ["ssl", "record", "version", "handshake", "connect"]):
                logger.info(f"Port 443 SSL error on {cand} ({e}). Retrying with plaintext HTTP fallback...")
                continue
            break

    if not r or not client:
        logger.warning(f"Proxy stream error for {target_url}: {last_err}")
        if feed and not _is_demo_camera_target(feed.ip) and not _is_tor_exit_rejected_error(last_err):
            await _set_feed_availability(db, feed, "unavailable")
        raise HTTPException(status_code=502, detail=f"Failed to connect to camera endpoint: {str(last_err)}")

    try:
        ctype = r.headers.get("content-type", "image/jpeg")
        aiter = r.aiter_bytes()
        first_chunk = b""
        try:
            async for ch in aiter:
                if ch:
                    first_chunk = ch
                    break
        except Exception:
            first_chunk = b""

        # Check if upstream returned an HTML Web Portal instead of a binary media stream
        stripped_head = first_chunk.lstrip()[:128].lower()
        is_html_portal = (
            "text/html" in ctype.lower()
            or "application/xhtml" in ctype.lower()
            or stripped_head.startswith((b"<!doctype", b"<html", b"<head", b"<body", b"<script", b"<iframe"))
        )

        if is_html_portal:
            # Read up to 256 KB of the HTML portal server-side, close connection, and extract embedded stream source!
            html_bytes = bytearray(first_chunk[:262144])
            try:
                async for ch in aiter:
                    if len(html_bytes) + len(ch) > 262144:
                        html_bytes.extend(ch[: 262144 - len(html_bytes)])
                        break
                    html_bytes.extend(ch)
            except Exception:
                pass
            finally:
                await r.aclose()
                await client.aclose()

            html_text = html_bytes.decode("utf-8", errors="ignore")
            extracted = extract_stream_sources_from_html(html_text, target_url)

            # Try each extracted candidate stream URL on the same camera IP
            for cand_media_url in extracted.get("http_candidates", []):
                try:
                    c_client, c_resp, eff_media_url = await _open_safe_camera_stream(cand_media_url)
                    if not c_resp or not c_client:
                        continue
                    c_ctype = c_resp.headers.get("content-type", "image/jpeg")
                    c_iter = c_resp.aiter_bytes()
                    c_first = b""
                    async for ch in c_iter:
                        if ch:
                            c_first = ch
                            break
                    is_ok_media, _ = inspect_stream_chunk_safety(c_first, c_ctype)
                    if is_ok_media and c_resp.status_code == 200:
                        if feed:
                            feed.rtsp_url = eff_media_url
                            feed.screenshot_url = eff_media_url
                            await db.commit()
                        r = c_resp
                        client = c_client
                        ctype = c_ctype
                        first_chunk = c_first
                        aiter = c_iter
                        target_url = eff_media_url
                        is_html_portal = False
                        logger.info(f"[Portal Extractor] Extracted & verified live stream from web portal: {eff_media_url}")
                        break
                    else:
                        await c_resp.aclose()
                        await c_client.aclose()
                except Exception:
                    continue

            if is_html_portal:
                # Never forward HTML/JS to the browser!
                return JSONResponse(
                    status_code=415,
                    content={
                        "status": "isolated_web_portal",
                        "code_execution_blocked": True,
                        "portal_title": extracted.get("portal_title", "Camera Web Portal"),
                        "blocked_scripts_count": extracted.get("blocked_scripts_count", 0),
                        "detail": "Endpoint returned an HTML web portal with no unauthenticated video stream. Remote code execution blocked."
                    },
                    headers={
                        "X-Stream-Type": "web_ui",
                        "X-Camera-Status": "isolated_web_portal",
                        "X-Content-Type-Options": "nosniff",
                        "Cache-Control": "no-cache, no-store, must-revalidate",
                    }
                )

        # Verify binary media safety (blocks PE MZ, ELF, ZIP, SVG, HTML/Script honeypots)
        is_safe, safety_reason = inspect_stream_chunk_safety(first_chunk, ctype)
        if not is_safe:
            await r.aclose()
            await client.aclose()
            logger.warning(f"[HONEYPOT PROTECTION] Blocked unsafe stream payload from {target_url}: {safety_reason}")
            return JSONResponse(
                status_code=415,
                content={
                    "status": "blocked_unsafe_payload",
                    "code_execution_blocked": True,
                    "detail": safety_reason
                },
                headers={
                    "X-Content-Type-Options": "nosniff",
                    "Cache-Control": "no-cache, no-store, must-revalidate",
                }
            )

        # Force safe media Content-Type if camera sent generic header
        safe_media_type = ctype
        if "multipart/x-mixed-replace" not in ctype.lower() and not any(
            m in ctype.lower() for m in ("image/jpeg", "image/png", "image/gif", "image/webp", "video/")
        ):
            safe_media_type = "image/jpeg"

        if (
            feed
            and r.status_code == 200
            and first_chunk
            and (feed.availability_status or "unknown") != "available"
            and not _is_demo_camera_target(feed.ip)
        ):
            await _set_feed_availability(db, feed, "available")

        headers = {
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "X-Extracted-Stream-Source": target_url,
            "X-Tor-Routed": "true" if tor_service.enabled else "false",
            "Content-Disposition": 'inline; filename="camera_stream.jpg"',
            "Content-Security-Policy": (
                "default-src 'none'; img-src 'self' data:; media-src 'self'; "
                "script-src 'none'; style-src 'none'; object-src 'none'; sandbox"
            ),
        }

        async def stream_generator():
            max_bytes = 64 * 1024 * 1024  # 64 MB safety cap per stream session
            sent = len(first_chunk)
            try:
                if first_chunk:
                    yield first_chunk
                async for chunk in aiter:
                    sent += len(chunk)
                    if sent > max_bytes:
                        break
                    yield chunk
            except Exception:
                pass
            finally:
                await r.aclose()
                await client.aclose()

        return StreamingResponse(
            stream_generator(),
            status_code=r.status_code,
            media_type=safe_media_type,
            headers=headers
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.warning(f"Proxy stream processing error for {target_url}: {e}")
        raise HTTPException(status_code=502, detail=f"Failed to stream camera endpoint: {str(e)}")


@app.get("/api/proxy/web")
async def proxy_web_console(
    feed_id: Optional[str] = Query(None, max_length=128),
    url: Optional[str] = Query(None, max_length=2048),
    format: Optional[str] = Query(None, max_length=16),
    db: AsyncSession = Depends(get_db)
):
    """
    Isolated Camera Web Portal Source Extractor & Inspector (Anti-Honeypot Protection):
    NEVER executes or renders raw HTML, JavaScript, iframes, or plugins from the remote camera.
    Instead, fetches the portal source server-side, extracts any embedded video/snapshot stream URLs
    for direct screen transmission, and presents a sanitized, read-only source inspection report.
    """
    target_url = _clean_http_url(url) if url else None
    if target_url:
        target_url = validate_camera_url(target_url, allowed_schemes={"http", "https"})

    feed = None
    if feed_id:
        safe_feed_id = validate_safe_identifier(feed_id, "feed_id")
        res = await db.execute(select(CameraFeedModel).where(CameraFeedModel.id == safe_feed_id))
        feed = res.scalar_one_or_none()
        if feed:
            validate_camera_ip(feed.ip, feed.port)
            scheme = "https" if is_https_camera_port(feed.port) or (feed.rtsp_url and feed.rtsp_url.startswith("https://")) else "http"
            target_url = f"{scheme}://{feed.ip}:{feed.port}/"

    if not target_url:
        raise HTTPException(status_code=400, detail="Missing target URL or feed_id")

    target_url = validate_camera_url(target_url, allowed_schemes={"http", "https"})

    candidates = [target_url]
    if target_url.startswith("https://") and (":443" in target_url or (feed_id and feed and feed.port == 443)):
        candidates.append(target_url.replace("https://", "http://", 1))

    resp_status = 0
    resp_headers: Dict[str, str] = {}
    html_text = ""
    effective_url = target_url
    last_err = None

    for cand in candidates:
        verify_arg = get_legacy_ssl_context() if cand.startswith("https://") else False
        orig_host = (urlparse(cand).hostname or "").lower()
        try:
            async with await tor_service.create_http_client(
                cand,
                verify=verify_arg,
                timeout=6.0,
                follow_redirects=False,
                circuit_key=feed_id or cand,
            ) as client:
                curr = cand
                for _ in range(3):
                    async with client.stream("GET", curr) as r:
                        if r.status_code in (301, 302, 303, 307, 308):
                            loc = r.headers.get("location", "")
                            if loc:
                                nxt = urljoin(curr, loc)
                                np = urlparse(nxt)
                                if np.scheme in ("http", "https") and (np.hostname or "").lower() == orig_host:
                                    curr = nxt
                                    continue
                        resp_status = r.status_code
                        resp_headers = dict(r.headers)
                        buf = bytearray()
                        async for ch in r.aiter_bytes():
                            if len(buf) + len(ch) > 262144:
                                buf.extend(ch[: 262144 - len(buf)])
                                break
                            buf.extend(ch)
                        html_text = buf.decode("utf-8", errors="ignore")
                        effective_url = curr
                        break
                if resp_status > 0:
                    break
        except HTTPException:
            raise
        except Exception as e:
            last_err = e
            err_msg = str(e).lower()
            if cand.startswith("https://") and any(k in err_msg for k in ["ssl", "record", "version", "handshake", "connect"]):
                logger.info(f"Port 443 Web portal SSL error for {cand} ({e}). Retrying with plaintext HTTP fallback...")
                continue
            break

    strict_isolation_headers = {
        "Cache-Control": "no-cache, no-store, must-revalidate",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN",
        "Referrer-Policy": "no-referrer",
        "X-Tor-Routed": "true" if tor_service.enabled else "false",
        "Content-Security-Policy": (
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
            "script-src 'none'; object-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'; sandbox"
        )
    }

    if resp_status == 0:
        is_exit_blocked = _is_tor_exit_rejected_error(last_err)
        avail_val = (feed.availability_status if feed else None)
        if feed and not _is_demo_camera_target(feed.ip) and not is_exit_blocked:
            avail_val = await _set_feed_availability(db, feed, "unavailable")
        if format == "json":
            return JSONResponse(
                status_code=502,
                content={
                    "isolated": True,
                    "code_execution_blocked": True,
                    "reachable": False,
                    "tor_exit_rejected": is_exit_blocked,
                    "availability_status": avail_val,
                    "target_url": effective_url,
                    "detail": (
                        f"Port blocked by Tor exit policy — try rotating Tor circuit: {str(last_err)}"
                        if is_exit_blocked
                        else f"Camera web portal unreachable: {str(last_err)}"
                    ),
                },
                headers=strict_isolation_headers
            )
        safe_err = html.escape(str(last_err or "Connection timed out"))
        safe_target = html.escape(effective_url)
        return HTMLResponse(
            content=(
                "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Isolated Portal Gateway</title></head>"
                "<body style='background:#0b0f19;color:#94a3b8;font-family:monospace;padding:24px;text-align:center;'>"
                "<h3 style='color:#f87171;'>🛡️ Isolated Portal Gateway — Target Unreachable</h3>"
                f"<p>Target: <code>{safe_target}</code></p>"
                f"<p>Error: <code>{safe_err}</code></p>"
                "</body></html>"
            ),
            status_code=200,
            headers=strict_isolation_headers
        )

    # Statically parse the HTML source to extract candidate stream URLs without executing any code
    extracted = extract_stream_sources_from_html(html_text, effective_url)
    parsed_eff = urlparse(effective_url)
    cam_ip = parsed_eff.hostname or (feed.ip if feed else "")
    cam_port = parsed_eff.port or (feed.port if feed else (443 if parsed_eff.scheme == "https" else 80))
    is_https = (parsed_eff.scheme == "https")

    verified_stream_url = None
    verified_stream_type = None

    for cand_http in extracted.get("http_candidates", []):
        cp = urlparse(cand_http)
        c_path = (cp.path or "/") + (f"?{cp.query}" if cp.query else "")
        ok_c, resolved_c, stype_c = await rtsp_resolver.probe_http_path(
            cam_ip, cam_port, c_path, timeout=1.5, is_https=is_https
        )
        if ok_c:
            verified_stream_url = resolved_c
            verified_stream_type = stype_c
            if feed:
                feed.rtsp_url = resolved_c
                feed.screenshot_url = resolved_c
                await db.commit()
            break

    server_hdr = sanitize_text_field(resp_headers.get("server", "Unknown"), max_len=120)
    auth_hdr = sanitize_text_field(resp_headers.get("www-authenticate", "None"), max_len=120)
    avail_val = feed.availability_status if feed else None
    if (
        feed
        and 200 <= resp_status < 500
        and (feed.availability_status or "unknown") != "available"
        and not _is_demo_camera_target(feed.ip)
    ):
        avail_val = await _set_feed_availability(db, feed, "available")

    if format == "json":
        return JSONResponse(
            status_code=200,
            content={
                "isolated": True,
                "code_execution_blocked": True,
                "reachable": True,
                "availability_status": avail_val,
                "tor_routed": tor_service.enabled,
                "tor_circuit_id": None,
                "target_url": effective_url,
                "status_code": resp_status,
                "portal_title": extracted["portal_title"],
                "server_header": server_hdr,
                "auth_header": auth_hdr,
                "extracted_stream_url": verified_stream_url,
                "extracted_stream_type": verified_stream_type,
                "http_candidates": extracted["http_candidates"],
                "rtsp_candidates": extracted["rtsp_candidates"],
                "blocked_scripts_count": extracted["blocked_scripts_count"],
                "blocked_objects_count": extracted["blocked_objects_count"],
                "source_preview": extracted["raw_source_preview"],
            },
            headers=strict_isolation_headers
        )

    # Render a completely static, zero-JS Isolated Source & Stream Inspector HTML view
    safe_title = html.escape(extracted["portal_title"])
    safe_url = html.escape(effective_url)
    safe_server = html.escape(server_hdr)
    safe_auth = html.escape(auth_hdr)
    escaped_source = extracted["escaped_source_preview"] or "&lt;!-- Empty response body --&gt;"
    blocked_scripts = extracted["blocked_scripts_count"]
    blocked_objs = extracted["blocked_objects_count"]

    stream_section_html = ""
    if verified_stream_url:
        proxied_img_src = f"/api/proxy/stream?url={quote(verified_stream_url, safe='')}"
        safe_v_url = html.escape(verified_stream_url)
        stream_section_html = (
            "<div style='background:#111827;border:1px solid #10b981;border-radius:8px;padding:16px;margin-bottom:18px;'>"
            "<div style='color:#10b981;font-weight:700;margin-bottom:8px;'>✓ EXTRACTED LIVE MEDIA STREAM FROM PORTAL</div>"
            f"<div style='font-size:12px;color:#94a3b8;margin-bottom:10px;'>Source URL: <code>{safe_v_url}</code></div>"
            f"<img src='{proxied_img_src}' alt='Extracted Stream' style='max-width:100%;max-height:420px;border-radius:6px;border:1px solid #1e293b;display:block;margin:0 auto;'>"
            "</div>"
        )
    else:
        stream_section_html = (
            "<div style='background:#111827;border:1px solid #334155;border-radius:8px;padding:14px;margin-bottom:18px;color:#cbd5e1;font-size:13px;'>"
            "No unauthenticated direct video stream was found embedded in the portal HTML (authentication required by device firmware)."
            "</div>"
        )

    inspector_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Isolated Portal Inspector // {safe_title}</title>
</head>
<body style="background:#0b0f19;color:#e2e8f0;font-family:'Fira Code',monospace,sans-serif;padding:20px;margin:0;line-height:1.5;">
  <div style="max-width:960px;margin:0 auto;">
    <div style="background:rgba(16,185,129,0.12);border:1px solid rgba(16,185,129,0.4);color:#34d399;padding:12px 16px;border-radius:8px;margin-bottom:16px;font-size:13px;">
      <strong>🛡️ ANTI-HONEYPOT ISOLATION ACTIVE:</strong> Remote HTML rendering, JavaScript (<code>{blocked_scripts}</code> scripts), and embedded objects/iframes (<code>{blocked_objs}</code>) have been stripped and blocked from executing.
    </div>
    <h2 style="margin:0 0 8px 0;font-size:18px;color:#f8fafc;">{safe_title}</h2>
    <div style="font-size:12px;color:#94a3b8;margin-bottom:16px;">
      <span>Endpoint: <code>{safe_url}</code></span> &bull;
      <span>HTTP Status: <code>{resp_status}</code></span> &bull;
      <span>Server: <code>{safe_server}</code></span> &bull;
      <span>Auth Header: <code>{safe_auth}</code></span>
    </div>
    {stream_section_html}
    <div style="background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:14px;">
      <div style="font-size:12px;font-weight:700;color:#38bdf8;margin-bottom:8px;">SANITIZED PORTAL SOURCE CODE (READ-ONLY TEXT):</div>
      <pre style="margin:0;white-space:pre-wrap;word-break:break-all;font-size:11px;color:#94a3b8;max-height:380px;overflow-y:auto;"><code>{escaped_source}</code></pre>
    </div>
  </div>
</body>
</html>"""

    return HTMLResponse(content=inspector_html, status_code=200, headers=strict_isolation_headers)


@app.get("/api/streams/active")
async def get_active_streams():
    """Retrieve list of currently registered streaming paths from MediaMTX."""
    paths = await mediamtx_service.list_active_paths()
    return {"active_paths": paths}

@app.get("/api/streams/status/{stream_name}")
async def get_stream_status(
    stream_name: str,
    hls_audio: bool = Query(False),
    force_hls_fix: bool = Query(False),
):
    """Real-time streaming transmission telemetry and health check."""
    safe_name = validate_safe_identifier(stream_name, "stream_name")
    status_info = await mediamtx_service.get_path_status(safe_name, check_hls=hls_audio)
    tracks = status_info.get("tracks", [])
    raw_hls_crashed = bool(status_info.get("hls_crashed")) or (
        status_info.get("hls_status") == 500 and status_info.get("bytes_received", 0) > 16384
    )
    non_hls_video = mediamtx_service._has_non_hls_video(tracks)
    effective_force_fix = bool(force_hls_fix or raw_hls_crashed)
    if (
        hls_audio
        and status_info.get("ready")
        and (status_info.get("bytes_received", 0) > 0 or bool(tracks))
        and (effective_force_fix or mediamtx_service._needs_hls_sidecar(tracks))
    ):
        aac_info = await mediamtx_service.ensure_hls_aac_sidecar(
            safe_name, tracks, force_video_transcode=effective_force_fix
        )
        status_info.update(aac_info)

    hls_needs_transcode = bool(effective_force_fix or non_hls_video)
    aac_stream_path = status_info.get("aac_stream_path")
    if aac_stream_path:
        effective_hls_path = aac_stream_path
    elif status_info.get("hls_ready") and not hls_needs_transcode:
        effective_hls_path = safe_name
    else:
        effective_hls_path = None

    status_info["hls_needs_transcode"] = hls_needs_transcode
    status_info["effective_hls_path"] = effective_hls_path
    return status_info

@app.post("/api/streams/stop")
async def stop_stream_route(payload: Dict[str, Any]):
    """Terminate and release a camera stream from MediaMTX."""
    raw_name = payload.get("stream_name", "")
    stream_name = validate_safe_identifier(str(raw_name), "stream_name") if raw_name else ""
    if stream_name:
        await mediamtx_service.stop_stream(stream_name)
    return {"status": "stopped", "stream_name": stream_name}


_SAFE_HLS_FILE_RE = re.compile(r"^[a-zA-Z0-9_.\-]{1,128}$")


@app.get("/api/hls/{stream_path}/{file_name}")
async def proxy_hls_media(stream_path: str, file_name: str, request: Request):
    """
    Same-origin HLS proxy to MediaMTX (:8888).
    Eliminates Nginx /hls/ prefix-stripping, mixed-content blocks, CORS, and cookieCheck redirect loops.
    """
    safe_stream = validate_safe_identifier(stream_path, "stream_path")
    if not _SAFE_HLS_FILE_RE.match(file_name) or ".." in file_name:
        raise HTTPException(status_code=400, detail="Invalid HLS segment filename")
    try:
        content, status_code, headers = await mediamtx_service.proxy_hls_file(
            safe_stream, file_name, request.url.query or ""
        )
        return Response(content=content, status_code=status_code, headers=headers)
    except Exception as e:
        if settings.STREAM_DEBUG:
            logger.debug(f"[STREAM_DEBUG] HLS proxy error for {safe_stream}/{file_name}: {e}")
        raise HTTPException(status_code=502, detail="MediaMTX HLS gateway unreachable")


@app.api_route("/api/whep/{stream_path}", methods=["POST", "OPTIONS"])
async def proxy_whep_start(stream_path: str, request: Request):
    """Same-origin WebRTC WHEP offer/answer signaling proxy to MediaMTX (:8889)."""
    safe_stream = validate_safe_identifier(stream_path, "stream_path")
    body = await request.body()
    try:
        content, status_code, headers = await mediamtx_service.proxy_whep(
            request.method, safe_stream, None, body, dict(request.headers)
        )
        return Response(content=content, status_code=status_code, headers=headers)
    except Exception as e:
        if settings.STREAM_DEBUG:
            logger.debug(f"[STREAM_DEBUG] WHEP start proxy error for {safe_stream}: {e}")
        raise HTTPException(status_code=502, detail="MediaMTX WebRTC gateway unreachable")


@app.api_route("/api/whep/{stream_path}/{session_id}", methods=["PATCH", "DELETE", "OPTIONS"])
async def proxy_whep_session_route(stream_path: str, session_id: str, request: Request):
    """Same-origin WebRTC WHEP ICE-trickle (PATCH) and session teardown (DELETE) proxy."""
    safe_stream = validate_safe_identifier(stream_path, "stream_path")
    safe_session = validate_safe_identifier(session_id, "session_id")
    body = await request.body()
    try:
        content, status_code, headers = await mediamtx_service.proxy_whep(
            request.method, safe_stream, safe_session, body, dict(request.headers)
        )
        return Response(content=content, status_code=status_code, headers=headers)
    except Exception as e:
        if settings.STREAM_DEBUG:
            logger.debug(f"[STREAM_DEBUG] WHEP session proxy error for {safe_stream}/{safe_session}: {e}")
        raise HTTPException(status_code=502, detail="MediaMTX WebRTC gateway unreachable")

@app.post("/api/streams/resolve-rtsp", response_model=ResolveRtspResponse)
async def resolve_camera_rtsp(
    payload: ResolveRtspRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Vendor RTSP Profile & Resolver Engine:
    Probes vendor-specific subpaths and default credentials using fast socket DESCRIBE
    to discover working RTSP / HTTP video streams.
    """
    feed = None
    ip = payload.ip
    port = payload.port or 554
    product = sanitize_text_field(payload.product or "", max_len=200)
    current_url = payload.current_url or ""

    if payload.feed_id:
        safe_feed_id = validate_safe_identifier(payload.feed_id, "feed_id")
        res = await db.execute(select(CameraFeedModel).where(CameraFeedModel.id == safe_feed_id))
        feed = res.scalar_one_or_none()
        if not feed:
            raise HTTPException(status_code=404, detail="Feed ID not found")
        ip = feed.ip
        port = feed.port
        product = f"{product or feed.product or ''} {feed.banner or ''}".strip()
        current_url = payload.current_url or feed.rtsp_url or ""

    if not ip:
        raise HTTPException(status_code=400, detail="Missing target IP address or feed_id")

    ip = validate_camera_ip(ip, port)
    if current_url:
        current_url = validate_camera_url(current_url)

    resolve_result = await rtsp_resolver.resolve_camera(
        ip=ip,
        port=port,
        product=product,
        current_url=current_url,
        disconnect_check=request.is_disconnected
    )

    resolved_avail = feed.availability_status if feed else None
    if feed and resolve_result.get("resolved"):
        new_url = resolve_result["stream_url"]
        feed.rtsp_url = new_url
        if resolve_result.get("protocol") in ("http", "https"):
            feed.screenshot_url = new_url
        note_text = f"Auto-Resolved: {resolve_result.get('vendor', '').upper()} stream ({resolve_result.get('protocol')}). {resolve_result.get('message')}"
        feed.notes = note_text
        if resolve_result.get("auth") and resolve_result["auth"] != "unauthenticated":
            feed.auth_status = "default_creds"
        await db.commit()
        await db.refresh(feed)
        resolved_avail = feed.availability_status
        if not _is_demo_camera_target(ip) and (feed.availability_status or "unknown") != "available":
            resolved_avail = await _set_feed_availability(db, feed, "available")
    elif (
        feed
        and (resolve_result.get("hard_refused") is True or resolve_result.get("reachable") is False)
        and resolve_result.get("protocol") != "aborted"
        and not resolve_result.get("tor_exit_rejected")
        and not _is_demo_camera_target(ip)
    ):
        resolved_avail = await _set_feed_availability(db, feed, "unavailable")

    return ResolveRtspResponse(
        feed_id=payload.feed_id,
        resolved=resolve_result.get("resolved", False),
        protocol=resolve_result.get("protocol", "unknown"),
        stream_url=resolve_result.get("stream_url", current_url),
        vendor=resolve_result.get("vendor", "generic"),
        tested_count=resolve_result.get("tested_count", 0),
        auth=resolve_result.get("auth"),
        message=resolve_result.get("message", "Resolution completed."),
        tor_exit_rejected=bool(resolve_result.get("tor_exit_rejected")),
        availability_status=resolved_avail,
    )

@app.post("/api/streams/retry-default-creds", response_model=RetryCredentialsResponse)
async def retry_default_creds_route(
    payload: RetryCredentialsRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Retry connecting to RTSP stream with default credentials sourced from
    the vendor profiles in rtsp_resolver (VENDOR_RTSP_PROFILES).
    """
    feed = None
    ip = payload.ip
    port = payload.port or 554
    product = sanitize_text_field(payload.product or "", max_len=200)
    path = payload.path or ""

    if not path and payload.current_url:
        valid_curr = validate_camera_url(payload.current_url)
        parsed_curr = urlparse(valid_curr)
        path = parsed_curr.path + (f"?{parsed_curr.query}" if parsed_curr.query else "")

    if payload.feed_id:
        safe_feed_id = validate_safe_identifier(payload.feed_id, "feed_id")
        res = await db.execute(select(CameraFeedModel).where(CameraFeedModel.id == safe_feed_id))
        feed = res.scalar_one_or_none()
        if not feed:
            raise HTTPException(status_code=404, detail="Feed ID not found")
        ip = feed.ip
        port = feed.port
        product = f"{product or feed.product or ''} {feed.banner or ''}".strip()
        if not path and feed.rtsp_url:
            parsed_feed_url = urlparse(feed.rtsp_url)
            path = parsed_feed_url.path + (f"?{parsed_feed_url.query}" if parsed_feed_url.query else "")

    if not ip:
        raise HTTPException(status_code=400, detail="Missing target IP address or feed_id")

    ip = validate_camera_ip(ip, port)

    vendor_key = rtsp_resolver.detect_vendor_key(product)
    retry_ok, auth_url, used_cred = await rtsp_resolver.retry_rtsp_with_default_creds(
        ip=ip,
        port=port,
        path=path,
        product=product
    )

    if feed and retry_ok and used_cred:
        feed.rtsp_url = auth_url
        feed.auth_status = "default_creds"
        feed.notes = f"[Auto-Auth {vendor_key.upper()}] Authenticated with default credentials ({used_cred[0]}:{used_cred[1]})"
        await db.commit()
        await db.refresh(feed)

    creds_tried = rtsp_resolver.get_vendor_credentials(product)
    return RetryCredentialsResponse(
        feed_id=payload.feed_id,
        resolved=retry_ok,
        stream_url=auth_url if retry_ok else (feed.rtsp_url if feed else f"rtsp://{ip}:{port}{path}"),
        vendor=vendor_key,
        username=used_cred[0] if (retry_ok and used_cred) else None,
        auth_status="default_creds" if retry_ok else "unauthenticated",
        tested_count=len(creds_tried),
        message=f"Authenticated with {used_cred[0]}:{used_cred[1]}" if (retry_ok and used_cred) else "No default credentials matched"
    )

# ==========================================
# Shodan API Integration
# ==========================================

@app.get("/api/shodan/info")
async def get_shodan_info():
    """Retrieve Shodan API connection status and plan info."""
    return await shodan_service.get_account_info()

@app.post("/api/shodan/key")
async def update_shodan_key(
    payload: ShodanKeyRequest,
    request: Request,
    x_admin_token: Optional[str] = Header(None)
):
    """Set or update the Shodan API key dynamically (Admin Only)."""
    check_admin_token(x_admin_token, request)
    shodan_service.set_api_key(payload.api_key)
    account_info = await shodan_service.get_account_info()
    return {
        "status": "updated",
        "shodan": account_info
    }

@app.post("/api/shodan/search")
async def search_shodan(
    payload: ShodanSearchQuery,
    request: Request,
    x_admin_token: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db)
):
    """
    Search exposed camera directories & Shodan. (Admin Only)
    If import_to_db is True, newly discovered feeds are cached into SQLite.
    If extract_previews is also True, extracted screenshot image bytes are stored in `camera_previews`.
    """
    check_admin_token(x_admin_token, request)
    should_extract_previews = bool(payload.extract_previews and payload.import_to_db)
    skip_preview_eps = await get_stored_preview_endpoints(db) if should_extract_previews else None

    results = await shodan_service.search(
        query=sanitize_text_field(payload.query, max_len=250),
        limit=max(1, min(payload.limit, 10000)),
        mode=payload.mode,
        extract_previews=should_extract_previews,
        skip_preview_endpoints=skip_preview_eps,
    )

    preview_token = results.pop("_preview_token", None)
    imported_count = 0
    previews_saved_count = 0
    try:
        if payload.import_to_db and "results" in results and results["results"]:
            # Query all existing IDs, stream_paths, and (ip, port) pairs in 1 single fast query for O(1) lookup
            existing_res = await db.execute(
                select(CameraFeedModel.id, CameraFeedModel.stream_path, CameraFeedModel.ip, CameraFeedModel.port)
            )
            existing_ids = set()
            existing_paths = set()
            existing_endpoints = set()
            feed_id_by_ep = {}
            for row_id, row_path, row_ip, row_port in existing_res.all():
                if row_id:
                    existing_ids.add(row_id)
                if row_path:
                    existing_paths.add(row_path)
                if row_ip and row_port is not None:
                    ep = (row_ip, int(row_port))
                    existing_endpoints.add(ep)
                    if row_id:
                        feed_id_by_ep[ep] = row_id

            new_feeds = []
            discovered_eps = []
            for item in results["results"]:
                fid = sanitize_text_field(item.get("id", ""), max_len=64)
                fip = sanitize_text_field(item.get("ip", ""), max_len=45)
                fport = int(item.get("port", 554))
                fpath = sanitize_text_field(item.get("stream_path", ""), max_len=128) or f"cam_{fip.replace('.', '_')}_{fport}"
                if fip:
                    discovered_eps.append((fip, fport))

                if (
                    fid
                    and fip
                    and fid not in existing_ids
                    and fpath not in existing_paths
                    and (fip, fport) not in existing_endpoints
                ):
                    existing_ids.add(fid)
                    existing_paths.add(fpath)
                    existing_endpoints.add((fip, fport))
                    feed = CameraFeedModel(
                        id=fid,
                        ip=fip,
                        port=fport,
                        country_code=sanitize_text_field(item.get("country_code", "XX"), max_len=8) or "XX",
                        country_name=sanitize_text_field(item.get("country_name", "Unknown"), max_len=128) or "Unknown",
                        city=sanitize_text_field(item.get("city"), max_len=128) if item.get("city") else None,
                        latitude=float(item.get("latitude") or 0.0),
                        longitude=float(item.get("longitude") or 0.0),
                        org=sanitize_text_field(item.get("org", "Unknown"), max_len=255) or "Unknown",
                        isp=sanitize_text_field(item.get("isp"), max_len=255) if item.get("isp") else None,
                        asn=sanitize_text_field(item.get("asn"), max_len=64) if item.get("asn") else None,
                        product=sanitize_text_field(item.get("product", "Generic RTSP IP Camera"), max_len=255) or "Generic RTSP IP Camera",
                        rtsp_url=sanitize_text_field(item.get("rtsp_url", ""), max_len=500),
                        stream_path=fpath,
                        auth_status=sanitize_text_field(item.get("auth_status", "unauthenticated"), max_len=64) or "unauthenticated",
                        risk_level=sanitize_text_field(item.get("risk_level", "high"), max_len=32) or "high",
                        banner=item.get("banner", "")[:2000] if item.get("banner") else None,
                        last_seen=sanitize_text_field(item.get("last_seen"), max_len=64) if item.get("last_seen") else None,
                        tags_json=json.dumps([sanitize_text_field(str(t), max_len=40) for t in (item.get("tags") or [])[:15]]),
                        screenshot_url=sanitize_text_field(item.get("screenshot_url"), max_len=500) if item.get("screenshot_url") else None,
                        notes=sanitize_text_field(item.get("notes"), max_len=500) if item.get("notes") else None,
                        is_favorite=False
                    )
                    new_feeds.append(feed)

            # Batch insert in chunks of 1000 for rapid atomic commits
            if new_feeds:
                for i in range(0, len(new_feeds), 1000):
                    db.add_all(new_feeds[i:i + 1000])
                    await db.commit()
                imported_count = len(new_feeds)
                for nf in new_feeds:
                    feed_id_by_ep[(nf.ip, int(nf.port))] = nf.id
                logger.info(f"Successfully batch-imported {imported_count} new feeds into database.")

            if should_extract_previews and discovered_eps:
                token_previews = shodan_service.pop_import_previews_by_token(preview_token, discovered_eps)
                legacy_previews = shodan_service.pop_pending_import_previews(discovered_eps)

                batch_rows = []
                for (p_ip, p_port), (p_bytes, p_ctype, p_source) in token_previews.items():
                    batch_rows.append({
                        "ip": p_ip,
                        "port": p_port,
                        "image_bytes": p_bytes,
                        "content_type": p_ctype,
                        "source": p_source,
                        "feed_id": feed_id_by_ep.get((p_ip, p_port)),
                    })
                for (p_ip, p_port), (p_bytes, p_ctype) in legacy_previews.items():
                    if (p_ip, p_port) not in token_previews:
                        batch_rows.append({
                            "ip": p_ip,
                            "port": p_port,
                            "image_bytes": p_bytes,
                            "content_type": p_ctype,
                            "source": "shodan_api" if payload.mode == "api" else "live_scraper",
                            "feed_id": feed_id_by_ep.get((p_ip, p_port)),
                        })

                if batch_rows:
                    previews_saved_count = await upsert_stored_previews_batch(db, batch_rows)
                    logger.info(f"Stored {previews_saved_count} preview images in database during recon import.")
    finally:
        shodan_service.pop_import_previews_by_token(preview_token)
        shodan_service.pop_pending_import_previews()

    results["imported_to_db"] = imported_count
    results["previews_saved"] = previews_saved_count
    return results

# ==========================================
# Visual Context Classification Endpoints
# ==========================================

@app.get("/api/visual-contexts")
async def get_visual_contexts(db: AsyncSession = Depends(get_db)):
    """Return predefined visual context catalog with live DB counts and ML availability."""
    rows_res = await db.execute(
        select(CameraFeedModel.visual_context, func.count(CameraFeedModel.id))
        .group_by(CameraFeedModel.visual_context)
    )
    counts_by_slug: Dict[str, int] = {}
    unclassified_count = 0
    for slug, cnt in rows_res.all():
        if slug is None:
            unclassified_count = int(cnt or 0)
        else:
            counts_by_slug[str(slug)] = int(cnt or 0)

    catalog = []
    seen_slugs = set()
    for item in get_visual_context_catalog():
        cid = item["id"]
        seen_slugs.add(cid)
        catalog.append({
            "id": cid,
            "label": item["label"],
            "count": counts_by_slug.get(cid, 0),
        })
    for extra_slug, extra_cnt in sorted(counts_by_slug.items()):
        if extra_slug not in seen_slugs:
            catalog.append({
                "id": extra_slug,
                "label": get_visual_context_label(extra_slug),
                "count": extra_cnt,
            })

    return {
        "contexts": catalog,
        "unclassified_count": unclassified_count,
        "ml_available": visual_classifier.is_available(),
        "model": settings.VISUAL_CLASSIFIER_MODEL,
    }


@app.post("/api/admin/classify-previews")
async def classify_stored_previews(
    request: Request,
    limit: int = Query(200, ge=1, le=2000),
    force: bool = Query(False),
    x_admin_token: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db),
):
    """Classify stored preview screenshots using SigLIP 2 / CLIP (Admin Only)."""
    check_admin_token(x_admin_token, request)
    if not visual_classifier.is_available():
        raise HTTPException(
            status_code=501,
            detail="Visual classifier ML dependencies not installed. Install requirements-ml.txt or run scripts/classify_previews.py.",
        )

    stmt = (
        select(CameraFeedModel, CameraPreviewModel.image_bytes)
        .join(
            CameraPreviewModel,
            and_(
                CameraFeedModel.ip == CameraPreviewModel.ip,
                CameraFeedModel.port == CameraPreviewModel.port,
            ),
        )
    )
    if not force:
        stmt = stmt.where(CameraFeedModel.visual_context.is_(None))
    stmt = stmt.order_by(CameraFeedModel.id).limit(limit)

    res = await db.execute(stmt)
    rows = res.all()
    if not rows:
        return {"classified": 0, "counts": {}, "model": settings.VISUAL_CLASSIFIER_MODEL}

    raw_bytes_list = [r[1] for r in rows]
    preds = await asyncio.to_thread(visual_classifier.classify_bytes_batch, raw_bytes_list)

    from collections import Counter
    counts: Counter = Counter()
    for (feed_row, _), (ctx_slug, score) in zip(rows, preds):
        feed_row.visual_context = ctx_slug
        feed_row.visual_context_score = score
        counts[ctx_slug] += 1
    await db.commit()

    return {
        "classified": len(rows),
        "counts": dict(counts),
        "model": settings.VISUAL_CLASSIFIER_MODEL,
    }

# ==========================================
# Awareness & Education Content
# ==========================================

@app.get("/api/education/articles")
async def get_articles():
    """Retrieve educational articles on IoT camera exposure and threat landscape."""
    return get_education_articles()

@app.get("/api/education/checklist")
async def get_checklist():
    """Retrieve interactive hardening checklist."""
    return get_checklist_items()

# ==========================================
# Tor Anonymizer & Circuit Rotation Routes
# ==========================================

@app.get("/api/tor/status", response_model=TorStatusResponse)
async def get_tor_status(
    request: Request,
    verify_ip: bool = Query(False),
    x_admin_token: Optional[str] = Header(None),
):
    """
    Return Tor proxy status. Detailed relay/circuit telemetry (circuit_id, exit_ip,
    host/port bindings) is redacted unless valid Administrator credentials are provided.
    """
    is_admin = verify_admin_token_constant_time(x_admin_token)
    if is_admin:
        return await tor_service.get_status(verify_ip=verify_ip)

    st = await tor_service.get_status(verify_ip=False)
    public_msg = (
        "Tor Anonymizer ACTIVE"
        if (st["enabled"] and st["socks_alive"])
        else ("Tor Anonymizer enabled (offline)" if st["enabled"] else "Tor Proxy OFF (Direct)")
    )
    return TorStatusResponse(
        enabled=st["enabled"],
        auto_rotate=False,
        socks_host="hidden",
        socks_port=0,
        control_port=0,
        socks_alive=st["socks_alive"],
        tor_binary_installed=False,
        circuit_generation=0,
        circuit_id="hidden",
        last_rotated_at=None,
        exit_ip=None,
        exit_country=None,
        exit_isp=None,
        active_bridges=0,
        message=public_msg,
    )


@app.post("/api/tor/config", response_model=TorStatusResponse)
async def update_tor_config(
    req: TorConfigRequest,
    request: Request,
    x_admin_token: Optional[str] = Header(None),
):
    """Enable/disable Tor proxy routing or update SOCKS5/ControlPort settings (Admin Only)."""
    check_admin_token(x_admin_token, request)
    try:
        shodan_service.clear_preview_cache()
        return await tor_service.update_config(
            enabled=req.enabled,
            auto_rotate=req.auto_rotate,
            socks_host=req.socks_host,
            socks_port=req.socks_port,
            control_port=req.control_port,
            control_password=req.control_password,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@app.post("/api/tor/rotate", response_model=TorStatusResponse)
async def rotate_tor_circuit(
    request: Request,
    verify_ip: bool = Query(False),
    x_admin_token: Optional[str] = Header(None),
):
    """Rotate the active Tor exit circuit (Admin Only)."""
    check_admin_token(x_admin_token, request)
    shodan_service.clear_preview_cache()
    await tor_service.rotate_circuit(reason="manual_api", verify_ip=verify_ip)
    return await tor_service.get_status(verify_ip=verify_ip)


# ==========================================
# Health Check
# ==========================================

@app.get("/api/health")
async def health_check():
    mtx_alive = await mediamtx_service.is_running()
    tor_alive = await tor_service.check_socks_alive()
    return {
        "status": "healthy",
        "backend": "online",
        "mediamtx_alive": mtx_alive,
        "shodan_configured": bool(shodan_service.api_key),
        "tor_enabled": tor_service.enabled,
        "tor_socks_alive": tor_alive,
    }

# ==========================================
# Mount Static Frontend
# ==========================================

static_path = settings.STATIC_DIR
if os.path.exists(static_path):
    app.mount("/", StaticFiles(directory=static_path, html=True), name="frontend")
