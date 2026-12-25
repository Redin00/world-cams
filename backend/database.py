import json
import logging
from pathlib import Path
from datetime import datetime, timezone
from typing import AsyncGenerator, List, Optional, Dict, Any, Set, Tuple

from sqlalchemy import (
    Column, String, Integer, Float, Text, Boolean, DateTime, LargeBinary,
    select, func, or_, and_, delete, tuple_, text
)
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base

from backend.config import settings
from backend.security import sanitize_text_field

logger = logging.getLogger("worldcams.database")

Base = declarative_base()

class CameraFeedModel(Base):
    __tablename__ = "camera_feeds"

    id = Column(String(64), primary_key=True, index=True)
    ip = Column(String(45), index=True, nullable=False)
    port = Column(Integer, default=554, index=True)
    country_code = Column(String(8), index=True, default="XX")
    country_name = Column(String(128), default="Unknown")
    city = Column(String(128), nullable=True)
    latitude = Column(Float, default=0.0)
    longitude = Column(Float, default=0.0)
    org = Column(String(255), index=True, default="Unknown")
    isp = Column(String(255), nullable=True)
    asn = Column(String(64), nullable=True)
    product = Column(String(255), index=True, default="Generic RTSP IP Camera")
    rtsp_url = Column(Text, nullable=False)
    stream_path = Column(String(128), unique=True, index=True, nullable=False)
    auth_status = Column(String(64), index=True, default="unauthenticated")
    risk_level = Column(String(32), index=True, default="high")
    banner = Column(Text, nullable=True)
    last_seen = Column(String(64), nullable=True)
    tags_json = Column(Text, default="[]")
    screenshot_url = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)
    is_favorite = Column(Boolean, default=False, index=True)
    availability_status = Column(String(32), default="unknown", index=True)  # unknown, available, unavailable
    availability_checked_at = Column(String(64), nullable=True)
    visual_context = Column(String(64), nullable=True, index=True)
    visual_context_score = Column(Float, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        tags = []
        try:
            if self.tags_json:
                tags = json.loads(self.tags_json)
        except Exception:
            tags = []

        return {
            "id": self.id,
            "ip": self.ip,
            "port": self.port,
            "country_code": sanitize_text_field(self.country_code, 8) or "XX",
            "country_name": sanitize_text_field(self.country_name, 128) or "Unknown",
            "city": sanitize_text_field(self.city, 128) if self.city else None,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "org": sanitize_text_field(self.org, 255) or "Unknown",
            "isp": sanitize_text_field(self.isp, 255) if self.isp else None,
            "asn": sanitize_text_field(self.asn, 64) if self.asn else None,
            "product": sanitize_text_field(self.product, 255) or "Generic RTSP IP Camera",
            "rtsp_url": self.rtsp_url,
            "stream_path": self.stream_path,
            "auth_status": self.auth_status,
            "risk_level": self.risk_level,
            "banner": self.banner,
            "last_seen": self.last_seen,
            "tags": tags,
            "screenshot_url": self.screenshot_url,
            "notes": sanitize_text_field(self.notes, 2000) if self.notes else None,
            "is_favorite": self.is_favorite,
            "availability_status": self.availability_status or "unknown",
            "availability_checked_at": self.availability_checked_at,
            "visual_context": self.visual_context,
            "visual_context_score": self.visual_context_score,
            "hls_url": f"{settings.effective_hls_url}/{self.stream_path}",
            "webrtc_url": f"{settings.effective_whep_url}/{self.stream_path}"
        }


class CameraPreviewModel(Base):
    __tablename__ = "camera_previews"

    ip = Column(String(45), primary_key=True, index=True)
    port = Column(Integer, primary_key=True, index=True)
    feed_id = Column(String(64), index=True, nullable=True)
    image_bytes = Column(LargeBinary, nullable=False)
    content_type = Column(String(64), default="image/jpeg", nullable=False)
    source = Column(String(32), default="shodan", nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


async def get_stored_preview(
    db: AsyncSession, ip: str, port: int
) -> Optional[CameraPreviewModel]:
    """Fetch stored preview image bytes for an (ip, port) endpoint."""
    res = await db.execute(
        select(CameraPreviewModel).where(
            CameraPreviewModel.ip == str(ip),
            CameraPreviewModel.port == int(port),
        )
    )
    return res.scalar_one_or_none()


async def upsert_stored_previews_batch(
    db: AsyncSession,
    items: List[Dict[str, Any]],
    chunk_size: int = 100,
) -> int:
    """
    Batch insert or update preview image bytes in SQLite (`camera_previews`).
    Deduplicates by (ip, port) and commits in chunks for fast imports.
    """
    if not items:
        return 0

    now = datetime.now(timezone.utc)
    deduped: Dict[Tuple[str, int], Dict[str, Any]] = {}
    for item in items:
        img_bytes = item.get("image_bytes")
        ip_val = item.get("ip")
        port_val = item.get("port")
        if not img_bytes or not ip_val or port_val is None:
            continue
        key = (str(ip_val), int(port_val))
        existing = deduped.get(key)
        feed_id = item.get("feed_id") or (existing.get("feed_id") if existing else None)
        deduped[key] = {
            "ip": key[0],
            "port": key[1],
            "feed_id": feed_id,
            "image_bytes": img_bytes,
            "content_type": item.get("content_type") or "image/jpeg",
            "source": item.get("source") or "shodan",
            "updated_at": now,
        }

    rows = list(deduped.values())
    if not rows:
        return 0

    for i in range(0, len(rows), max(1, int(chunk_size))):
        chunk = rows[i:i + max(1, int(chunk_size))]
        stmt = sqlite_insert(CameraPreviewModel).values(chunk)
        stmt = stmt.on_conflict_do_update(
            index_elements=["ip", "port"],
            set_={
                "feed_id": func.coalesce(stmt.excluded.feed_id, CameraPreviewModel.feed_id),
                "image_bytes": stmt.excluded.image_bytes,
                "content_type": stmt.excluded.content_type,
                "source": stmt.excluded.source,
                "updated_at": stmt.excluded.updated_at,
            },
        )
        await db.execute(stmt)
        await db.commit()

    return len(rows)


async def upsert_stored_preview(
    db: AsyncSession,
    ip: str,
    port: int,
    image_bytes: bytes,
    content_type: str = "image/jpeg",
    source: str = "shodan",
    feed_id: Optional[str] = None,
) -> None:
    """Insert or update preview image bytes in SQLite."""
    await upsert_stored_previews_batch(
        db,
        [
            {
                "ip": ip,
                "port": port,
                "image_bytes": image_bytes,
                "content_type": content_type,
                "source": source,
                "feed_id": feed_id,
            }
        ],
    )


async def get_stored_preview_endpoints(db: AsyncSession) -> Set[Tuple[str, int]]:
    """Return the set of (ip, port) pairs that already have stored preview bytes."""
    res = await db.execute(select(CameraPreviewModel.ip, CameraPreviewModel.port))
    return {(row[0], int(row[1])) for row in res.all() if row[0] and row[1] is not None}


async def get_stored_preview_endpoints_for_ips(
    db: AsyncSession, ips: List[str]
) -> Set[Tuple[str, int]]:
    """Return stored (ip, port) preview endpoints scoped to a batch of IPs."""
    unique_ips = sorted({str(ip) for ip in ips if ip})
    if not unique_ips:
        return set()
    endpoints: Set[Tuple[str, int]] = set()
    for i in range(0, len(unique_ips), 500):
        chunk = unique_ips[i:i + 500]
        res = await db.execute(
            select(CameraPreviewModel.ip, CameraPreviewModel.port).where(
                CameraPreviewModel.ip.in_(chunk)
            )
        )
        for row in res.all():
            if row[0] and row[1] is not None:
                endpoints.add((row[0], int(row[1])))
    return endpoints


async def delete_stored_previews_for_endpoints(
    db: AsyncSession, endpoints: List[Tuple[str, int]]
) -> None:
    """Delete stored previews matching the given (ip, port) endpoints."""
    clean = [(str(ip), int(port)) for ip, port in endpoints if ip and port is not None]
    if not clean:
        return
    for i in range(0, len(clean), 500):
        chunk = clean[i:i + 500]
        await db.execute(
            delete(CameraPreviewModel).where(
                tuple_(CameraPreviewModel.ip, CameraPreviewModel.port).in_(chunk)
            )
        )
    await db.commit()

engine = create_async_engine(settings.DATABASE_URL, echo=False)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()

async def init_db():
    """Create database schema and apply additive column migrations safely."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        res = await conn.execute(text("PRAGMA table_info(camera_feeds)"))
        existing_cols = {row[1] for row in res.fetchall()}
        if "availability_status" not in existing_cols:
            await conn.execute(
                text("ALTER TABLE camera_feeds ADD COLUMN availability_status VARCHAR(32) DEFAULT 'unknown'")
            )
            await conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_camera_feeds_availability_status ON camera_feeds (availability_status)")
            )
        if "availability_checked_at" not in existing_cols:
            await conn.execute(
                text("ALTER TABLE camera_feeds ADD COLUMN availability_checked_at VARCHAR(64)")
            )
        if "visual_context" not in existing_cols:
            await conn.execute(
                text("ALTER TABLE camera_feeds ADD COLUMN visual_context VARCHAR(64)")
            )
            await conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_camera_feeds_visual_context ON camera_feeds (visual_context)")
            )
        if "visual_context_score" not in existing_cols:
            await conn.execute(
                text("ALTER TABLE camera_feeds ADD COLUMN visual_context_score FLOAT")
            )
