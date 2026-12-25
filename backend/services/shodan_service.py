import time
import asyncio
import base64
import ipaddress
import logging
import uuid
import json
import re
import urllib.parse
from collections import OrderedDict
from typing import Optional, Dict, Any, List, Tuple, Set
import httpx
from bs4 import BeautifulSoup
from fastapi import HTTPException

from backend.config import settings, get_legacy_ssl_context
from backend.security import (
    is_https_camera_port,
    is_web_camera_port,
    inspect_stream_chunk_safety,
    validate_camera_ip,
    validate_camera_url,
    extract_stream_sources_from_html,
)
from backend.services.tor_service import tor_service

logger = logging.getLogger("worldcams.recon")

class CameraReconService:
    """
    Zero-Credit Live Camera Reconnaissance & Scraper Engine.
    Scrapes exposed IP cameras directly without consuming Shodan API query credits.
    Enriches targets with real-time GeoIP coordinates, ISP, and live video stream paths.
    """
    def __init__(self):
        self.api_key: Optional[str] = settings.SHODAN_API_KEY
        self.session_cookie: Optional[str] = getattr(settings, "SHODAN_SESSION_COOKIE", None)
        self.base_url = "https://api.shodan.io"
        self.web_base_url = "https://www.shodan.io"
        self.internetdb_base_url = "https://internetdb.shodan.io"
        self._last_request_time: float = 0.0
        self._rate_limit_interval: float = 1.05
        self._rate_lock: asyncio.Lock = asyncio.Lock()
        # In-memory TTL cache for Shodan screenshots: (ip, port) -> (expires_at, status_code, bytes, content_type)
        self._preview_cache: OrderedDict[Tuple[str, int], Tuple[float, int, Optional[bytes], str]] = OrderedDict()
        self._preview_cache_max = 500
        self._preview_inflight: Dict[Tuple[str, int, bool], asyncio.Task] = {}
        self._internetdb_cache: OrderedDict[str, Tuple[float, Set[int]]] = OrderedDict()
        self._internetdb_cache_max = 500
        self._internetdb_inflight: Dict[str, asyncio.Task] = {}
        self._preview_pace_lock: asyncio.Lock = asyncio.Lock()
        self._last_preview_fetch_ts: float = 0.0
        self._preview_min_interval: float = 0.45
        self._preview_direct_client: Optional[httpx.AsyncClient] = None
        self._web_preview_direct_blocked_until: float = 0.0
        self._pending_import_previews: Dict[Tuple[str, int], Tuple[bytes, str]] = {}
        self._pending_import_previews_by_token: Dict[str, Dict[Tuple[str, int], Tuple[bytes, str, str]]] = {}
        self.headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5"
        }

    def set_api_key(self, key: str):
        self.api_key = key.strip() if key else None

    async def _wait_for_rate_limit(self):
        async with self._rate_lock:
            now = time.monotonic()
            elapsed = now - self._last_request_time
            if elapsed < self._rate_limit_interval:
                delay = self._rate_limit_interval - elapsed
                await asyncio.sleep(delay)
            self._last_request_time = time.monotonic()

    async def get_account_info(self) -> Dict[str, Any]:
        """Fetch actual Shodan account verification status."""
        if not self.api_key:
            return {
                "active": False,
                "configured": False,
                "message": "No Shodan API key configured."
            }

        try:
            await self._wait_for_rate_limit()
            async with await tor_service.create_http_client(self.base_url, verify=True, timeout=8.0) as client:
                res = await client.get(f"{self.base_url}/api-info", params={"key": self.api_key})
                if res.status_code == 200:
                    return {
                        "active": True,
                        "configured": True,
                        "message": "API key verified and active."
                    }
                else:
                    return {
                        "active": False,
                        "configured": True,
                        "error": f"HTTP {res.status_code}",
                        "message": "Invalid or expired API key."
                    }
        except HTTPException as he:
            return {
                "active": False,
                "configured": True,
                "error": f"HTTP {he.status_code}",
                "message": he.detail
            }
        except Exception as e:
            return {
                "active": False,
                "configured": True,
                "error": str(e),
                "message": f"Connection error: {e}"
            }

    async def search(
        self,
        query: str = "port:554",
        limit: int = 8000,
        mode: str = "scraper",
        extract_previews: bool = False,
        skip_preview_endpoints: Optional[Set[Tuple[str, int]]] = None,
    ) -> Dict[str, Any]:
        """
        Execute live camera reconnaissance using web scrapers or official Shodan API.
        Supports retrieving up to 8,000+ camera targets and optionally extracting
        screenshot image bytes for database persistence.
        """
        # If user explicitly forces paid API mode:
        if mode == "api":
            return await self._search_paid_shodan_api(
                query,
                limit,
                extract_previews=extract_previews,
                skip_preview_endpoints=skip_preview_endpoints,
            )

        # Default & primary engine: Zero-Credit Live Scraper
        logger.info(
            f"Executing Live Camera Scrape for query: '{query}' (limit: {limit}, extract_previews: {extract_previews})..."
        )
        scrape_result = await self._scrape_live_cameras(
            query,
            limit,
            extract_previews=extract_previews,
            skip_preview_endpoints=skip_preview_endpoints,
        )

        if scrape_result.get("total", 0) > 0:
            return scrape_result

        # If scraper returned 0 or failed, fallback to local lab dataset
        logger.info("Scraper returned 0 targets; serving matching feeds from Lab dataset...")
        demo_res = self._search_demo_dataset(query, limit)
        demo_res["notice"] = "Live search completed. Showing matching feeds from local reconnaissance dataset."
        return demo_res

    def _register_search_previews(
        self, preview_map: Dict[Tuple[str, int], Tuple[bytes, str, str]]
    ) -> Optional[str]:
        """Store batch-extracted previews under an isolated token for `/api/shodan/search`."""
        if not preview_map:
            return None
        token = uuid.uuid4().hex
        self._pending_import_previews_by_token[token] = preview_map
        for (ip, port), (img_bytes, ctype, _) in preview_map.items():
            self._pending_import_previews[(str(ip), int(port))] = (img_bytes, ctype)
        return token

    async def _scrape_live_cameras(
        self,
        query: str,
        limit: int = 20,
        extract_previews: bool = False,
        skip_preview_endpoints: Optional[Set[Tuple[str, int]]] = None,
    ) -> Dict[str, Any]:
        """
        Multi-source scraper:
        1. Insecam exposed camera directory (Axis, Mobotix, Panasonic, Foscam, Bosch, Sony, or by Country).
        2. Shodan Web Facet (if accessible or if session cookie present).
        3. Batch GeoIP enrichment (ip-api.com).
        4. Optional screenshot image-bytes extraction (direct HTTP/MJPEG snapshot + Shodan preview).
        """
        extracted_targets = []

        # Step 1: Scrape live camera directory
        insecam_targets = await self._scrape_insecam(query, limit)
        extracted_targets.extend(insecam_targets)

        # Step 2: If we need more targets, scrape Shodan web facet
        if len(extracted_targets) < limit:
            shodan_facet_targets = await self._scrape_shodan_web(query, limit - len(extracted_targets))
            extracted_targets.extend(shodan_facet_targets)

        if not extracted_targets:
            return {"source": "scraper", "total": 0, "results": []}

        # Deduplicate by IP
        unique_targets = {}
        for t in extracted_targets:
            if t["ip"] not in unique_targets:
                unique_targets[t["ip"]] = t
        target_list = list(unique_targets.values())[:limit]

        # Step 3: Batch GeoIP Enrichment for exact Lat/Lon, Country, City, ISP
        ips_to_enrich = [t["ip"] for t in target_list]
        geo_map = await self._batch_geoip(ips_to_enrich)

        # Step 4: Build normalized CameraFeed objects
        final_feeds = []
        for t in target_list:
            ip = t["ip"]
            geo = geo_map.get(ip, {})
            port = t.get("port", 8080)
            product = t.get("product") or "Generic IP Camera"

            country_code = geo.get("countryCode") or t.get("country_code") or "XX"
            country_name = geo.get("country") or t.get("country_name") or "Unknown"
            city = geo.get("city") or t.get("city") or "Unknown City"
            lat = geo.get("lat") or t.get("lat") or 0.0
            lon = geo.get("lon") or t.get("lon") or 0.0
            org = geo.get("org") or geo.get("isp") or t.get("org") or "Surveillance Provider"
            asn = geo.get("as", "")

            feed_id = f"live-{ip.replace('.', '-')}-{port}"
            stream_path = f"live_{ip.replace('.', '_')}_{port}"

            if is_https_camera_port(port):
                stream_url = t.get("stream_url") or f"https://{ip}:{port}/"
                screenshot = t.get("screenshot_url") or f"https://{ip}:{port}/"
            elif is_web_camera_port(port):
                stream_url = t.get("stream_url") or f"http://{ip}:{port}/"
                screenshot = t.get("screenshot_url") or f"http://{ip}:{port}/"
            else:
                stream_url = t.get("stream_url") or f"rtsp://{ip}:{port}/onvif1"
                screenshot = t.get("screenshot_url") or "https://images.unsplash.com/photo-1557597774-9d273605dfa9?w=600&auto=format&fit=crop&q=80"

            final_feeds.append({
                "id": feed_id,
                "ip": ip,
                "port": port,
                "country_code": country_code,
                "country_name": country_name,
                "city": city,
                "latitude": lat,
                "longitude": lon,
                "org": org,
                "isp": geo.get("isp", org),
                "asn": asn,
                "product": product,
                "rtsp_url": stream_url,
                "stream_path": stream_path,
                "auth_status": "unauthenticated",
                "risk_level": "critical" if port == 554 else "high",
                "banner": f"HTTP/1.1 200 OK\r\nServer: {product}\r\nIP: {ip}:{port}\r\nExposure: Live Camera Feed",
                "last_seen": "2026-10-15T19:20:00Z",
                "tags": ["scraped", "live", "camera", product.split()[0].lower()],
                "screenshot_url": screenshot,
                "notes": f"Discovered via Live Camera Scraper without API key. Stream active on port {port}.",
                "is_favorite": False
            })

        preview_map: Dict[Tuple[str, int], Tuple[bytes, str, str]] = {}
        if extract_previews and final_feeds:
            await self._extract_previews_for_feeds(
                final_feeds,
                preview_map,
                skip_endpoints=skip_preview_endpoints,
                max_live_probes=60,
                max_shodan_probes=30,
                budget_s=25.0,
            )

        res_payload: Dict[str, Any] = {
            "source": "live_scraper",
            "total": len(final_feeds),
            "results": final_feeds,
            "facets": {},
            "previews_extracted": len(preview_map),
            "message": f"Successfully scraped and Geo-enriched {len(final_feeds)} live camera feeds without Shodan API query credits."
        }
        token = self._register_search_previews(preview_map)
        if token:
            res_payload["_preview_token"] = token
        return res_payload

    async def _scrape_insecam(self, query: str, limit: int = 20) -> List[Dict[str, Any]]:
        """Scrape camera directory based on vendor or country."""
        q_lower = query.lower()
        url = "http://www.insecam.org/en/byrating/"

        # Check vendor in query
        if "axis" in q_lower:
            url = "http://www.insecam.org/en/bytype/Axis/"
        elif "mobotix" in q_lower:
            url = "http://www.insecam.org/en/bytype/Mobotix/"
        elif "panasonic" in q_lower:
            url = "http://www.insecam.org/en/bytype/Panasonic/"
        elif "foscam" in q_lower:
            url = "http://www.insecam.org/en/bytype/Foscam/"
        elif "bosch" in q_lower:
            url = "http://www.insecam.org/en/bytype/Bosch/"
        elif "sony" in q_lower:
            url = "http://www.insecam.org/en/bytype/Sony/"
        elif "dlink" in q_lower:
            url = "http://www.insecam.org/en/bytype/DLink/"
        
        # Check country code in query (e.g. country:US, country:IT, DE)
        country_match = re.search(r'country:([a-zA-Z]{2})', query, re.IGNORECASE)
        if country_match:
            code = country_match.group(1).upper()
            url = f"http://www.insecam.org/en/bycountry/{code}/"

        results = []
        try:
            async with await tor_service.create_http_client(
                url, verify=True, timeout=10.0, follow_redirects=True
            ) as client:
                res = await client.get(url, headers=self.headers)
                if res.status_code == 200:
                    soup = BeautifulSoup(res.text, "html.parser")
                    cards = soup.find_all("div", class_="thumbnail-item")
                    for card in cards:
                        img = card.find("img")
                        src = (img.get("src") or img.get("data-src") or "").strip() if img else ""
                        title = img.get("title", "") if img else ""

                        # Extract IP and port from image source
                        m = re.search(r'(https?)://([^:/]+)(?::(\d+))?', src, re.IGNORECASE)
                        if m:
                            scheme_insecam = m.group(1).lower()
                            ip = m.group(2)
                            port = int(m.group(3)) if m.group(3) else (443 if scheme_insecam == "https" else 80)

                            # Determine product from title
                            product = "Generic RTSP IP Cam"
                            for vendor in ["Panasonic", "Mobotix", "Axis", "Foscam", "Bosch", "Sony", "D-Link", "Hikvision", "Dahua"]:
                                if vendor.lower() in title.lower():
                                    product = f"{vendor} Network Camera"
                                    break

                            results.append({
                                "ip": ip,
                                "port": port,
                                "product": product,
                                "stream_url": src,
                                "screenshot_url": src
                            })
                            if len(results) >= limit:
                                break
        except HTTPException:
            raise
        except Exception as e:
            logger.warning(f"Insecam scraper notice: {e}")

        return results

    async def _scrape_shodan_web(self, query: str, limit: int = 15) -> List[Dict[str, Any]]:
        """Scrape Shodan web facet endpoint."""
        url = f"https://www.shodan.io/search/facet?query={urllib.parse.quote(query)}&facet=ip"
        headers = dict(self.headers)
        if self.session_cookie:
            headers["Cookie"] = f"polito={self.session_cookie}"

        results = []
        try:
            await self._wait_for_rate_limit()
            async with await tor_service.create_http_client(
                url, verify=True, timeout=10.0, follow_redirects=True
            ) as client:
                res = await client.get(url, headers=headers)
                if res.status_code == 200 and "/limit" not in str(res.url):
                    soup = BeautifulSoup(res.text, "html.parser")
                    links = soup.find_all("a", class_="text-dark")
                    detected_port = 554
                    port_m = re.search(r'port:(\d+)', query)
                    if port_m:
                        detected_port = int(port_m.group(1))

                    for link in links:
                        strong = link.find("strong")
                        if strong:
                            ip = strong.text.strip()
                            if ip and not any(r["ip"] == ip for r in results):
                                default_s_url = (
                                    f"https://{ip}:{detected_port}/" if is_https_camera_port(detected_port)
                                    else (f"http://{ip}:{detected_port}/" if is_web_camera_port(detected_port) else f"rtsp://{ip}:{detected_port}/live")
                                )
                                results.append({
                                    "ip": ip,
                                    "port": detected_port,
                                    "product": "Exposed IP Camera" if is_web_camera_port(detected_port) else "RTSP Exposed Camera",
                                    "stream_url": default_s_url
                                })
                                if len(results) >= limit:
                                    break
        except HTTPException:
            raise
        except Exception as e:
            logger.warning(f"Shodan web facet scraper notice: {e}")

        return results

    async def _batch_geoip(self, ips: List[str]) -> Dict[str, Dict[str, Any]]:
        """Resolve IP coordinates, ISP, country, city via batch GeoIP."""
        if not ips:
            return {}
        geo_map = {}
        try:
            async with await tor_service.create_http_client(
                "http://ip-api.com/batch", verify=True, timeout=8.0
            ) as client:
                res = await client.post("http://ip-api.com/batch", json=ips[:100])
                if res.status_code == 200:
                    for entry in res.json():
                        if entry.get("status") == "success":
                            geo_map[entry.get("query")] = entry
        except HTTPException:
            raise
        except Exception as e:
            logger.warning(f"Batch GeoIP lookup notice: {e}")
        return geo_map

    async def _search_paid_shodan_api(
        self,
        query: str,
        limit: int,
        extract_previews: bool = False,
        skip_preview_endpoints: Optional[Set[Tuple[str, int]]] = None,
    ) -> Dict[str, Any]:
        """Query via paid Shodan REST API with multi-page retrieval support for up to 8,000+ targets."""
        if not self.api_key:
            return {
                "source": "error",
                "total": 0,
                "results": [],
                "error": "Shodan API Key is not configured. Please add your API key in Settings or .env"
            }

        target_limit = max(1, min(limit, 10000))
        all_matches = []
        total_available = 0
        facets = {}
        page = 1
        # Shodan returns 100 results per page
        max_pages = (target_limit + 99) // 100

        async def _build_api_result(matches_slice: List[Dict[str, Any]], total_cnt: int, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
            preview_map: Dict[Tuple[str, int], Tuple[bytes, str, str]] = {}
            parsed = [
                self._parse_shodan_match(
                    m,
                    extract_previews=extract_previews,
                    preview_sink=preview_map,
                    skip_preview_endpoints=skip_preview_endpoints,
                )
                for m in matches_slice
            ]
            if extract_previews and parsed:
                await self._extract_previews_for_feeds(
                    parsed,
                    preview_map,
                    skip_endpoints=skip_preview_endpoints,
                    max_live_probes=40,
                    max_shodan_probes=15,
                    budget_s=18.0,
                )
            res_dict: Dict[str, Any] = {
                "source": "shodan_api",
                "total": total_cnt if total_cnt > 0 else len(parsed),
                "results": parsed,
                "facets": facets,
                "previews_extracted": len(preview_map),
            }
            if extra:
                res_dict.update(extra)
            token = self._register_search_previews(preview_map)
            if token:
                res_dict["_preview_token"] = token
            return res_dict

        try:
            async with await tor_service.create_http_client(self.base_url, verify=True, timeout=30.0) as client:
                url = f"{self.base_url}/shodan/host/search"

                while page <= max_pages:
                    params = {
                        "key": self.api_key,
                        "query": query,
                        "page": page
                    }
                    if page == 1:
                        params["facets"] = "country:10,org:10,port:10"

                    await self._wait_for_rate_limit()
                    res = await client.get(url, params=params)

                    if res.status_code == 200:
                        data = res.json()
                        total_available = data.get("total", 0)
                        if page == 1:
                            facets = data.get("facets", {})

                        matches = data.get("matches", [])
                        if not matches:
                            break

                        all_matches.extend(matches)
                        logger.info(f"Shodan page {page}/{max_pages} fetched ({len(matches)} items). Accumulated: {len(all_matches)}/{min(total_available, target_limit)}")

                        if len(all_matches) >= target_limit or len(all_matches) >= total_available:
                            break

                        page += 1
                    elif res.status_code == 429:
                        logger.warning(f"Shodan 429 Rate Limit on page {page}. Backing off 2s...")
                        await asyncio.sleep(2.0)
                        continue
                    elif res.status_code in (401, 403):
                        if not all_matches:
                            return {
                                "source": "error",
                                "total": 0,
                                "results": [],
                                "error": f"Shodan API Authentication/Credits Error (HTTP {res.status_code}): {res.text}"
                            }
                        break
                    else:
                        if not all_matches:
                            return {
                                "source": "error",
                                "total": 0,
                                "results": [],
                                "error": f"Shodan API returned HTTP {res.status_code}: {res.text}"
                            }
                        break

                return await _build_api_result(
                    all_matches[:target_limit],
                    total_available,
                    {"message": f"Retrieved {min(len(all_matches), target_limit)} feeds via Shodan API (total matches in Shodan: {total_available})."},
                )
        except HTTPException:
            raise
        except Exception as e:
            if all_matches:
                return await _build_api_result(
                    all_matches[:target_limit],
                    len(all_matches[:target_limit]),
                    {"notice": f"Search partially completed before network notice: {e}"},
                )
            return {"source": "error", "total": 0, "results": [], "error": str(e)}

    def _parse_shodan_match(
        self,
        match: Dict[str, Any],
        extract_previews: bool = False,
        preview_sink: Optional[Dict[Tuple[str, int], Tuple[bytes, str, str]]] = None,
        skip_preview_endpoints: Optional[Set[Tuple[str, int]]] = None,
    ) -> Dict[str, Any]:
        ip = match.get("ip_str", "127.0.0.1")
        port = match.get("port", 554)
        loc = match.get("location", {})
        org = match.get("org", "Unknown")

        # Extract embedded base64 screenshot if returned by Shodan API search match
        ep = (str(ip), int(port))
        if extract_previews and not (skip_preview_endpoints and ep in skip_preview_endpoints):
            sc = (match.get("opts") or {}).get("screenshot") or match.get("screenshot")
            if isinstance(sc, dict):
                b64_raw = sc.get("data") or ""
                if isinstance(b64_raw, str) and b64_raw:
                    if b64_raw.startswith("data:") and ";base64," in b64_raw:
                        b64_raw = b64_raw.split(";base64,", 1)[1]
                    try:
                        decoded = base64.b64decode(b64_raw, validate=False)
                        safe_ctype = self._detect_valid_image_type(decoded, str(sc.get("mime") or "image/jpeg"))
                        if safe_ctype:
                            self._put_preview_cache(ep, 200, decoded, safe_ctype, 1800.0)
                            if preview_sink is not None:
                                preview_sink[ep] = (decoded, safe_ctype, "shodan_api")
                            else:
                                self._pending_import_previews[ep] = (decoded, safe_ctype)
                    except Exception:
                        pass

        return {
            "id": f"shodan-{ip.replace('.', '-')}-{port}",
            "ip": ip,
            "port": port,
            "country_code": loc.get("country_code", "XX"),
            "country_name": loc.get("country_name", "Unknown"),
            "city": loc.get("city", "Unknown"),
            "latitude": loc.get("latitude", 0.0),
            "longitude": loc.get("longitude", 0.0),
            "org": org,
            "isp": match.get("isp", org),
            "asn": match.get("asn", ""),
            "product": match.get("product", "Exposed IP Camera"),
            "rtsp_url": f"https://{ip}:{port}/" if is_https_camera_port(port) else (f"http://{ip}:{port}/" if is_web_camera_port(port) else f"rtsp://{ip}:{port}/onvif1"),
            "stream_path": f"shodan_{ip.replace('.', '_')}_{port}",
            "auth_status": "unauthenticated",
            "risk_level": "critical",
            "banner": match.get("data", "")[:800],
            "last_seen": match.get("timestamp", "2026-10-15T19:00:00Z"),
            "tags": match.get("tags", ["camera", "rtsp"]),
            "screenshot_url": f"https://{ip}:{port}/" if is_https_camera_port(port) else (f"http://{ip}:{port}/" if is_web_camera_port(port) else "https://images.unsplash.com/photo-1557597774-9d273605dfa9?w=600&auto=format&fit=crop&q=80"),
            "notes": f"Imported via Shodan API on port {port}.",
            "is_favorite": False
        }

    def _search_demo_dataset(self, query: str, limit: int) -> Dict[str, Any]:
        from pathlib import Path
        sample_path = Path(settings.SAMPLE_DATA_PATH)
        feeds = []
        if sample_path.exists():
            with open(sample_path, "r", encoding="utf-8") as f:
                feeds = json.load(f)

        terms = [t.lower().replace('"', '').replace("'", "") for t in query.split() if t]
        matched = []
        for feed in feeds:
            feed_text = f"{feed.get('product', '')} {feed.get('org', '')} {feed.get('country_name', '')} {feed.get('banner', '')} {feed.get('port', '')}".lower()
            if not terms or any(term in feed_text for term in terms):
                matched.append(feed)

        if not matched:
            matched = feeds

        return {
            "source": "lab_dataset",
            "total": len(matched),
            "results": matched[:limit],
            "message": "Results served from local reconnaissance dataset."
        }

    @staticmethod
    def _detect_valid_image_type(data: bytes, raw_ctype: str) -> Optional[str]:
        """Verify binary payload is a genuine raster image (JPEG/PNG/GIF/WebP) and return safe Content-Type."""
        if not data or len(data) < 12:
            return None
        is_safe, _ = inspect_stream_chunk_safety(data[:512], raw_ctype)
        if not is_safe:
            return None
        if data.startswith(b"\xff\xd8\xff"):
            return "image/jpeg"
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            return "image/png"
        if data.startswith((b"GIF87a", b"GIF89a")):
            return "image/gif"
        if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            return "image/webp"
        return None

    def _put_preview_cache(
        self, key: Tuple[str, int], status_code: int, data: Optional[bytes], ctype: str, ttl: float
    ) -> None:
        self._preview_cache[key] = (time.monotonic() + ttl, status_code, data, ctype)
        self._preview_cache.move_to_end(key)
        while len(self._preview_cache) > self._preview_cache_max:
            self._preview_cache.popitem(last=False)

    def clear_preview_cache(self) -> None:
        self._preview_cache.clear()
        self._web_preview_direct_blocked_until = 0.0

    def clear_internetdb_cache(self) -> None:
        self._internetdb_cache.clear()

    def _put_internetdb_cache(self, ip: str, ports: Set[int], ttl: float = 120.0) -> None:
        self._internetdb_cache[str(ip)] = (time.monotonic() + ttl, ports)
        self._internetdb_cache.move_to_end(str(ip))
        while len(self._internetdb_cache) > self._internetdb_cache_max:
            self._internetdb_cache.popitem(last=False)

    async def check_internetdb_port(
        self,
        ip: str,
        port: int,
        base_url_override: Optional[str] = None,
    ) -> Optional[str]:
        """
        Query Shodan InternetDB (free, no API key required) for an IP's open ports.
        Returns:
        - "available"   if Shodan InternetDB reports `port` open on `ip`
        - "unavailable" if Shodan returns 404 or does not list `port` in `ports`
        - None          if inconclusive (non-public IP, network error, 429, or 5xx)
        """
        clean_ip = str(ip or "").strip().strip("[]")
        if not clean_ip:
            return None

        base_idb = (base_url_override or self.internetdb_base_url).rstrip("/")
        if not base_url_override and base_idb == "https://internetdb.shodan.io":
            try:
                ip_obj = ipaddress.ip_address(clean_ip)
                if (
                    ip_obj.is_private
                    or ip_obj.is_loopback
                    or ip_obj.is_link_local
                    or ip_obj.is_multicast
                    or ip_obj.is_unspecified
                    or ip_obj.is_reserved
                ):
                    return None
            except ValueError:
                return None

        target_port = int(port)
        if not base_url_override:
            cached = self._internetdb_cache.get(clean_ip)
            if cached:
                exp, ports_set = cached
                if time.monotonic() < exp:
                    self._internetdb_cache.move_to_end(clean_ip)
                    return "available" if target_port in ports_set else "unavailable"
                self._internetdb_cache.pop(clean_ip, None)

        inflight = None if base_url_override else self._internetdb_inflight.get(clean_ip)
        if inflight is not None:
            ports_set = await inflight
            if ports_set is None:
                return None
            return "available" if target_port in ports_set else "unavailable"

        async def _query_idb() -> Optional[Set[int]]:
            url = f"{base_idb}/{urllib.parse.quote(clean_ip, safe='')}"
            try:
                client = self._get_preview_direct_client()
                resp = await client.get(
                    url,
                    headers={
                        "User-Agent": self.headers["User-Agent"],
                        "Accept": "application/json",
                    },
                    timeout=2.5,
                )
                if resp.status_code == 404:
                    if not base_url_override:
                        self._put_internetdb_cache(clean_ip, set(), ttl=120.0)
                    return set()
                if resp.status_code != 200:
                    return None
                data = resp.json()
                raw_ports = data.get("ports") or []
                parsed_ports: Set[int] = set()
                for p in raw_ports:
                    try:
                        parsed_ports.add(int(p))
                    except (ValueError, TypeError):
                        pass
                if not base_url_override:
                    self._put_internetdb_cache(clean_ip, parsed_ports, ttl=120.0)
                return parsed_ports
            except Exception as e:
                logger.debug(f"InternetDB lookup notice for {clean_ip}:{target_port}: {e}")
                return None

        if base_url_override:
            ports_res = await _query_idb()
        else:
            task = asyncio.create_task(_query_idb())
            self._internetdb_inflight[clean_ip] = task
            try:
                ports_res = await task
            finally:
                self._internetdb_inflight.pop(clean_ip, None)

        if ports_res is None:
            return None
        return "available" if target_port in ports_res else "unavailable"

    def pop_pending_import_previews(
        self, endpoints: Optional[List[Tuple[str, int]]] = None
    ) -> Dict[Tuple[str, int], Tuple[bytes, str]]:
        """Retrieve and clear any screenshot bytes extracted from Shodan API search results."""
        if endpoints is None:
            items = dict(self._pending_import_previews)
            self._pending_import_previews.clear()
            return items
        matched: Dict[Tuple[str, int], Tuple[bytes, str]] = {}
        for ep in endpoints:
            val = self._pending_import_previews.pop(ep, None)
            if val is not None:
                matched[ep] = val
        return matched

    def pop_import_previews_by_token(
        self,
        token: Optional[str],
        endpoints: Optional[List[Tuple[str, int]]] = None,
    ) -> Dict[Tuple[str, int], Tuple[bytes, str, str]]:
        """Retrieve and remove token-scoped preview bytes extracted during a recon search."""
        if not token:
            return {}
        scoped = self._pending_import_previews_by_token.pop(token, None) or {}
        if endpoints is None:
            return scoped
        wanted = {(str(ip), int(port)) for ip, port in endpoints}
        return {ep: val for ep, val in scoped.items() if ep in wanted}

    def _try_slice_mjpeg_frame(
        self,
        buf: bytearray,
        boundary: Optional[str],
        stream_ended: bool = False,
    ) -> Optional[Tuple[bytes, str]]:
        """Extract the first valid JPEG frame from a buffered multipart/MJPEG stream."""
        soi = buf.find(b"\xff\xd8\xff")
        if soi == -1:
            return None

        if boundary:
            markers = []
            raw_b = boundary.strip().strip('"').strip("'")
            if raw_b:
                markers.append(b"--" + raw_b.encode("latin-1", "ignore"))
                stripped_b = raw_b.lstrip("-")
                if stripped_b and stripped_b != raw_b:
                    markers.append(b"--" + stripped_b.encode("latin-1", "ignore"))
            for marker in markers:
                b_idx = buf.find(marker, soi + 3)
                if b_idx != -1:
                    frame = bytes(buf[soi:b_idx]).rstrip(b"\r\n")
                    safe_ctype = self._detect_valid_image_type(frame, "image/jpeg")
                    if safe_ctype:
                        return frame, safe_ctype

        if not boundary or stream_ended:
            eoi = buf.rfind(b"\xff\xd9", soi + 3) if stream_ended else buf.find(b"\xff\xd9", soi + 3)
            if eoi != -1:
                frame = bytes(buf[soi:eoi + 2])
                safe_ctype = self._detect_valid_image_type(frame, "image/jpeg")
                if safe_ctype:
                    return frame, safe_ctype
        return None

    async def _fetch_http_snapshot_once(
        self,
        cand_url: str,
        timeout_s: float = 4.5,
        allow_html_extract: bool = True,
    ) -> Optional[Tuple[bytes, str]]:
        """
        Safely fetch a single verified raster image (static JPEG/PNG/GIF/WebP, first frame of
        an MJPEG stream, or embedded portal snapshot) from an HTTP/HTTPS camera URL.
        Follows Tor routing when enabled and enforces SSRF/honeypot protections.
        """
        try:
            curr_url = validate_camera_url(cand_url, allowed_schemes={"http", "https"})
        except HTTPException:
            return None

        parsed_orig = urllib.parse.urlparse(curr_url)
        orig_host = (parsed_orig.hostname or "").lower()
        req_headers = {
            "User-Agent": self.headers["User-Agent"],
            "Accept": "image/avif,image/webp,image/apng,image/*,multipart/x-mixed-replace;q=0.8,*/*;q=0.5",
        }
        verify_arg = get_legacy_ssl_context() if curr_url.startswith("https://") else False

        client = await tor_service.create_http_client(
            curr_url,
            verify=verify_arg,
            timeout=timeout_s,
            follow_redirects=False,
            circuit_key=f"scrape-{orig_host}",
        )
        try:
            # Handle up to 2 strictly same-host redirects manually
            for _ in range(3):
                req_obj = client.build_request("GET", curr_url, headers=req_headers)
                resp = await client.send(req_obj, stream=True)
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location", "")
                    await resp.aclose()
                    if not loc:
                        return None
                    next_url = urllib.parse.urljoin(curr_url, loc)
                    np = urllib.parse.urlparse(next_url)
                    if np.scheme not in ("http", "https") or (np.hostname or "").lower() != orig_host:
                        return None
                    curr_url = validate_camera_url(next_url, allowed_schemes={"http", "https"})
                    continue
                break
            else:
                return None

            try:
                if resp.status_code != 200:
                    return None

                ctype = (resp.headers.get("content-type") or "").lower()
                is_mjpeg = "multipart/x-mixed-replace" in ctype
                if is_mjpeg:
                    m_bound = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', ctype, re.IGNORECASE)
                    boundary = (m_bound.group(1) or m_bound.group(2)) if m_bound else None
                    buf = bytearray()
                    max_mjpeg_bytes = 1_572_864
                    aiter = resp.aiter_bytes()
                    deadline = time.monotonic() + max(timeout_s, 3.0)
                    stream_ended = False
                    while len(buf) < max_mjpeg_bytes and time.monotonic() < deadline:
                        has_soi_eoi = False
                        soi = buf.find(b"\xff\xd8\xff")
                        if soi != -1 and buf.find(b"\xff\xd9", soi + 3) != -1:
                            has_soi_eoi = True
                        chunk_timeout = 0.8 if has_soi_eoi else max(0.4, deadline - time.monotonic())
                        try:
                            chunk = await asyncio.wait_for(aiter.__anext__(), timeout=chunk_timeout)
                        except StopAsyncIteration:
                            stream_ended = True
                            break
                        except asyncio.TimeoutError:
                            stream_ended = True
                            break
                        if not chunk:
                            continue
                        buf.extend(chunk[: max_mjpeg_bytes - len(buf)])
                        sliced = self._try_slice_mjpeg_frame(buf, boundary, stream_ended=False)
                        if sliced:
                            return sliced
                        # Reject HTML/script portals disguised with multipart header
                        head_low = bytes(buf[:256]).lstrip().lower()
                        if head_low.startswith((b"<!doctype", b"<html", b"<script", b"<svg", b"mz", b"\x7felf")):
                            return None
                    return self._try_slice_mjpeg_frame(buf, boundary, stream_ended=True)

                # Static image, HTML web portal, or generic binary stream
                is_html = "text/html" in ctype or "application/xhtml" in ctype
                max_read = 131_072 if is_html else 2_097_152
                buf = bytearray()
                first_checked = False
                async for chunk in resp.aiter_bytes():
                    if not chunk:
                        continue
                    if not first_checked:
                        first_checked = True
                        stripped = chunk.lstrip()[:128].lower()
                        if stripped.startswith((b"<!doctype", b"<html", b"<head", b"<body")):
                            is_html = True
                            max_read = 131_072
                    buf.extend(chunk[: max_read - len(buf)])
                    if len(buf) >= max_read:
                        break
            finally:
                await resp.aclose()
        except HTTPException as he:
            if he.status_code == 503:
                raise
            return None
        except Exception:
            return None
        finally:
            await client.aclose()

        raw_bytes = bytes(buf)
        if not raw_bytes:
            return None

        if is_html:
            if not allow_html_extract:
                return None
            portal_info = extract_stream_sources_from_html(
                raw_bytes.decode("utf-8", errors="ignore"), curr_url
            )
            for sub_url in (portal_info.get("http_candidates") or [])[:2]:
                res = await self._fetch_http_snapshot_once(
                    sub_url, timeout_s=min(timeout_s, 3.5), allow_html_extract=False
                )
                if res:
                    return res
            return None

        safe_ctype = self._detect_valid_image_type(raw_bytes, ctype)
        if safe_ctype:
            return raw_bytes, safe_ctype
        return None

    async def _fetch_live_camera_frame(
        self, ip: str, port: int, candidate_urls: List[str]
    ) -> Optional[Tuple[bytes, str]]:
        """Validate target IP/port and probe candidate HTTP(S) URLs for live camera image bytes."""
        try:
            validate_camera_ip(ip, port)
        except HTTPException:
            return None

        seen: Set[str] = set()
        candidates: List[str] = []
        for raw_u in candidate_urls:
            u = (raw_u or "").replace("&amp;", "&").strip()
            if not u or "images.unsplash.com" in u or u in seen:
                continue
            if not u.startswith(("http://", "https://")):
                continue
            seen.add(u)
            candidates.append(u)
            if u.startswith("https://"):
                http_alt = u.replace("https://", "http://", 1)
                if http_alt not in seen:
                    seen.add(http_alt)
                    candidates.append(http_alt)

        for cand in candidates[:3]:
            res = await self._fetch_http_snapshot_once(cand, timeout_s=4.5, allow_html_extract=True)
            if res:
                return res
        return None

    async def _extract_previews_for_feeds(
        self,
        feeds: List[Dict[str, Any]],
        preview_map: Dict[Tuple[str, int], Tuple[bytes, str, str]],
        skip_endpoints: Optional[Set[Tuple[str, int]]] = None,
        max_live_probes: int = 60,
        max_shodan_probes: int = 30,
        budget_s: float = 25.0,
    ) -> None:
        """
        Populate `preview_map[(ip, port)] = (image_bytes, content_type, source)` for feeds
        that do not already have stored/extracted previews, within bounded concurrency and time.
        Never invokes paid Shodan `/shodan/host/{ip}` API fallback during batch scraping.
        """
        deadline = time.monotonic() + max(1.0, float(budget_s))

        def _should_skip(ip: str, port: int) -> bool:
            ep = (str(ip), int(port))
            return ep in preview_map or bool(skip_endpoints and ep in skip_endpoints)

        # Phase 1: Concurrent live HTTP / MJPEG snapshot extraction for HTTP camera targets
        live_jobs: List[Tuple[str, int, List[str]]] = []
        for f in feeds:
            ip = str(f.get("ip") or "").strip()
            if not ip:
                continue
            port = int(f.get("port") or 554)
            if _should_skip(ip, port):
                continue

            cand_urls: List[str] = []
            for key_u in ("screenshot_url", "rtsp_url"):
                val_u = str(f.get(key_u) or "").strip()
                if val_u.startswith(("http://", "https://")) and "images.unsplash.com" not in val_u:
                    cand_urls.append(val_u)
            if not cand_urls and is_web_camera_port(port):
                scheme = "https" if is_https_camera_port(port) else "http"
                cand_urls.append(f"{scheme}://{ip}:{port}/")

            if cand_urls:
                live_jobs.append((ip, port, cand_urls))
            if len(live_jobs) >= max_live_probes:
                break

        if live_jobs and time.monotonic() < deadline:
            sem = asyncio.Semaphore(6)

            async def _run_live_job(j_ip: str, j_port: int, j_urls: List[str]) -> None:
                if time.monotonic() >= deadline:
                    return
                async with sem:
                    if time.monotonic() >= deadline:
                        return
                    frame = await self._fetch_live_camera_frame(j_ip, j_port, j_urls)
                    if frame:
                        img_bytes, ctype = frame
                        ep = (j_ip, j_port)
                        preview_map[ep] = (img_bytes, ctype, "live_scraper")
                        self._put_preview_cache(ep, 200, img_bytes, ctype, 1800.0)

            await asyncio.gather(*(_run_live_job(ip, p, urls) for ip, p, urls in live_jobs))

        # Phase 2: Paced Shodan web screenshot fallback (`www.shodan.io/host/{ip}/image?p={port}`, no API credit spend)
        if max_shodan_probes <= 0 or time.monotonic() >= deadline:
            return
        if time.monotonic() < self._web_preview_direct_blocked_until:
            return

        shodan_count = 0
        for f in feeds:
            if shodan_count >= max_shodan_probes or time.monotonic() >= deadline:
                break
            ip = str(f.get("ip") or "").strip()
            if not ip:
                continue
            port = int(f.get("port") or 554)
            if _should_skip(ip, port):
                continue

            shodan_count += 1
            img_bytes, ctype, status_code = await self.fetch_shodan_screenshot(
                ip, port, allow_api_fallback=False
            )
            if status_code == 200 and img_bytes:
                preview_map[(ip, port)] = (img_bytes, ctype, "shodan")
            elif status_code in (403, 429):
                break

    async def aclose(self) -> None:
        if self._preview_direct_client is not None and not self._preview_direct_client.is_closed:
            await self._preview_direct_client.aclose()
            self._preview_direct_client = None

    def _get_preview_direct_client(self) -> httpx.AsyncClient:
        if self._preview_direct_client is None or self._preview_direct_client.is_closed:
            self._preview_direct_client = httpx.AsyncClient(
                verify=True,
                timeout=httpx.Timeout(8.0, connect=4.0),
                follow_redirects=False,
                limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
            )
        return self._preview_direct_client

    async def _fetch_screenshot_via_shodan_api(
        self, ip: str, port: int
    ) -> Tuple[Optional[bytes], str, int]:
        """
        Fallback to the official Shodan REST API (/shodan/host/{ip}) when www.shodan.io
        blocks VPS datacenter IPs with 403 Forbidden. Caches screenshots for all ports
        present on the host banner.
        """
        if not self.api_key:
            logger.debug(f"[PREVIEW] Shodan API fallback skipped for {ip}:{port} (SHODAN_API_KEY not configured) -> 403")
            return None, "", 403

        host_url = f"{self.base_url.rstrip('/')}/shodan/host/{urllib.parse.quote(str(ip), safe='')}"
        try:
            await self._wait_for_rate_limit()
            client = self._get_preview_direct_client()
            resp = await client.get(host_url, params={"key": self.api_key})
            logger.debug(f"[PREVIEW] Shodan API GET {host_url} -> HTTP {resp.status_code}")

            if resp.status_code == 429:
                return None, "", 429
            if resp.status_code in (401, 403):
                return None, "", 403
            if resp.status_code == 404:
                self._put_preview_cache((str(ip), int(port)), 404, None, "", 300.0)
                return None, "", 404
            if resp.status_code != 200:
                return None, "", 404

            payload = resp.json()
            matched: Optional[Tuple[bytes, str]] = None
            for item in payload.get("data") or []:
                item_port = item.get("port")
                sc = (item.get("opts") or {}).get("screenshot") or item.get("screenshot")
                if not isinstance(sc, dict):
                    continue
                b64_raw = sc.get("data") or ""
                if not isinstance(b64_raw, str) or not b64_raw:
                    continue
                if b64_raw.startswith("data:") and ";base64," in b64_raw:
                    b64_raw = b64_raw.split(";base64,", 1)[1]
                try:
                    decoded = base64.b64decode(b64_raw, validate=False)
                except Exception:
                    continue
                mime_hint = str(sc.get("mime") or "image/jpeg")
                safe_ctype = self._detect_valid_image_type(decoded, mime_hint)
                if not safe_ctype:
                    continue
                if item_port is not None:
                    try:
                        p_int = int(item_port)
                        self._put_preview_cache((str(ip), p_int), 200, decoded, safe_ctype, 1800.0)
                        if p_int == int(port):
                            matched = (decoded, safe_ctype)
                    except (ValueError, TypeError):
                        pass

            if matched:
                return matched[0], matched[1], 200

            self._put_preview_cache((str(ip), int(port)), 404, None, "", 300.0)
            return None, "", 404
        except HTTPException:
            raise
        except Exception as e:
            logger.debug(f"Shodan API screenshot fallback notice for {ip}:{port}: {e}")
            return None, "", 403

    async def fetch_shodan_screenshot(
        self,
        ip: str,
        port: int,
        base_url_override: Optional[str] = None,
        force_refresh: bool = False,
        allow_api_fallback: bool = True,
    ) -> Tuple[Optional[bytes], str, int]:
        """
        Fetch cached or live Shodan host screenshot from:
        https://www.shodan.io/host/{ip}/image?p={port}
        Always uses the server/VPS direct IP (bypassing Tor, since preview lookups
        only query Shodan and Cloudflare blocks Tor exit nodes with 403 Forbidden).
        Falls back to official Shodan API (/shodan/host/{ip}) if www.shodan.io
        returns 403 and SHODAN_API_KEY is configured (unless `allow_api_fallback=False`).
        Returns (image_bytes, content_type, status_code).
        """
        cache_key = (str(ip), int(port))
        if force_refresh and not base_url_override:
            self._preview_cache.pop(cache_key, None)
        elif not base_url_override:
            cached = self._preview_cache.get(cache_key)
            if cached:
                exp, st, img_bytes, ctype = cached
                if time.monotonic() < exp:
                    self._preview_cache.move_to_end(cache_key)
                    logger.debug(f"[PREVIEW] Shodan memory cache HIT {ip}:{port} -> status={st} ttl={exp - time.monotonic():.1f}s")
                    return img_bytes, ctype, st
                self._preview_cache.pop(cache_key, None)

        base_web = (base_url_override or self.web_base_url).rstrip("/")
        target_url = f"{base_web}/host/{urllib.parse.quote(str(ip), safe='')}/image?p={int(port)}"

        # Coalesce concurrent identical requests when not using an override
        inflight_key = (str(ip), int(port), bool(allow_api_fallback))
        inflight = None if base_url_override else self._preview_inflight.get(inflight_key)
        if inflight is not None:
            return await inflight

        async def _do_fetch() -> Tuple[Optional[bytes], str, int]:
            # If www.shodan.io recently returned 403 on this server/VPS IP, skip straight to official API fallback
            if not base_url_override and time.monotonic() < self._web_preview_direct_blocked_until:
                logger.debug(
                    f"[PREVIEW] www.shodan.io 403 cooldown active for {ip}:{port} "
                    f"(remaining={self._web_preview_direct_blocked_until - time.monotonic():.1f}s, api_key={bool(self.api_key)})"
                )
                if self.api_key and allow_api_fallback:
                    return await self._fetch_screenshot_via_shodan_api(ip, int(port))
                return None, "", 403

            headers = {
                "User-Agent": self.headers["User-Agent"],
                "Accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
                "Accept-Language": self.headers["Accept-Language"],
                "Referer": f"{base_web}/host/{urllib.parse.quote(str(ip), safe='')}",
                "Sec-Fetch-Dest": "image",
                "Sec-Fetch-Mode": "no-cors",
                "Sec-Fetch-Site": "same-origin",
            }
            if self.session_cookie:
                headers["Cookie"] = f"polito={self.session_cookie}"

            allowed_schemes = ("https", "http") if (base_url_override or base_web.startswith("http://127.0.0.1:")) else ("https",)
            curr_url = target_url
            max_bytes = 5 * 1024 * 1024

            try:
                if not base_url_override:
                    async with self._preview_pace_lock:
                        now = time.monotonic()
                        wait_s = self._preview_min_interval - (now - self._last_preview_fetch_ts)
                        if wait_s > 0:
                            await asyncio.sleep(wait_s)
                        self._last_preview_fetch_ts = time.monotonic()

                client = self._get_preview_direct_client()

                resp = None
                for _ in range(3):
                    resp = await client.get(curr_url, headers=headers)
                    logger.debug(f"[PREVIEW] Shodan web GET {curr_url} -> HTTP {resp.status_code}")
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location", "")
                        if not loc:
                            return None, "", 404
                        next_url = urllib.parse.urljoin(curr_url, loc)
                        np = urllib.parse.urlparse(next_url)
                        logger.debug(f"[PREVIEW] Shodan redirect -> {next_url}")
                        if np.scheme not in allowed_schemes or not np.hostname:
                            return None, "", 404
                        # Shodan redirects unauthenticated/missing previews to /login or /account
                        if any(tok in (np.path or "").lower() for tok in ("/login", "/account", "/register")):
                            if not base_url_override:
                                self._put_preview_cache(cache_key, 404, None, "", 180.0)
                            return None, "", 404
                        if not base_url_override:
                            try:
                                ip_obj = ipaddress.ip_address(np.hostname)
                                if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
                                    return None, "", 403
                            except ValueError:
                                if np.hostname.lower() in ("localhost", "metadata.google.internal"):
                                    return None, "", 403
                        curr_url = next_url
                        continue
                    break

                if resp is None:
                    return None, "", 404

                if resp.status_code == 429:
                    return None, "", 429

                if resp.status_code == 403:
                    logger.info(f"www.shodan.io returned 403 Forbidden for {ip}:{port} (api_fallback={bool(self.api_key and not base_url_override and allow_api_fallback)})")
                    if not base_url_override:
                        self._web_preview_direct_blocked_until = time.monotonic() + 300.0
                    if self.api_key and not base_url_override and allow_api_fallback:
                        return await self._fetch_screenshot_via_shodan_api(ip, int(port))
                    return None, "", 403

                if resp.status_code != 200:
                    if not base_url_override and resp.status_code in (404, 410):
                        self._put_preview_cache(cache_key, 404, None, "", 300.0)
                    return None, "", 404

                raw_bytes = resp.content
                if len(raw_bytes) > max_bytes:
                    return None, "", 404

                raw_ctype = resp.headers.get("content-type", "")
                safe_ctype = self._detect_valid_image_type(raw_bytes, raw_ctype)
                if not safe_ctype:
                    if not base_url_override:
                        self._put_preview_cache(cache_key, 404, None, "", 180.0)
                    return None, "", 404

                if not base_url_override:
                    self._put_preview_cache(cache_key, 200, raw_bytes, safe_ctype, 1800.0)
                return raw_bytes, safe_ctype, 200
            except HTTPException:
                raise
            except Exception as e:
                logger.debug(f"Shodan screenshot fetch notice for {ip}:{port}: {e}")
                return None, "", 404

        if base_url_override:
            return await _do_fetch()

        task = asyncio.create_task(_do_fetch())
        self._preview_inflight[inflight_key] = task
        try:
            return await task
        finally:
            self._preview_inflight.pop(inflight_key, None)

shodan_service = CameraReconService()

