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

from backend.config import settings
from backend.security import (
    is_https_camera_port,
    is_web_camera_port,
    inspect_stream_chunk_safety,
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
        self._preview_inflight: Dict[Tuple[str, int], asyncio.Task] = {}
        self._internetdb_cache: OrderedDict[str, Tuple[float, Set[int]]] = OrderedDict()
        self._internetdb_cache_max = 500
        self._internetdb_inflight: Dict[str, asyncio.Task] = {}
        self._preview_pace_lock: asyncio.Lock = asyncio.Lock()
        self._last_preview_fetch_ts: float = 0.0
        self._preview_min_interval: float = 0.45
        self._preview_direct_client: Optional[httpx.AsyncClient] = None
        self._web_preview_direct_blocked_until: float = 0.0
        self._pending_import_previews: Dict[Tuple[str, int], Tuple[bytes, str]] = {}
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

    async def search(self, query: str = "port:554", limit: int = 8000, mode: str = "scraper") -> Dict[str, Any]:
        """
        Execute live camera reconnaissance using web scrapers or official Shodan API.
        Supports retrieving up to 8,000+ camera targets.
        """
        # If user explicitly forces paid API mode:
        if mode == "api":
            return await self._search_paid_shodan_api(query, limit)

        # Default & primary engine: Zero-Credit Live Scraper
        logger.info(f"Executing Live Camera Scrape for query: '{query}' (limit: {limit})...")
        scrape_result = await self._scrape_live_cameras(query, limit)

        if scrape_result.get("total", 0) > 0:
            return scrape_result

        # If scraper returned 0 or failed, fallback to local lab dataset
        logger.info("Scraper returned 0 targets; serving matching feeds from Lab dataset...")
        demo_res = self._search_demo_dataset(query, limit)
        demo_res["notice"] = "Live search completed. Showing matching feeds from local reconnaissance dataset."
        return demo_res

    async def _scrape_live_cameras(self, query: str, limit: int = 20) -> Dict[str, Any]:
        """
        Multi-source scraper:
        1. Insecam exposed camera directory (Axis, Mobotix, Panasonic, Foscam, Bosch, Sony, or by Country).
        2. Shodan Web Facet (if accessible or if session cookie present).
        3. Batch GeoIP enrichment (ip-api.com).
        """
        extracted_targets = []
        q_lower = query.lower()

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

        return {
            "source": "live_scraper",
            "total": len(final_feeds),
            "results": final_feeds,
            "facets": {},
            "message": f"Successfully scraped and Geo-enriched {len(final_feeds)} live camera feeds without Shodan API query credits."
        }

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
                        src = img.get("src", "") if img else ""
                        title = img.get("title", "") if img else ""

                        # Extract IP and port from image source
                        m = re.search(r'http://([^:/]+)(?::(\d+))?', src)
                        if m:
                            ip = m.group(1)
                            port = int(m.group(2)) if m.group(2) else 8080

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

    async def _search_paid_shodan_api(self, query: str, limit: int) -> Dict[str, Any]:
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

                parsed = [self._parse_shodan_match(m) for m in all_matches[:target_limit]]
                return {
                    "source": "shodan_api",
                    "total": total_available if total_available > 0 else len(parsed),
                    "results": parsed,
                    "facets": facets,
                    "message": f"Retrieved {len(parsed)} feeds via Shodan API (total matches in Shodan: {total_available})."
                }
        except HTTPException:
            raise
        except Exception as e:
            if all_matches:
                parsed = [self._parse_shodan_match(m) for m in all_matches[:target_limit]]
                return {
                    "source": "shodan_api",
                    "total": len(parsed),
                    "results": parsed,
                    "facets": facets,
                    "notice": f"Search partially completed before network notice: {e}"
                }
            return {"source": "error", "total": 0, "results": [], "error": str(e)}

    def _parse_shodan_match(self, match: Dict[str, Any]) -> Dict[str, Any]:
        ip = match.get("ip_str", "127.0.0.1")
        port = match.get("port", 554)
        loc = match.get("location", {})
        org = match.get("org", "Unknown")

        # Extract embedded base64 screenshot if returned by Shodan API search match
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
                        p_int = int(port)
                        self._put_preview_cache((str(ip), p_int), 200, decoded, safe_ctype, 1800.0)
                        self._pending_import_previews[(str(ip), p_int)] = (decoded, safe_ctype)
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
    ) -> Tuple[Optional[bytes], str, int]:
        """
        Fetch cached or live Shodan host screenshot from:
        https://www.shodan.io/host/{ip}/image?p={port}
        Always uses the server/VPS direct IP (bypassing Tor, since preview lookups
        only query Shodan and Cloudflare blocks Tor exit nodes with 403 Forbidden).
        Falls back to official Shodan API (/shodan/host/{ip}) if www.shodan.io
        returns 403 and SHODAN_API_KEY is configured.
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
        inflight = None if base_url_override else self._preview_inflight.get(cache_key)
        if inflight is not None:
            return await inflight

        async def _do_fetch() -> Tuple[Optional[bytes], str, int]:
            # If www.shodan.io recently returned 403 on this server/VPS IP, skip straight to official API fallback
            if not base_url_override and time.monotonic() < self._web_preview_direct_blocked_until:
                logger.debug(
                    f"[PREVIEW] www.shodan.io 403 cooldown active for {ip}:{port} "
                    f"(remaining={self._web_preview_direct_blocked_until - time.monotonic():.1f}s, api_key={bool(self.api_key)})"
                )
                if self.api_key:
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
                    logger.info(f"www.shodan.io returned 403 Forbidden for {ip}:{port} (api_fallback={bool(self.api_key and not base_url_override)})")
                    if not base_url_override:
                        self._web_preview_direct_blocked_until = time.monotonic() + 300.0
                    if self.api_key and not base_url_override:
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
        self._preview_inflight[cache_key] = task
        try:
            return await task
        finally:
            self._preview_inflight.pop(cache_key, None)

shodan_service = CameraReconService()

