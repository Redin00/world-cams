# WorldCams — Technical Documentation

This document covers the internal architecture, streaming pipeline, reconnaissance engine, AI visual context classifier, Tor anonymization layer, security hardening, deployment, and API reference for **WorldCams**.

For quick installation and basic usage, see [README.md](../README.md). For development setup and contribution guidelines, see [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## Table of Contents
1. [Architecture & Repository Layout](#1-architecture--repository-layout)
2. [Streaming & Protocol Resolution](#2-streaming--protocol-resolution)
3. [Reconnaissance, Previews & Availability](#3-reconnaissance-previews--availability)
4. [Visual Context Classification (SigLIP 2)](#4-visual-context-classification-siglip-2)
5. [Tor Anonymizer Proxy & Privacy](#5-tor-anonymizer-proxy--privacy)
6. [Security Hardening & Anti-Honeypot Protections](#6-security-hardening--anti-honeypot-protections)
7. [VPS / Reverse Proxy Deployment (Nginx)](#7-vps--reverse-proxy-deployment-nginx)
8. [Configuration Reference (`.env`)](#8-configuration-reference-env)
9. [API Endpoints Reference](#9-api-endpoints-reference)

---

## 1. Architecture & Repository Layout

WorldCams combines a **FastAPI** async backend, **SQLite** (`SQLAlchemy` + `aiosqlite`), **MediaMTX** (RTSP-to-WebRTC/HLS gateway), and a vanilla JavaScript + **Leaflet.js** frontend served from the same origin.

```text
world-cams/
├── backend/
│   ├── main.py                       # FastAPI routes, proxies, stream orchestration
│   ├── config.py                     # Pydantic settings + legacy SSL (@SECLEVEL=0) helper
│   ├── database.py                   # Async SQLAlchemy engine, schema migrations, tables
│   ├── models.py                     # Pydantic request/response schemas
│   ├── security.py                   # WAF middleware, HMAC CSRF, SSRF IP/port guards
│   └── services/
│       ├── mediamtx_service.py       # MediaMTX lifecycle, dynamic path registration, HLS sidecar
│       ├── rtsp_resolver.py          # Adaptive RTSP probing, vendor profiles & default creds
│       ├── shodan_service.py         # Paid Shodan API, zero-credit live scraper, InternetDB
│       ├── tor_service.py            # Tor SOCKS5/ControlPort management & TCP-to-SOCKS5 bridge
│       ├── visual_classifier.py      # Lazy-loaded zero-shot SigLIP 2 / CLIP scene classifier
│       └── education_service.py      # Defensive security checklists & articles
├── frontend/
│   ├── index.html                    # Main dashboard UI (map, feed browser, player, modals)
│   ├── css/styles.css                # Dark-mode layout & responsive styles
│   └── js/
│       ├── app.js                    # Progressive DB loading, cascading facets, pagination, admin
│       ├── map.js                    # Leaflet map clustering & synchronization
│       ├── player.js                 # WebRTC WHEP / HLS / MJPEG playback & isolated portals
│       ├── preview.js                # Preview card image loader
│       └── education.js              # Educational module UI
├── scripts/
│   ├── run.sh / run.ps1 / run.bat    # Native supervisor launchers (Linux/macOS/Windows)
│   ├── install_mediamtx.sh / .ps1    # Automatic MediaMTX binary installer
│   ├── docker-entrypoint.sh          # Container startup for Tor + MediaMTX + Uvicorn
│   └── classify_previews.py          # Offline CLI batch classifier & DB label sync
├── tests/test_api.py                 # End-to-end automated verification suite
├── Dockerfile / docker-compose.yml   # Single-container cross-platform deployment
├── mediamtx.yml                      # MediaMTX gateway config (STUN disabled)
├── requirements.txt                  # Slim runtime dependencies (no ML libraries)
└── requirements-ml.txt               # Optional ML dependencies for preview classification
```

### Database Variants
- **`world_cams.db`**: Active database loaded by the server. When using the full preview database, `camera_previews` stores JPEG/PNG `image_bytes` locally so thumbnails render instantaneously without querying Shodan.
- **`world_cams_EX.db`** *(light database)*: Contains the same `camera_feeds` metadata and AI `visual_context` labels without `camera_previews` blobs, keeping repository size small.
- **Progressive Frontend Loading**: `/api/feeds?progressive=true&compact=true` streams feeds in chunks over GZip so the UI and map open immediately without blocking on full dataset downloads.

---

## 2. Streaming & Protocol Resolution

### RTSP -> WebRTC (WHEP) / Low-Latency HLS via MediaMTX
- RTSP feeds (`554`, `8554`, `10554`, etc.) are dynamically registered in **MediaMTX** via its local Control API (`MEDIAMTX_API_URL`, default `http://localhost:9997`).
- FastAPI proxies both **Low-Latency HLS** (`/api/hls/{stream_path}/{file_name}`) and **WebRTC WHEP** (`/api/whep/{stream_path}`) over the same origin, avoiding extra open firewall ports.
- **`MEDIAMTX_PLAYBACK_MODE=auto`** automatically uses same-origin HLS when accessed over HTTPS (Cloudflare & Tor compatible) and WebRTC with automatic HLS fallback over local HTTP.
- **Hybrid Audio/Video Sidecar (`MEDIAMTX_HLS_TRANSCODE_AUDIO=true`)**: Spawns a lightweight `ffmpeg` sidecar (`-c:v copy`) only when a camera outputs non-HLS-compatible codecs (such as G.711 audio or MPEG-4/M-JPEG video).

### Adaptive RTSP Probing & Vendor Default Credentials
- [`backend/services/rtsp_resolver.py`](../backend/services/rtsp_resolver.py) fingerprints camera vendors from Shodan product/banner/realm strings and prioritizes vendor-specific RTSP paths before common fallback paths.
- Probes validate `RTSP 200 OK` + SDP media descriptions rather than blindly accepting TCP connections.
- If a stream responds with `401 Unauthorized`, users can explicitly trigger `/api/streams/retry-default-creds` to test vendor-specific default credential pairs (supporting Basic and Digest MD5 authentication).

### HTTP / MJPEG Proxying & Legacy SSL Bypass (Port 443)
- HTTP/HTTPS MJPEG streams (`80–99`, `8000–8499`, `8800–8899`, `443`, etc.) are streamed exclusively through `/api/proxy/stream`, preventing the browser from connecting directly to untrusted camera IPs and eliminating mixed-content/CORS issues.
- **Legacy TLS (`@SECLEVEL=0`)**: [`get_legacy_ssl_context()`](../backend/config.py) permits TLS 1.0/1.1 and older ciphers required by legacy camera firmware (`SSL_ERROR_UNSUPPORTED_VERSION` / cipher mismatch).
- **Plaintext-on-443 Fallback (`SSL_ERROR_RX_RECORD_TOO_LONG`)**: If a device speaks plaintext HTTP on port `443`, the proxy detects the mismatch and transparently falls back to plaintext HTTP.

---

## 3. Reconnaissance, Previews & Availability

### Discovery Modes (`POST /api/shodan/search`)
1. **Paid Shodan API**: Executes Shodan API searches (e.g., `port:554 has_screenshot:true`, `product:"Hikvision"`), normalizes metadata, and batch-imports feeds into SQLite.
2. **Free Live Web Scraper (Zero API Credits)**: Scrapes publicly accessible listings and enriches them with GeoIP metadata without spending Shodan query credits.
3. **Optional Screenshot Extraction**: Enabling *Extract & save screenshot image bytes* stores inline Shodan `opts.screenshot` frames or live HTTP/MJPEG snapshots directly into `camera_previews`.

### On-Click Availability & Preflight Checks
- Clicking a camera runs a fast TCP preflight check alongside an optional zero-API-key **Shodan InternetDB** lookup (`/api/feeds/{feed_id}/availability` and `/api/streams/play`).
- Offline cameras are marked `unavailable` in SQLite (displayed visually on cards without blocking future retries). If a previously marked `unavailable` camera later responds successfully, its status automatically resets to `available`.
- `/api/proxy/preview` always serves local `camera_previews.image_bytes` first when available, preventing unnecessary upstream Shodan requests.

### Cascading Chained Filters & Multi-Token Search
- `/api/facets` and `/api/feeds` support simultaneous filtering across **Port**, **Country**, **Organization**, **Vendor/Product**, **Visual Context**, **Favorites**, and multi-token text search. Each facet count dynamically narrows based on the active filters.

---

## 4. Visual Context Classification (SigLIP 2)

WorldCams includes an optional zero-shot vision pipeline ([`backend/services/visual_classifier.py`](../backend/services/visual_classifier.py)) that classifies stored `camera_previews` into **16 predefined categories** plus `other`.

- **Zero Runtime Overhead**: Filtering, facet counts, and UI display require **no ML packages or GPU**. `torch`, `transformers`, `PIL`, and `numpy` live in [`requirements-ml.txt`](../requirements-ml.txt) and are imported lazily only when classification runs.

### Model Options (Lightweight Default vs. High-Accuracy GPU)

| Mode | Model ID | Resolution | Size | Recommended Use |
|---|---|---|---|---|
| **Default (Lightweight)** | `google/siglip2-base-patch16-224` | 224×224 | ~350 MB | Default in `.env`, `config.py`, API endpoint, and CPU / low-VRAM setups |
| **High-Accuracy (GPU)** | `google/siglip2-so400m-patch14-384` | 384×384 | ~1.7 GB | **Recommended with GPU (~3 GB VRAM)**; used to classify the pre-built 28k database |

> [!NOTE]
> The lightweight `google/siglip2-base-patch16-224` model remains the default so anyone can run classification out of the box without heavy hardware. If you have a CUDA GPU (e.g., 4 GB+ VRAM), pass `--model google/siglip2-so400m-patch14-384` for significantly higher accuracy on complex, distant, or low-light scenes.

### How the Pipeline Works
1. **Deterministic Blank/No-Signal Filter (`dark_blank`)**: Flat/low-variance frames (`center_std < 4.5`, `(p95 - p5) < 10.0`, or >90% uniform spinner/no-signal screens) are classified directly from pixel statistics without competing inside SigLIP softmax.
2. **Real Darkness Gating (`night_ir`)**: Low-light fallback requires genuine darkness (`mean_luma < 85.0` or `chroma < 6.0 and mean_luma < 115.0`) so bright overcast, foggy, or snowy daytime shots never leak into `night_ir`.
3. **Dual-View Luminance Lifting**: Dark or low-contrast frames (`mean_luma < 92.0` or `(p95 - p5) < 75.0`) are evaluated on both the raw image and a gamma/percentile luminance-lifted copy (`gamma = 0.72`), taking the per-prompt maximum cosine similarity.
4. **Split-Screen Seam Detector (`multi_grid`)**: Checks central `[14%..86%]` axis-aligned luminance jumps and thin divider lines at standard DVR grid divisions (`1/2`, `1/3`, `2/3`, `1/4`, `3/4`) to avoid false positives from circular `360°` fisheye borders or textured rooms. `0` seams block `multi_grid`; a single center split (`1x2`/`2x1`) requires cosine `>= 0.150`; multi-axis `2x2+` grids pass directly.
5. **Closed-Set Cosine Softmax**: Uses SigLIP prompt templates (`"this is a photo of ..."` / `"this is a screenshot of ..."`), reduces per-class max cosine similarities via temperature-scaled softmax (`softmax(cls_cos * 45.0)`), and applies a cosine floor (`VISUAL_CLASSIFIER_MIN_SCORE=0.045`, plus margin gate `cos < 0.075 and prob < 0.28`) before falling back to `night_ir` or `other`.

### Categories Catalog
`street_road`, `parking_lot`, `building_exterior`, `indoor_office`, `shop_retail`, `warehouse_industrial`, `residential_interior`, `hallway_lobby`, `nature_landscape`, `water_beach`, `public_square`, `animals_farm`, `night_ir`, `dark_blank`, `login_ui` (*UI / Displays / Signage*), `multi_grid`, and `other`.

### Running Batch Classification (CLI)
```bash
# Install optional ML dependencies first
./venv/bin/pip install -r requirements-ml.txt

# 1. Default lightweight run (CPU or GPU)
./venv/bin/python scripts/classify_previews.py --db world_cams.db --sync-to world_cams_EX.db

# 2. High-accuracy GPU run (384px SigLIP 2 SO400M)
./venv/bin/python scripts/classify_previews.py --db world_cams.db --sync-to world_cams_EX.db \
  --model google/siglip2-so400m-patch14-384 --force --batch-size 48 --chunk-size 256 --workers 6

# Useful flags:
#   --limit N                  Test/calibrate on N previews
#   --force                    Re-classify feeds that already have a visual_context
#   --only-context SLUGS       Refine specific categories (e.g. night_ir,other,multi_grid)
#   --min-score 0.045          Minimum cosine similarity floor before night_ir/other fallback
#   --no-enhance-low-light     Disable dual-view luma lifting
#   --device auto|cuda|cpu
```

---

## 5. Tor Anonymizer Proxy & Privacy

Tor routing is **disabled by default** (`OFF (DIRECT)`) and can be toggled live from the navbar (`TOR PRIVACY PROXY`), player toolbar, Settings modal, or `.env`.

- **Full Backend Coverage**: When enabled, HTTP/HTTPS camera proxies (`/api/proxy/stream`, `/api/proxy/web`), RTSP probing and MediaMTX pulls (via an internal local **TCP-to-SOCKS5 bridge** in [`backend/services/tor_service.py`](../backend/services/tor_service.py)), and Shodan/GeoIP lookups all route through Tor SOCKS5.
- **Circuit Rotation (`IsolateSocksAuth` + `NEWNYM`)**: Automatically rotates per-stream SOCKS5 isolation credentials (`TOR_AUTO_ROTATE=true`) or on manual **Rotate Exit** (`POST /api/tor/rotate`), and sends `SIGNAL NEWNYM` when Tor `ControlPort` is accessible.
- **Fail-Closed Guarantee**: If Tor is enabled while SOCKS5 is unreachable, all proxied camera and recon endpoints return **HTTP `503`** — never falling back to a direct connection.
- **No STUN Leaks**: [`mediamtx.yml`](../mediamtx.yml) sets `webrtcICEServers2: []` so WebRTC ICE never contacts external STUN servers. Toggling Tor or rotating exits tears down active MediaMTX streams and RTSP bridges automatically.

### Local Tor Setup
```bash
# Arch Linux
sudo pacman -S tor && sudo systemctl enable --now tor

# Ubuntu / Debian
sudo apt install tor && sudo systemctl enable --now tor
```
*(Tor Browser's SOCKS5 listener on port `9150` is automatically detected when port `9050` is closed.)*

---

## 6. Security Hardening & Anti-Honeypot Protections

Implemented primarily in [`backend/security.py`](../backend/security.py) and [`backend/main.py`](../backend/main.py):

- **WAF Middleware**: Blocks Path Traversal (`/../etc/passwd`, `/.env`, `/.git`), SQL Injection, XSS, Command Injection (in URLs, query parameters, **and JSON request bodies**), oversized request bodies (`MAX_REQUEST_BODY_BYTES`, HTTP `413`), and automated scanner User-Agents (`sqlmap`, etc.) with HTTP `403`.
- **Trusted-Proxy Real-IP & Bounded Rate Limiting**: Resolves `X-Real-IP` / right-to-left `X-Forwarded-For` / `X-Forwarded-Host` / `X-Forwarded-Proto` **only** when the peer IP matches `TRUSTED_PROXIES`. Uses bounded in-memory sliding windows with periodic garbage collection and dedicated quotas: `360/min` general API, `60/min` active probing (`play`, `resolve-rtsp`, `retry-default-creds`, `availability`), `20/min` heavy ops (`shodan/search`, `admin/classify-previews`), `30/min` upstream Shodan preview misses, and `8` failed admin logins/min lockout.
- **Multi-Layered CSRF Protection**: Validates `Origin`/`Referer` against the trusted effective host, enforces `Sec-Fetch-Site` Fetch Metadata, rejects HTML `<form>` submissions to JSON endpoints, and enforces HMAC-signed Double-Submit tokens (`worldcams_csrf` cookie, automatically marked `Secure` on HTTPS, + `X-CSRF-Token` header) with automatic cookie self-healing via `GET /api/security/csrf`.
- **Hardened Security Headers & CSP**: Injects `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `X-Permitted-Cross-Domain-Policies: none`, HTTPS-only `Strict-Transport-Security` (HSTS), and a tightened same-origin CSP (`media-src 'self' blob:; frame-src 'self'; connect-src 'self' blob:; frame-ancestors 'self'`).
- **SSRF Protection**: Blocks cloud metadata (`169.254.169.254`), link-local/multicast/unspecified, **RFC1918 private (`10/8`, `172.16/12`, `192.168/16`), loopback, CGNAT (`100.64/10`), and reserved IP ranges** by default (`ALLOW_PRIVATE_CAMERA_IPS=false`), DNS hostnames/rebinding, internal/restricted ports (SSH, MediaMTX, Tor, app port), and cross-host redirects.
- **Anti-Honeypot Isolated Web Portals (`/api/proxy/web`)**: Camera management pages are fetched server-side, statically parsed for embedded MJPEG/JPEG URLs, and rendered as read-only sanitized HTML with **all remote JavaScript, iframes, and objects stripped and blocked** (`script-src 'none'; object-src 'none'; sandbox`). Non-image payloads disguised as streams (e.g., `MZ` executables or HTML/XSS) are rejected with HTTP `415`.
- **Admin Token & Batch Operations**: Protected endpoints (favorites toggle, feed deletion, batch deletion, admin AI classification) require `ADMIN_TOKEN` via `X-Admin-Token`.

---

## 7. VPS / Reverse Proxy Deployment (Nginx)

Because FastAPI proxies HLS (`/api/hls/...`) and WebRTC WHEP (`/api/whep/...`) over the same origin, **only a single `location /` block is needed** in Nginx with default `.env` settings (`MEDIAMTX_PLAYBACK_MODE=auto`, `MEDIAMTX_HLS_URL=http://localhost:8888`, `MEDIAMTX_WHEP_URL=http://localhost:8889`):

```nginx
# Optional edge-level rate limiting: place this OUTSIDE server {} (inside http {} in
# /etc/nginx/nginx.conf, or at the top of this site file BEFORE server {}).
# Omit both this line and limit_req below if you only want FastAPI's built-in rate limiter.
limit_req_zone $binary_remote_addr zone=wc_api:10m rate=15r/s;

server {
    # ... server_name & TLS config ...
    client_max_body_size 2m;

    location / {
        limit_req zone=wc_api burst=30 nodelay;
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_buffering off;       # Required for live MJPEG & HLS streaming
        proxy_read_timeout 120s;   # Prevents 504 timeouts during Tor RTSP probing
    }
}
```

With `MEDIAMTX_PLAYBACK_MODE=auto`, HTTPS clients automatically receive same-origin Low-Latency HLS over port `443` (Cloudflare and Tor compatible), while local HTTP uses WebRTC with automatic HLS fallback.

---

## 8. Configuration Reference (`.env`)

Copy [`.env.example`](../.env.example) to `.env` to customize settings:

```env
# Shodan API & Admin Access
SHODAN_API_KEY=
ADMIN_TOKEN=worldcams-admin-2026

# Web UI Server
APP_HOST=0.0.0.0
APP_PORT=8000
DEBUG=true
STREAM_DEBUG=false

# MediaMTX Streaming Gateway
MEDIAMTX_PATH=./bin/mediamtx
MEDIAMTX_CONFIG=./mediamtx.yml
MEDIAMTX_API_URL=http://localhost:9997
MEDIAMTX_PLAYBACK_MODE=auto
MEDIAMTX_HLS_TRANSCODE_AUDIO=true
MEDIAMTX_HLS_URL=http://localhost:8888
MEDIAMTX_WHEP_URL=http://localhost:8889
MEDIAMTX_RTSP_PORT=8554

# SQLite Database
DATABASE_URL=sqlite+aiosqlite:///./world_cams.db

# Optional Tor Anonymizer Proxy
TOR_ENABLED=false
TOR_AUTO_ROTATE=true
TOR_SOCKS_HOST=127.0.0.1
TOR_SOCKS_PORT=9050
TOR_CONTROL_PORT=9051
TOR_CONTROL_PASSWORD=

# Optional Visual Context Classifier (requires requirements-ml.txt only when classifying)
# Default lightweight model (~350MB, CPU/GPU friendly):
VISUAL_CLASSIFIER_MODEL=google/siglip2-base-patch16-224
# High-accuracy GPU option (~1.7GB, 384px, used for the pre-classified DB):
# VISUAL_CLASSIFIER_MODEL=google/siglip2-so400m-patch14-384
VISUAL_CLASSIFIER_DEVICE=auto
VISUAL_CLASSIFIER_MIN_SCORE=0.045

# WAF & Reverse Proxy Security
TRUSTED_PROXIES=127.0.0.1,::1
ALLOW_PRIVATE_CAMERA_IPS=false
MAX_REQUEST_BODY_BYTES=1048576
```

---

## 9. API Endpoints Reference

| Group | Method & Path | Description |
|---|---|---|
| **Health & CSRF** | `GET /api/health` | Backend, MediaMTX, Shodan, and Tor live status |
| | `GET /api/security/csrf` | Issue/refresh HMAC CSRF token cookie |
| **Feeds & Facets** | `GET /api/feeds` | Paginated/progressive camera feeds with cascading filters (`port`, `country`, `org`, `product`, `visual_context`, `is_favorite`, `search`) |
| | `GET /api/feeds/random` | Random camera feed |
| | `GET /api/feeds/{feed_id}` | Single feed metadata |
| | `PATCH /api/feeds/{feed_id}` | Admin-only update (e.g., favorite toggle) |
| | `POST /api/feeds/{feed_id}/availability` | On-click InternetDB / availability check |
| | `DELETE /api/feeds/{feed_id}` / `POST /api/feeds/batch-delete` | Admin-only single or batch deletion |
| | `GET /api/facets` | Cascading filter counts matching active query |
| **Streaming & Proxy** | `POST /api/streams/play` | TCP preflight + MediaMTX/HTTP stream route generation |
| | `POST /api/streams/stop` | Stop active MediaMTX stream / RTSP bridge |
| | `GET /api/streams/active` / `GET /api/streams/status/{stream_name}` | Active stream telemetry & health |
| | `POST /api/streams/resolve-rtsp` | Adaptive vendor RTSP path discovery |
| | `POST /api/streams/retry-default-creds` | Test vendor default RTSP credentials |
| | `GET /api/proxy/preview` | Serve local SQLite preview bytes (with optional Shodan fallback) |
| | `GET /api/proxy/stream` | Proxied HTTP/HTTPS MJPEG/JPEG camera stream |
| | `GET /api/proxy/web` | Sanitized, script-blocked anti-honeypot web portal viewer |
| | `GET /api/hls/{stream_path}/{file_name}` | Same-origin Low-Latency HLS proxy |
| | `POST/PATCH/DELETE /api/whep/{stream_path}` | Same-origin WebRTC WHEP signaling proxy |
| **Reconnaissance** | `GET /api/shodan/info` / `POST /api/shodan/key` | Verify or update Shodan API key |
| | `POST /api/shodan/search` | Paid Shodan API or zero-credit live scrape + optional preview extraction |
| **Visual Context AI** | `GET /api/visual-contexts` | Category catalog, DB counts, model name, and ML availability |
| | `POST /api/admin/classify-previews` | Admin-only batch classification on the active DB |
| **Tor Privacy** | `GET /api/tor/status` | Tor proxy status, circuit ID, optional exit IP check |
| | `POST /api/tor/config` | Enable/disable Tor and update SOCKS/Control settings |
| | `POST /api/tor/rotate` | Rotate exit circuit (`IsolateSocksAuth` + `NEWNYM`) |
| **Admin & Education** | `POST /api/admin/verify` | Verify `X-Admin-Token` |
| | `GET /api/education/articles` / `GET /api/education/checklist` | Defensive security resources |
