# WorldCams: Exposed Camera Intelligence & Security Awareness Platform

[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-blue.svg?style=flat)](https://github.com)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg?style=flat&logo=fastapi)](https://fastapi.tiangolo.com)
[![MediaMTX](https://img.shields.io/badge/Streaming-MediaMTX-red.svg?style=flat)](https://github.com/bluenviron/mediamtx)
[![Shodan](https://img.shields.io/badge/OSINT-Shodan%20API-red.svg?style=flat)](https://www.shodan.io)
[![Leaflet](https://img.shields.io/badge/Map-Leaflet.js-199900.svg?style=flat&logo=leaflet)](https://leafletjs.com)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg?style=flat&logo=python)](https://python.org)

**WorldCams** is a cybersecurity intelligence dashboard that discovers, maps, and audits internet-exposed IP surveillance cameras (RTSP, HTTP/MJPEG, and Web Management Consoles). It bridges RTSP streams to browser-native WebRTC via **MediaMTX**, handles SSL/TLS legacy camera quirks (TLS 1.0/1.1 and unencrypted port 443), and visualizes global exposures on an interactive map. 


_(A 10,000 cams database scraped from shodan API is already present, feel free to delete it and make one yourself if you want)._

> **Full Database (with embedded preview images):** A larger version of the database that also includes scraped preview `image_bytes` directly inside SQLite is available here: [Download Full DB (`ufile.io`)](https://ufile.io/chd23z80). Replace `world_cams.db` with the downloaded file to load previews locally without hitting Shodan.

---

## ⚡ Quickstart

### Prerequisites
- **Python 3.10+** (installed and added to PATH)
- Works natively on **Linux** (x86_64, ARM64/aarch64), **Windows** (x86_64), and **macOS**.

---

### 🐧 Linux / macOS

Run the supervisor script (automatically configures virtualenv, installs dependencies, downloads MediaMTX, and starts all services):

```bash
./scripts/run.sh
```

**Need to change the port?** (e.g. if port 8000 is occupied):
```bash
# Pass custom port directly:
./scripts/run.sh 8080

# Or using environment variable:
PORT=8080 ./scripts/run.sh
```

---

### 🪟 Windows (Native)

You can launch WorldCams with a single click:
- **Double-click `run.bat`** in the project root folder.
- Or pass a custom port from Command Prompt / PowerShell:
  ```cmd
  run.bat 8080
  ```
- Or run via **PowerShell**:
  ```powershell
  .\scripts\run.ps1 -Port 8080
  ```

The Windows launcher automatically:
1. Creates `venv\` and installs dependencies from `requirements.txt`.
2. Downloads and extracts the official 64-bit `mediamtx.exe` binary into `bin\`.
3. Starts **MediaMTX** and **FastAPI** concurrently, with automatic clean shutdown on `Ctrl+C`.

---

### 🐳 Docker / Docker Compose

The easiest cross-platform setup (includes Python, **MediaMTX**, **ffmpeg**, and optional **Tor** in one container):

```bash
# Optional: create .env to configure SHODAN_API_KEY, ADMIN_TOKEN, APP_PORT, etc.
cp .env.example .env

# Build and start in the background
docker compose up -d --build

# View logs / stop cleanly
docker compose logs -f
docker compose down
```

- Persists changes directly to `./world_cams.db` on the host (to use `world_cams_large.db`, swap the bind mount line in `docker-compose.yml`).
- Only port `8000` (or custom `APP_PORT`) is published by default since HLS (`/api/hls/...`) and WebRTC WHEP (`/api/whep/...`) are proxied over the same origin.
- Standalone build & run (uses the baked-in `world_cams.db`):
  ```bash
  docker build -t worldcams .
  docker run -d --name worldcams -p 8000:8000 worldcams
  ```

---

Once started, open your browser to:
👉 **`http://localhost:8000`** *(or your chosen custom port)*

---

## 🕹️ How to Use

### 1. Discover & Ingest Cameras
Click the **🔍 Shodan Search** button in the top navigation bar. Two reconnaissance modes are supported:
- **Paid Shodan API**: Full search across Shodan's indexed database with custom query filters (e.g. `port:554 has_screenshot:true`, `product:"Hikvision"`).
- **Free Web Scraper (Zero API Credits)**: Scrapes publicly accessible live listings and enriches them with GeoIP data without consuming Shodan query credits.
- **Limit Selector**: Choose how many cameras to fetch (up to 8,000+ per batch).

### 2. View Live Video & Isolated Web Portals
Click any camera card or map pin (or press the **Shuffle / Random Camera** button) to load it into the central player:
- **RTSP Streams (`port 554`, `8554`)**: Automatically bridged to browser-native **WebRTC (WHEP)** via MediaMTX for sub-second streaming with live telemetry.
- **HTTP / MJPEG Streams (`port 80–99` including `81`, `82`, `83`, `8000–8499`, `8800–8899`, `443`)**: Proxied exclusively through the backend (`/api/proxy/stream`) so the browser never connects directly to untrusted camera IPs, eliminating mixed-content and CORS issues.
- **Anti-Honeypot Isolated Web Portals**: Web management portals are fetched server-side by `/api/proxy/web`, statically parsed to extract embedded MJPEG/JPEG stream URLs, and rendered as sanitized read-only source code with **all remote JavaScript, iframes, and objects stripped and blocked** (`script-src 'none'; object-src 'none'; sandbox`). Binary payloads disguised as images (e.g. `MZ` executables or HTML/XSS) are rejected with HTTP `415`.

### 3. Automatic SSL Error Bypass (Port 443)
Many surveillance cameras run outdated firmware that causes modern browsers to fail with SSL errors:
- **`SSL_ERROR_RX_RECORD_TOO_LONG`**: Occurs when a camera serves unencrypted plaintext HTTP on port 443. WorldCams detects this protocol mismatch and automatically falls back to plaintext HTTP through the proxy gateway.
- **`SSL_ERROR_UNSUPPORTED_VERSION`**: Occurs because modern browsers have disabled TLS 1.0 and TLS 1.1. WorldCams includes a dedicated legacy SSL context (`@SECLEVEL=0`) that bridges older camera handshakes and serves them cleanly to your browser.

### 4. Multi-Faceted Filtering & Map Navigation
- Filter instantaneously by **Port** (`554`, `443`, `80`, `8000`, `8080`), **Country**, **Vendor/Product**, or **Authentication Status**.
- Click **Triage Mode** to expand the player to a full-width monitoring workstation.
- Use the dark-mode **Leaflet Map** to zoom into specific geographical regions.

### 5. Admin Token & Batch Deletion
- **Admin Key**: Configured via `ADMIN_TOKEN` in `.env` (default: `worldcams-admin-2026`).
- Enter the admin token in **⚙️ Settings** to unlock feed deletion:
  - Delete individual cameras directly from the player toolbar.
  - Enable **Select Cards** on the feed browser to batch-delete multiple feeds in one click.

### 6. Tor Anonymizer Proxy & Circuit Rotation (Opt-In)
WorldCams supports optional routing and automatic exit-circuit rotation over **Tor SOCKS5** (`disabled by default` — starts in `OFF (DIRECT)` mode):
- **Toggle Anywhere**: Click **`TOR PRIVACY PROXY`** in the top navbar, the shield button in the player controls, or configure it in **⚙️ Settings**.
- **Full Backend Coverage**: When enabled, HTTP/HTTPS camera proxies (`/api/proxy/stream`, `/api/proxy/web`), RTSP probing & MediaMTX RTSP pulls (via an internal local **TCP-to-SOCKS5 bridge**), and Shodan/Insecam/GeoIP lookups all route through Tor.
- **Circuit Rotation (`IsolateSocksAuth` + `NEWNYM`)**: Automatically rotates SOCKS5 stream-isolation credentials (`wc_<gen>_<key>`) per camera stream (`TOR_AUTO_ROTATE=true`) or on manual **Rotate Exit** (`POST /api/tor/rotate`), and sends `SIGNAL NEWNYM` to Tor `ControlPort` when available.
- **Fail-Closed Privacy Guarantee**: If Tor is enabled while the SOCKS5 listener is unreachable, all proxied camera & recon requests fail closed with **HTTP `503`** — never falling back to a direct connection.
- **WebRTC STUN Leak Prevention**: [mediamtx.yml](mediamtx.yml) sets `webrtcICEServers2: []` (no external STUN servers), so WebRTC runs strictly locally between your browser and MediaMTX (`localhost`). Toggling Tor or rotating circuits automatically tears down active MediaMTX streams and RTSP bridges.

**Local Tor Setup:**
```bash
# Arch Linux
sudo pacman -S tor && sudo systemctl enable --now tor

# Ubuntu / Debian
sudo apt install tor && sudo systemctl enable --now tor
```
*(Tor Browser's SOCKS5 listener on port `9150` is also auto-detected when port `9050` is closed.)*

### 7. Security Hardening & WAF
- **WAF Middleware**: Blocks Path Traversal (`/../etc/passwd`, `/.env`, `/.git`), SQL Injection, XSS, Command Injection, and automated scanner User-Agents (`sqlmap`, etc.) with HTTP `403`.
- **Multi-Layered CSRF Protection**: Validates `Origin`/`Referer` hosts, `Sec-Fetch-Site` Fetch Metadata, blocks HTML `<form>` Content-Types on JSON APIs, and enforces HMAC-signed Double-Submit tokens (`worldcams_csrf` cookie + `X-CSRF-Token` header) with automatic cookie self-healing.
- **SSRF Protection**: Blocks cloud metadata (`169.254.169.254`), DNS hostnames/rebinding, restricted internal ports (SSH, MediaMTX Control API), and cross-host redirects.

---

## ⚙️ Configuration (`.env`)

Create or edit `.env` in the root directory:

```env
# Optional: Shodan API Key (can also be entered via UI Settings)
SHODAN_API_KEY=your_shodan_key_here

# Admin Access Token (required for deleting camera feeds)
ADMIN_TOKEN=worldcams-admin-2026

# Web UI Server Bindings
APP_HOST=0.0.0.0
APP_PORT=8000
DEBUG=True
# Verbose stream debugging (sets MediaMTX logLevel=debug and prints MediaMTX/ffmpeg errors in console)
STREAM_DEBUG=false

# MediaMTX Ports & Playback
MEDIAMTX_RTSP_PORT=8554
MEDIAMTX_API_URL=http://localhost:9997
# Playback mode: auto uses HLS directly when MEDIAMTX_HLS_URL is https://; or force "hls" / "webrtc"
MEDIAMTX_PLAYBACK_MODE=auto
# Hybrid HLS audio transcode: spawns an ffmpeg AAC sidecar only when G.711/non-HLS audio is detected (-c:v copy)
MEDIAMTX_HLS_TRANSCODE_AUDIO=true
MEDIAMTX_WHEP_URL=http://localhost:8889
MEDIAMTX_HLS_URL=http://localhost:8888

# Optional Tor Anonymizer Proxy (disabled by default; opt-in via UI or .env)
TOR_ENABLED=false
TOR_AUTO_ROTATE=true
TOR_SOCKS_HOST=127.0.0.1
TOR_SOCKS_PORT=9050
TOR_CONTROL_PORT=9051
TOR_CONTROL_PASSWORD=
```

### Tor Control API Endpoints
- `GET /api/tor/status?verify_ip=false` — Current Tor proxy state, SOCKS5 reachability, circuit ID, and optional exit IP check.
- `POST /api/tor/config` — Enable/disable Tor mode or update `socks_host`, `socks_port`, `control_port`, and `auto_rotate`.
- `POST /api/tor/rotate?verify_ip=false` — Rotate circuit credentials (`IsolateSocksAuth` + `SIGNAL NEWNYM`) and close stale RTSP bridges.

---

## 🌐 VPS / Remote Deployment (Reverse Proxy / HTTPS)

FastAPI proxies both HLS (`/api/hls/...`) and WebRTC WHEP (`/api/whep/...`) over the same origin, so **only a single `location /` block is required** in Nginx with default `.env` settings (`MEDIAMTX_PLAYBACK_MODE=auto`, `MEDIAMTX_HLS_URL=http://localhost:8888`, `MEDIAMTX_WHEP_URL=http://localhost:8889`):

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_buffering off;       # Required for live MJPEG & HLS streaming
    proxy_read_timeout 120s;   # Prevents 504 timeouts during Tor RTSP probing
}
```
*(Note: With `MEDIAMTX_PLAYBACK_MODE=auto`, HTTPS requests automatically use same-origin Low-Latency HLS over port `443`—compatible with Cloudflare and Tor—while local HTTP uses low-latency WebRTC with automatic fallback to HLS.)*


---

## 🧪 Testing

Run the automated test suite to verify database models, streaming proxy, resolver, and admin permissions:

```bash
# Linux / macOS
./venv/bin/python3 tests/test_api.py

# Windows
.\venv\Scripts\python.exe tests\test_api.py
```

---

## ⚖️ Legal & Ethical Disclaimer

> [!WARNING]
> This platform is built solely for **educational, defensive auditing, and authorized security research purposes**.
> - Accessing or viewing non-public surveillance systems without authorization violates computer crime and privacy laws (e.g. U.S. CFAA, UK Computer Misuse Act, EU GDPR).
> - Do not attempt to bypass access controls or intercept private communications.
> - Report vulnerable infrastructure responsibly via Coordinated Vulnerability Disclosure (CVD).
