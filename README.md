# WorldCams: Exposed Camera Intelligence & Security Awareness Platform

[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-blue.svg?style=flat)](https://github.com)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg?style=flat&logo=fastapi)](https://fastapi.tiangolo.com)
[![MediaMTX](https://img.shields.io/badge/Streaming-MediaMTX-red.svg?style=flat)](https://github.com/bluenviron/mediamtx)
[![Shodan](https://img.shields.io/badge/OSINT-Shodan%20API-red.svg?style=flat)](https://www.shodan.io)
[![Leaflet](https://img.shields.io/badge/Map-Leaflet.js-199900.svg?style=flat&logo=leaflet)](https://leafletjs.com)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg?style=flat&logo=python)](https://python.org)

**WorldCams** is a cybersecurity intelligence dashboard that discovers, maps, and audits internet-exposed IP surveillance cameras (RTSP, HTTP/MJPEG, and Web Management Consoles). It bridges RTSP streams to browser-native WebRTC and Low-Latency HLS via **MediaMTX**, handles legacy SSL/TLS camera quirks, and visualizes global exposures on an interactive dark-mode map.

> **Full Database (with embedded preview images):** A larger SQLite database containing locally scraped `image_bytes` previews and pre-computed AI visual context labels (classified with `google/siglip2-so400m-patch14-384`) is available here: [Download Full DB (`ufile.io`)](https://ufile.io/2gnbwr8l). Replace `world_cams.db` with the downloaded file to load previews locally without hitting Shodan.

---

## ⚡ Quickstart

### Prerequisites
- **Git** and **Python 3.10+** (or **Docker / Docker Compose**)
- Works natively on **Linux** (`x86_64`, `ARM64`), **Windows** (`x86_64`), and **macOS**.

### 1. Clone the Repository
```bash
git clone https://github.com/Redin00/world-cams.git
cd world-cams
```

### 2. Launch WorldCams

#### 🐧 Linux / macOS
Automatically creates `venv`, installs dependencies, downloads MediaMTX, **copies `.env.example` to `.env` if missing**, and launches the platform:
```bash
./scripts/run.sh

# Optional custom port:
./scripts/run.sh 8080
```

#### 🪟 Windows
Double-click **`run.bat`** in the project root, or run from terminal (unlike `run.sh`, the Windows launcher does **not** auto-copy `.env.example` — copy it manually if you want to customize settings):
```powershell
# Optional: create .env to customize keys/ports
Copy-Item .env.example .env

# Launch (CMD or PowerShell)
run.bat 8080
# or: .\scripts\run.ps1 -Port 8080
```

#### 🐳 Docker / Docker Compose
Cross-platform container bundling Python, **MediaMTX**, **ffmpeg**, and optional **Tor** (copy `.env.example` first if you want to pass custom variables via Docker Compose):
```bash
cp .env.example .env   # Optional: edit keys/ports/ADMIN_TOKEN before starting
docker compose up -d --build
```
Changes persist directly to `./world_cams.db`. Only port `8000` (or `APP_PORT`) needs to be exposed because HLS (`/api/hls/...`) and WebRTC WHEP (`/api/whep/...`) are proxied over the same origin.

### 3. Updating
```bash
git pull

# Linux / macOS (if dependencies changed: ./venv/bin/pip install -r requirements.txt)
./scripts/run.sh

# Windows (if dependencies changed: .\venv\Scripts\pip install -r requirements.txt)
run.bat

# Docker
docker compose up -d --build
```

Once started, open: 👉 **`http://localhost:8000`**

---

## ✨ Key Features

- **Live Streaming Gateway**: Bridges RTSP (`554`, `8554`, `10554`) to browser-native **WebRTC (WHEP)** and **Low-Latency HLS** via MediaMTX, and proxies HTTP/HTTPS MJPEG streams server-side with automatic legacy SSL (`@SECLEVEL=0`) and plaintext-on-443 fallback.
- **Adaptive RTSP & Recon Engine**: Supports paid **Shodan API** searches, a **zero-credit live scraper**, optional inline SQLite screenshot extraction, adaptive vendor RTSP path resolution, and on-click **Shodan InternetDB** availability checks.
- **Interactive Map & Cascading Filters**: Progressive chunked feed loading with multi-faceted chained filtering by **Port**, **Country**, **Organization**, **Vendor/Product**, **Visual Context (AI)**, and multi-token search.
- **Optional AI Visual Context Classification (SigLIP 2)**: Categorizes stored preview screenshots (*Street & Road*, *Parking Lot*, *Night Vision (IR)*, *Multi-Cam Grid*, *Home Interior*, *Shop / Retail*, etc.). Filtering requires **no ML libraries or GPU**. When classifying new previews via `scripts/classify_previews.py`, the lightweight `google/siglip2-base-patch16-224` model is used by default, while `google/siglip2-so400m-patch14-384` is supported as a high-accuracy option for GPU hosts.
- **Opt-In Tor Privacy Proxy**: Routes camera proxies, RTSP pulls, and recon requests over Tor SOCKS5 with per-stream circuit isolation (`IsolateSocksAuth` + `NEWNYM`) and a fail-closed HTTP `503` guarantee.
- **Security Hardening**: Built-in WAF middleware, HMAC double-submit CSRF protection, SSRF guards, admin-token deletion, and script-blocked anti-honeypot web portal previews.

---

## ⚙️ Basic Configuration

Copy [`.env.example`](.env.example) to `.env` to configure optional keys and settings:

```env
SHODAN_API_KEY=                   # Optional (also configurable in UI Settings)
ADMIN_TOKEN=worldcams-admin-2026  # Required for favorites & deleting feeds
APP_PORT=8000
MEDIAMTX_PLAYBACK_MODE=auto       # auto | hls | webrtc
TOR_ENABLED=false                 # Opt-in Tor SOCKS5 privacy mode
VISUAL_CLASSIFIER_MODEL=google/siglip2-base-patch16-224
```

For full `.env` options, Nginx reverse proxy setup, Tor configuration, and AI classification commands (including the high-accuracy `google/siglip2-so400m-patch14-384` GPU option), see **[docs/DOCUMENTATION.md](docs/DOCUMENTATION.md)**.

---

## 🧪 Testing

```bash
# Linux / macOS
./venv/bin/python tests/test_api.py

# Windows
.\venv\Scripts\python.exe tests\test_api.py
```

---

## 📚 Documentation & Contributing

- **Technical Reference & Architecture**: [docs/DOCUMENTATION.md](docs/DOCUMENTATION.md)
- **Contributing Guide**: [CONTRIBUTING.md](CONTRIBUTING.md)

---

## ⚖️ Legal & Ethical Disclaimer

> [!WARNING]
> This platform is built solely for **educational, defensive auditing, and authorized security research purposes**.
> - Accessing or viewing non-public surveillance systems without authorization violates computer crime and privacy laws (e.g. U.S. CFAA, UK Computer Misuse Act, EU GDPR).
> - Do not attempt to bypass access controls or intercept private communications.
> - Report vulnerable infrastructure responsibly via Coordinated Vulnerability Disclosure (CVD).
