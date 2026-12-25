# Contributing to WorldCams

Thank you for your interest in contributing to **WorldCams**! This guide covers development setup, testing, architecture conventions, and pull request hygiene.

---

## Ethical Scope

WorldCams is strictly an **educational, defensive auditing, and authorized security research** platform. Contributions must **never**:
- Add exploit payloads, credential brute-forcing against arbitrary targets, or authentication bypasses.
- Weaken WAF, CSRF, SSRF, or anti-honeypot web sandbox protections.
- Leak private camera streams, credentials, or personal data in commits or test fixtures.

---

## Development Setup

### Prerequisites
- **Python 3.10+**
- **Git**
- *(Optional)* **Docker / Docker Compose** for container testing
- *(Optional)* **Tor** (`tor` service) for Tor privacy integration checks

### Local Virtual Environment
```bash
git clone <your-fork-url>
cd world-cams

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate        # Windows: .\venv\Scripts\activate

# Install core runtime dependencies
pip install -r requirements.txt

# Configure local environment
cp .env.example .env
```

To start MediaMTX + FastAPI locally:
```bash
# Linux / macOS
./scripts/run.sh

# Windows
run.bat
```

### Optional ML Dependencies (Visual Context Classifier)
Only install ML packages if you are working on [`backend/services/visual_classifier.py`](backend/services/visual_classifier.py) or [`scripts/classify_previews.py`](scripts/classify_previews.py):

```bash
./venv/bin/pip install -r requirements-ml.txt
```

Keep heavy ML imports (`torch`, `transformers`, `PIL`, `numpy`) strictly **lazy** inside methods so the main API server and slim Docker image continue running with zero ML overhead.

---

## Running Tests

Before opening a pull request, make sure syntax checks and the automated API/integration test suite pass cleanly:

```bash
# Syntax verification
./venv/bin/python -m py_compile backend/*.py backend/services/*.py scripts/classify_previews.py tests/test_api.py

# Full automated test suite (Linux / macOS)
./venv/bin/python tests/test_api.py

# Windows
.\venv\Scripts\python.exe tests\test_api.py
```

When adding new features or fixing bugs:
- Add or update test coverage inside [`tests/test_api.py`](tests/test_api.py).
- Always clean up any synthetic test rows inserted into SQLite inside a `try ... finally` block so local databases remain untouched.
- Never make live external network requests in tests — mock upstream services (Shodan, InternetDB, camera endpoints) with local test servers or mocks.

---

## Common Contribution Areas

### Adding RTSP Vendor Profiles or Paths
1. Edit `VENDOR_RTSP_PROFILES` in [`backend/services/rtsp_resolver.py`](backend/services/rtsp_resolver.py).
2. Keep vendor fingerprints specific (avoid matching generic tokens that mislabel unrelated devices).
3. Add verification assertions in [`tests/test_api.py`](tests/test_api.py).

### Updating Visual Context Categories or Prompts
1. Edit `VISUAL_CONTEXTS` and gating helpers in [`backend/services/visual_classifier.py`](backend/services/visual_classifier.py).
2. Keep `google/siglip2-base-patch16-224` as the lightweight default in [`backend/config.py`](backend/config.py) so CPU-only setups stay fast; validate accuracy improvements with `--model google/siglip2-so400m-patch14-384` on a sample (`--limit 100`) before proposing changes.
3. Avoid generic camera/meta words (e.g., `"cctv"`, `"nighttime"`, `"traffic camera"`) inside semantic scene prompts — they distort zero-shot cosine similarities across unrelated classes.

### Frontend Changes
- Frontend code is framework-free vanilla HTML/CSS/JS under [`frontend/`](frontend/).
- Preserve responsive mobile navigation, cascading filter behavior in [`frontend/js/app.js`](frontend/js/app.js), and CSRF header handling on all mutating `fetch()` calls.

---

## Pull Request Checklist

- [ ] Code is clean, minimal, and follows existing backend/frontend patterns.
- [ ] [`tests/test_api.py`](tests/test_api.py) passes completely with zero failures.
- [ ] Documentation in [`README.md`](README.md) or [`docs/DOCUMENTATION.md`](docs/DOCUMENTATION.md) is updated if flags, endpoints, or `.env` variables changed.
- [ ] **No sensitive or oversized files committed**: never commit `.env`, API keys, certificates (`*.crt`, `*.key`), `venv/`, `bin/`, or multi-hundred-MB preview databases (`world_cams_large.db` or full preview dumps).
- [ ] PR description clearly explains **what** changed, **why**, and **how it was verified**.
