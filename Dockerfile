# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_HOST=0.0.0.0 \
    APP_PORT=8000 \
    MEDIAMTX_PATH=/app/bin/mediamtx \
    MEDIAMTX_CONFIG=/app/mediamtx.yml \
    MEDIAMTX_API_URL=http://127.0.0.1:9997 \
    MEDIAMTX_HLS_URL=http://127.0.0.1:8888 \
    MEDIAMTX_WHEP_URL=http://127.0.0.1:8889 \
    MEDIAMTX_RTSP_PORT=8554 \
    DATABASE_URL=sqlite+aiosqlite:////app/world_cams.db

WORKDIR /app

# Runtime dependencies:
# - ca-certificates/curl/tar: MediaMTX installer, healthcheck & HTTPS probes
# - ffmpeg: hybrid HLS audio/video transcoding sidecar for non-HLS camera codecs
# - tor: optional managed SOCKS5 proxy daemon (disabled by default via TOR_ENABLED=false)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        tar \
        ffmpeg \
        tor \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies first for better layer caching
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Download MediaMTX matching the container architecture (amd64 / arm64 / armv7)
COPY scripts/install_mediamtx.sh ./scripts/install_mediamtx.sh
RUN chmod +x ./scripts/install_mediamtx.sh \
    && ./scripts/install_mediamtx.sh

# Copy application source & default light database
COPY backend/ ./backend/
COPY frontend/ ./frontend/
COPY data/ ./data/
COPY mediamtx.yml ./mediamtx.yml
COPY world_cams.db ./world_cams.db
COPY scripts/docker-entrypoint.sh ./scripts/docker-entrypoint.sh
RUN chmod +x ./scripts/docker-entrypoint.sh \
    && mkdir -p /app/.tor_data

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${APP_PORT:-8000}/api/health" || exit 1

ENTRYPOINT ["/app/scripts/docker-entrypoint.sh"]
