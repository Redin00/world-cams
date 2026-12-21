#!/usr/bin/env bash
set -euo pipefail

cd /app

# Forward optional public host override to MediaMTX WebRTC ICE candidates
if [ -n "${MEDIAMTX_PUBLIC_HOST:-}" ]; then
    export MTX_WEBRTCADDITIONALHOSTS="${MEDIAMTX_PUBLIC_HOST}"
    echo "[*] Configured WebRTC Additional Host: ${MEDIAMTX_PUBLIC_HOST}"
fi

# Guard against Docker creating an empty directory when a missing DB file is bind-mounted
if [ -d "/app/world_cams.db" ]; then
    echo "[ERROR] /app/world_cams.db is a directory instead of a SQLite file." >&2
    echo "        Ensure ./world_cams.db exists on the host before starting Compose." >&2
    exit 1
fi

# Always bind to 0.0.0.0 inside containers so published ports are reachable
APP_PORT="${APP_PORT:-8000}"
STREAM_DEBUG_LOWER="$(printf '%s' "${STREAM_DEBUG:-false}" | tr '[:upper:]' '[:lower:]')"
UVICORN_LOG_LEVEL="info"
if [ "${STREAM_DEBUG_LOWER}" = "true" ] || [ "${STREAM_DEBUG_LOWER}" = "1" ]; then
    export MTX_LOGLEVEL="debug"
    UVICORN_LOG_LEVEL="debug"
    echo "[*] Debug logging ENABLED (STREAM_DEBUG=true, MediaMTX=debug, Uvicorn=debug)"
fi

echo "[*] Starting WorldCams on 0.0.0.0:${APP_PORT} (MediaMTX managed by FastAPI lifespan)..."
exec python3 -m uvicorn backend.main:app \
    --host 0.0.0.0 \
    --port "${APP_PORT}" \
    --log-level "${UVICORN_LOG_LEVEL}"
