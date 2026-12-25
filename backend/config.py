import sys
from typing import Optional
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent

class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore"
    )

    # Shodan API Key
    SHODAN_API_KEY: Optional[str] = None
    SHODAN_SESSION_COOKIE: Optional[str] = None

    # Admin Security
    ADMIN_TOKEN: str = "worldcams-admin-2026"

    # Application Server
    APP_HOST: str = "0.0.0.0"
    APP_PORT: int = 8000
    DEBUG: bool = True
    STREAM_DEBUG: bool = False

    # MediaMTX Streaming Server
    MEDIAMTX_PATH: str = str(BASE_DIR / "bin" / ("mediamtx.exe" if sys.platform == "win32" else "mediamtx"))
    MEDIAMTX_CONFIG: str = str(BASE_DIR / "mediamtx.yml")
    MEDIAMTX_API_URL: str = "http://localhost:9997"
    MEDIAMTX_HLS_URL: str = "http://localhost:8888"
    MEDIAMTX_WHEP_URL: str = "http://localhost:8889"
    MEDIAMTX_RTSP_PORT: int = 8554
    MEDIAMTX_PLAYBACK_MODE: str = "auto"
    MEDIAMTX_HLS_TRANSCODE_AUDIO: bool = True

    @property
    def effective_playback_mode(self) -> str:
        mode = (self.MEDIAMTX_PLAYBACK_MODE or "auto").strip().lower()
        if mode in ("hls", "webrtc"):
            return mode
        # Auto: use HLS directly when proxied over HTTPS Nginx (avoids UDP/8189 WebRTC blocks)
        if self.MEDIAMTX_HLS_URL and self.MEDIAMTX_HLS_URL.lower().startswith("https://"):
            return "hls"
        return "webrtc"

    @property
    def effective_hls_url(self) -> str:
        return self.MEDIAMTX_HLS_URL.rstrip("/")

    @property
    def effective_whep_url(self) -> str:
        return self.MEDIAMTX_WHEP_URL.rstrip("/")

    # Database & Data Paths
    DATABASE_URL: str = f"sqlite+aiosqlite:///{BASE_DIR.as_posix()}/world_cams.db"
    SAMPLE_DATA_PATH: str = str(BASE_DIR / "data" / "sample_feeds.json")
    STATIC_DIR: str = str(BASE_DIR / "frontend")

    # Optional Zero-Shot Visual Context Classifier (SigLIP 2 / CLIP)
    VISUAL_CLASSIFIER_MODEL: str = "google/siglip2-base-patch16-224"
    VISUAL_CLASSIFIER_DEVICE: str = "auto"
    VISUAL_CLASSIFIER_MIN_SCORE: float = 0.045

    # Tor Anonymizer Proxy Settings (Disabled by default; selectable at runtime)
    TOR_ENABLED: bool = False
    TOR_AUTO_ROTATE: bool = True
    TOR_SOCKS_HOST: str = "127.0.0.1"
    TOR_SOCKS_PORT: int = 9050
    TOR_CONTROL_PORT: int = 9051
    TOR_CONTROL_PASSWORD: Optional[str] = None

    # WAF & Reverse Proxy Security Settings
    TRUSTED_PROXIES: str = "127.0.0.1,::1"
    ALLOW_PRIVATE_CAMERA_IPS: bool = False
    MAX_REQUEST_BODY_BYTES: int = 1048576

settings = Settings()

import ssl

def get_legacy_ssl_context() -> ssl.SSLContext:
    """
    Creates an SSL context that allows connecting to legacy surveillance cameras
    running outdated firmware with TLS 1.0, TLS 1.1, SSLv3, or legacy ciphers/DH parameters.
    Fixes SSL_ERROR_UNSUPPORTED_VERSION and ERR_SSL_VERSION_OR_CIPHER_MISMATCH.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    # 1. Enable lowest supported TLS/SSL versions (TLS 1.0, 1.1, 1.2, 1.3)
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except Exception:
        try:
            ctx.minimum_version = getattr(ssl.TLSVersion, "TLSv1", None) or ssl.TLSVersion.TLSv1_2
        except Exception:
            pass

    # 2. Lower OpenSSL SECLEVEL to 0 to permit legacy keys and ciphers (3DES, RC4, weak DH)
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except Exception:
        try:
            ctx.set_ciphers("ALL:!aNULL:!eNULL:@SECLEVEL=0")
        except Exception:
            try:
                ctx.set_ciphers("ALL:!aNULL:!eNULL")
            except Exception:
                pass

    return ctx

