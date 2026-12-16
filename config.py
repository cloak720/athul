"""
Central configuration for Sentinel.

Every value comes from environment variables. A local `.env` file (see
`.env.example`) is loaded automatically so that nothing sensitive has to live
in the source code.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

APP_NAME = "SENTINEL"
APP_TAGLINE = "Authentication Monitoring & Intrusion Detection"
APP_VERSION = "1.0.0"


def _env_str(name: str, default: str = "") -> str:
    value = os.getenv(name)
    return default if value is None else value.strip()


def _env_int(name: str, default: int, minimum: int | None = None) -> int:
    raw = os.getenv(name)
    try:
        value = int(raw) if raw not in (None, "") else default
    except ValueError:
        value = default
    if minimum is not None and value < minimum:
        value = minimum
    return value


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class DatabaseConfig:
    host: str
    port: int
    user: str
    password: str
    name: str
    pool_size: int
    connect_timeout: int

    def is_configured(self) -> bool:
        return bool(self.host and self.user and self.name)


@dataclass(frozen=True)
class SmtpConfig:
    host: str
    port: int
    username: str
    password: str
    sender: str
    use_tls: bool
    use_ssl: bool

    def is_configured(self) -> bool:
        return bool(self.host and self.sender)


@dataclass(frozen=True)
class Settings:
    app_env: str
    app_base_url: str
    session_timeout_minutes: int
    reset_token_minutes: int
    show_dev_reset_link: bool
    trust_proxy_headers: bool
    detection_lookback_minutes: int
    smtp: SmtpConfig

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def dev_reset_link_allowed(self) -> bool:
        """The on-screen reset link is a demo aid only: never in production,
        and never when real email delivery is available."""
        return (
            not self.is_production
            and self.show_dev_reset_link
            and not self.smtp.is_configured()
        )


@lru_cache(maxsize=1)
def get_db_config() -> DatabaseConfig:
    return DatabaseConfig(
        host=_env_str("DB_HOST", "localhost"),
        port=_env_int("DB_PORT", 3306, minimum=1),
        user=_env_str("DB_USER", ""),
        password=os.getenv("DB_PASSWORD", ""),
        name=_env_str("DB_NAME", "sentinel_db"),
        pool_size=min(_env_int("DB_POOL_SIZE", 5, minimum=1), 32),
        connect_timeout=_env_int("DB_CONNECT_TIMEOUT", 10, minimum=1),
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    app_env = _env_str("APP_ENV", "development").lower()
    smtp = SmtpConfig(
        host=_env_str("SMTP_HOST"),
        port=_env_int("SMTP_PORT", 587, minimum=1),
        username=_env_str("SMTP_USERNAME"),
        password=os.getenv("SMTP_PASSWORD", ""),
        sender=_env_str("SMTP_FROM"),
        use_tls=_env_bool("SMTP_USE_TLS", True),
        use_ssl=_env_bool("SMTP_USE_SSL", False),
    )
    return Settings(
        app_env=app_env,
        app_base_url=_env_str("APP_BASE_URL", "http://localhost:8501").rstrip("/"),
        session_timeout_minutes=_env_int("SESSION_TIMEOUT_MINUTES", 30, minimum=5),
        reset_token_minutes=_env_int("RESET_TOKEN_MINUTES", 15, minimum=1),
        show_dev_reset_link=_env_bool("SHOW_DEV_RESET_LINK", True),
        trust_proxy_headers=_env_bool("TRUST_PROXY_HEADERS", False),
        detection_lookback_minutes=_env_int("DETECTION_LOOKBACK_MINUTES", 30, minimum=10),
        smtp=smtp,
    )


def reload_config() -> None:
    """Drop cached configuration (used by tests and after editing .env)."""
    get_db_config.cache_clear()
    get_settings.cache_clear()
