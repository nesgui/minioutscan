# minioutscan/config.py
"""Application configuration via pydantic-settings and .env file."""

import warnings
from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_INSECURE_SECRETS = {
    "changeme_in_production_use_a_long_random_string",
    "changeme_in_production",
    "changeme_agent_secret",
    "changeme",
}


class Settings(BaseSettings):
    """Global application settings loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    # Application
    APP_ENV: str = "development"

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://minioutscan:minioutscan@db:5432/minioutscan"

    # Redis / Celery
    REDIS_URL: str = "redis://redis:6379/0"

    # JWT Auth
    SECRET_KEY: str = "changeme_in_production_use_a_long_random_string"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Cookies (httpOnly)
    COOKIE_SECURE: bool = False   # True en production (HTTPS)
    COOKIE_SAMESITE: str = "lax"  # "strict" recommandé en prod

    # CORS — liste séparée par virgules
    ALLOWED_ORIGINS: str = "http://localhost:3000,http://localhost:5173"

    # Seed admin (laissez ADMIN_PASSWORD vide pour génération automatique)
    ADMIN_EMAIL: str = "admin@minioutscan.local"
    ADMIN_PASSWORD: str = ""

    # Protection bruteforce
    MAX_LOGIN_ATTEMPTS: int = 5
    LOCKOUT_MINUTES: int = 15

    # SMTP
    SMTP_HOST: str = "smtp.example.com"
    SMTP_PORT: int = 587
    SMTP_USER: str = "alerts@example.com"
    SMTP_PASSWORD: str = ""
    SMTP_FROM: str = "MiniOutscan <alerts@example.com>"
    SMTP_TLS: bool = True

    # Slack
    SLACK_WEBHOOK_URL: str = ""

    # OWASP ZAP
    ZAP_API_URL: str = "http://zap:8080"
    ZAP_API_KEY: str = "changeme"

    # Scan defaults
    SCAN_DEFAULT_PORT_RANGE: str = "1-5500"
    PCI_CVSS_FAIL_THRESHOLD: float = 4.0

    # NVD API (optional key for higher rate limit)
    NVD_API_KEY: str = ""
    NVD_BASE_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # EPSS API
    EPSS_BASE_URL: str = "https://api.first.org/data/v1/epss"

    # Agent shared secret
    AGENT_SECRET: str = "changeme_agent_secret"

    # Diagnostics (ne jamais activer sur un environnement public)
    MINIOUTSCAN_DEBUG_500_DETAIL: bool = False

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, v: str) -> str:
        if v in _INSECURE_SECRETS:
            warnings.warn(
                "SECRET_KEY est une valeur par défaut non sécurisée. "
                "Générez une clé forte : python -c \"import secrets; print(secrets.token_hex(32))\"",
                UserWarning,
                stacklevel=2,
            )
        return v

    @field_validator("AGENT_SECRET")
    @classmethod
    def validate_agent_secret(cls, v: str) -> str:
        if v in _INSECURE_SECRETS:
            warnings.warn(
                "AGENT_SECRET est une valeur par défaut non sécurisée. "
                "Définissez un secret aléatoire fort dans .env.",
                UserWarning,
                stacklevel=2,
            )
        return v

    @property
    def allowed_origins_list(self) -> list[str]:
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]


@lru_cache()
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()


settings = get_settings()
