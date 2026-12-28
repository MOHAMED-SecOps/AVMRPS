from functools import lru_cache
from typing import List, Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded strictly from environment variables / .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "AVMRPS"
    API_V1_PREFIX: str = "/api/v1"

    # Database
    DATABASE_URL: Optional[str] = None
    POSTGRES_USER: Optional[str] = None
    POSTGRES_PASSWORD: Optional[str] = None
    POSTGRES_DB: Optional[str] = None
    POSTGRES_HOST: str = "db"
    POSTGRES_PORT: int = 5432

    # Redis / Celery
    REDIS_URL: str = "redis://redis:6379/0"
    CELERY_WORKER_MAX_TASKS_PER_CHILD: int = 50

    # Security / Auth
    JWT_SECRET_KEY: Optional[str] = None
    MFA_ENCRYPTION_KEY: Optional[str] = None
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    FRONTEND_URL: str = "http://localhost:3000"
    PASSWORD_RESET_TOKEN_EXPIRE_MINUTES: int = 30

    # Auth Rate Limiting (Redis sliding window)
    AUTH_RATE_LIMIT_ENABLED: bool = True
    AUTH_LOGIN_RATE_LIMIT: int = 10
    AUTH_LOGIN_RATE_WINDOW_SECONDS: int = 60
    AUTH_MFA_RATE_LIMIT: int = 10
    AUTH_MFA_RATE_WINDOW_SECONDS: int = 60
    AUTH_PASSWORD_RESET_RATE_LIMIT: int = 5
    AUTH_PASSWORD_RESET_RATE_WINDOW_SECONDS: int = 300

    # Optional initial Admin bootstrap via environment
    BOOTSTRAP_ADMIN_EMAIL: Optional[str] = None
    BOOTSTRAP_ADMIN_PASSWORD: Optional[str] = None
    BOOTSTRAP_ADMIN_NAME: str = "Security Administrator"

    # External Threat Intelligence Feeds
    NVD_API_KEY: Optional[str] = None
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    CISA_KEV_URL: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    EPSS_API_URL: str = "https://api.first.org/data/v1/epss"
    THREAT_CACHE_TTL_HOURS: int = 24
    THREAT_HTTP_TIMEOUT_SECONDS: float = 10.0

    # Outbound SMTP (STARTTLS)
    SMTP_HOST: Optional[str] = None
    SMTP_PORT: int = 587
    SMTP_TLS: bool = True
    SMTP_USER: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    SMTP_FROM: Optional[str] = None

    # Active Scanner Guardrails
    ACTIVE_SCAN_TIMEOUT_SECONDS: int = 300
    ALLOWED_SCAN_CIDRS: str = Field(
        default="127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128,fc00::/7"
    )
    ALLOWED_SCAN_HOSTS: str = Field(default="")

    # Strix Opt-In Autonomous AI Pentesting
    STRIX_ENABLED: bool = False
    STRIX_LLM: str = ""
    LLM_API_KEY: Optional[str] = None
    STRIX_RUNS_DIR: str = "/data/strix_runs"
    STRIX_TIMEOUT_SECONDS: int = 900

    # OpenVAS / Greenbone Community Edition (Opt-In)
    OPENVAS_ENABLED: bool = False
    OPENVAS_SOCKET_PATH: str = "/run/gvmd/gvmd.sock"
    OPENVAS_HOST: Optional[str] = None
    OPENVAS_PORT: int = 9390
    OPENVAS_USERNAME: str = "admin"
    OPENVAS_PASSWORD: Optional[str] = None
    OPENVAS_TIMEOUT_SECONDS: int = 1800
    OPENVAS_POLL_INTERVAL_SECONDS: int = 5

    # Storage & CORS
    UPLOAD_DIR: str = "/data/uploads"
    MAX_UPLOAD_BYTES: int = 50 * 1024 * 1024
    MAX_COMMENT_ATTACHMENT_BYTES: int = 10 * 1024 * 1024
    CORS_ORIGINS: str = Field(default="http://localhost:3000,http://127.0.0.1:3000")

    @property
    def sqlalchemy_database_url(self) -> str:
        if self.DATABASE_URL:
            return self.DATABASE_URL
        if self.POSTGRES_USER and self.POSTGRES_PASSWORD and self.POSTGRES_DB:
            return (
                f"postgresql+psycopg2://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
                f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
            )
        return "sqlite:///./avmrps_dev.db"

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @staticmethod
    def _is_configured_secret_or_model(value: Optional[str]) -> bool:
        cleaned = (value or "").strip()
        if not cleaned:
            return False
        upper = cleaned.upper()
        if upper.startswith(("REPLACE_WITH_", "CHANGE_ME", "<", "YOUR_", "YOUR-")):
            return False
        return True

    @property
    def is_strix_llm_configured(self) -> bool:
        return self._is_configured_secret_or_model(
            self.STRIX_LLM
        ) and self._is_configured_secret_or_model(self.LLM_API_KEY)


@lru_cache
def get_settings() -> Settings:
    return Settings()
