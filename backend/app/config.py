"""Runtime configuration. All secrets come from the environment or are generated per boot."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path


def _as_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: str | None, default: int) -> int:
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _as_list(value: str | None, default: tuple[str, ...]) -> tuple[str, ...]:
    if not value:
        return default
    items = tuple(item.strip() for item in value.split(",") if item.strip())
    return items or default


@dataclass(frozen=True)
class Settings:
    app_name: str = "RAT Flea CoadBeat"
    product_family: str = "RAT Flea Cyber"
    website: str = "https://ratfleacyber.com"
    environment: str = field(default_factory=lambda: os.getenv("COADBEAT_ENV", "development"))
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("COADBEAT_DATA_DIR", str(Path(__file__).resolve().parents[1] / "data"))))
    database_url: str = field(default_factory=lambda: os.getenv("COADBEAT_DATABASE_URL", ""))
    jwt_secret: str = field(default_factory=lambda: os.getenv("COADBEAT_JWT_SECRET", ""))
    jwt_ttl_minutes: int = 480
    demo_mode: bool = False
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: _as_list(
            os.getenv("COADBEAT_CORS_ORIGINS"), ("http://127.0.0.1:5173", "http://localhost:5173")
        )
    )
    max_request_bytes: int = 2_000_000

    # First administrator for a new public deployment (no demo mode).
    bootstrap_admin_email: str = field(default_factory=lambda: os.getenv("COADBEAT_BOOTSTRAP_ADMIN_EMAIL", ""))
    bootstrap_admin_password: str = field(default_factory=lambda: os.getenv("COADBEAT_BOOTSTRAP_ADMIN_PASSWORD", ""))
    bootstrap_admin_name: str = field(default_factory=lambda: os.getenv("COADBEAT_BOOTSTRAP_ADMIN_NAME", "Platform Administrator"))

    # Identity
    mfa_issuer: str = "RAT Flea CoadBeat"
    password_reset_ttl_minutes: int = 30
    login_rate_limit_per_minute: int = 10
    login_lockout_threshold: int = 5
    login_lockout_minutes: int = 15
    oidc_enabled: bool = field(default_factory=lambda: _as_bool(os.getenv("COADBEAT_OIDC_ENABLED"), False))
    oidc_issuer: str = field(default_factory=lambda: os.getenv("COADBEAT_OIDC_ISSUER", ""))
    oidc_client_id: str = field(default_factory=lambda: os.getenv("COADBEAT_OIDC_CLIENT_ID", ""))
    oidc_client_secret: str = field(default_factory=lambda: os.getenv("COADBEAT_OIDC_CLIENT_SECRET", ""))
    oidc_redirect_uri: str = field(default_factory=lambda: os.getenv("COADBEAT_OIDC_REDIRECT_URI", ""))
    oidc_scopes: str = field(default_factory=lambda: os.getenv("COADBEAT_OIDC_SCOPES", "openid profile email"))
    oidc_role_claim: str = field(default_factory=lambda: os.getenv("COADBEAT_OIDC_ROLE_CLAIM", "roles"))
    smtp_host: str = field(default_factory=lambda: os.getenv("COADBEAT_SMTP_HOST", ""))
    smtp_port: int = field(default_factory=lambda: _as_int(os.getenv("COADBEAT_SMTP_PORT"), 587))
    smtp_username: str = field(default_factory=lambda: os.getenv("COADBEAT_SMTP_USERNAME", ""))
    smtp_password: str = field(default_factory=lambda: os.getenv("COADBEAT_SMTP_PASSWORD", ""))
    smtp_from: str = field(default_factory=lambda: os.getenv("COADBEAT_SMTP_FROM", "no-reply@ratfleacyber.com"))
    smtp_use_tls: bool = field(default_factory=lambda: _as_bool(os.getenv("COADBEAT_SMTP_USE_TLS"), True))

    # Storage
    storage_backend: str = field(default_factory=lambda: os.getenv("COADBEAT_STORAGE_BACKEND", "local"))
    s3_bucket: str = field(default_factory=lambda: os.getenv("COADBEAT_S3_BUCKET", ""))
    s3_region: str = field(default_factory=lambda: os.getenv("COADBEAT_S3_REGION", "us-east-1"))
    s3_endpoint_url: str = field(default_factory=lambda: os.getenv("COADBEAT_S3_ENDPOINT_URL", ""))
    s3_access_key_id: str = field(default_factory=lambda: os.getenv("COADBEAT_S3_ACCESS_KEY_ID", ""))
    s3_secret_access_key: str = field(default_factory=lambda: os.getenv("COADBEAT_S3_SECRET_ACCESS_KEY", ""))

    # Queue and observability
    queue_enabled: bool = field(default_factory=lambda: _as_bool(os.getenv("COADBEAT_QUEUE_ENABLED"), False))
    metrics_enabled: bool = field(default_factory=lambda: _as_bool(os.getenv("COADBEAT_METRICS_ENABLED"), True))
    audit_sink_url: str = field(default_factory=lambda: os.getenv("COADBEAT_AUDIT_SINK_URL", ""))
    audit_sink_file: str = field(default_factory=lambda: os.getenv("COADBEAT_AUDIT_SINK_FILE", ""))
    audit_sink_webhook: str = field(default_factory=lambda: os.getenv("COADBEAT_AUDIT_SINK_WEBHOOK", ""))

    # Sandbox
    sandbox_mode: str = field(default_factory=lambda: os.getenv("COADBEAT_SANDBOX_MODE", "process"))
    sandbox_docker_image: str = field(default_factory=lambda: os.getenv("COADBEAT_SANDBOX_DOCKER_IMAGE", "python:3.12-slim"))
    sandbox_network: str = field(default_factory=lambda: os.getenv("COADBEAT_SANDBOX_NETWORK", "none"))

    # Optional narrative layer (deterministic core is unchanged)
    narrative_enabled: bool = field(default_factory=lambda: _as_bool(os.getenv("COADBEAT_NARRATIVE_ENABLED"), False))
    narrative_base_url: str = field(default_factory=lambda: os.getenv("COADBEAT_NARRATIVE_BASE_URL", ""))
    narrative_api_key: str = field(default_factory=lambda: os.getenv("COADBEAT_NARRATIVE_API_KEY", ""))
    narrative_model: str = field(default_factory=lambda: os.getenv("COADBEAT_NARRATIVE_MODEL", "gpt-4o-mini"))

    def __post_init__(self) -> None:
        if self.environment.lower() in {"production", "prod"} and not os.getenv("COADBEAT_JWT_SECRET"):
            raise RuntimeError("COADBEAT_JWT_SECRET must be set in production. A random per-boot secret is not used there.")
        data_dir = Path(self.data_dir).resolve()
        object.__setattr__(self, "data_dir", data_dir)
        if not self.database_url:
            db_path = data_dir / "coadbeat.db"
            object.__setattr__(self, "database_url", f"sqlite:///{db_path.as_posix()}")
        if not self.jwt_secret:
            object.__setattr__(self, "jwt_secret", secrets.token_urlsafe(48))
        env_demo = _as_bool(os.getenv("COADBEAT_DEMO_MODE"), self.environment == "development")
        object.__setattr__(self, "demo_mode", env_demo)

    @property
    def workspace_root(self) -> Path:
        return self.data_dir / "workspaces"

    @property
    def report_root(self) -> Path:
        return self.data_dir / "reports"

    @property
    def audit_sink_path(self) -> Path | None:
        if self.audit_sink_file:
            return Path(self.audit_sink_file)
        if self.audit_sink_url:
            return Path(self.audit_sink_url)
        return None

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"production", "prod"}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
