"""Centralized configuration for AEGIS using pydantic-settings.

All runtime configuration enters through this module so no application code
reads process environment variables directly.
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEFAULT_DEV_PEPPER = "aegis-local-dev-pepper-not-for-prod"


class Settings(BaseSettings):
    """Typed application configuration validated at startup."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    env: Literal["local", "ci", "dev", "demo", "prod"] = "local"
    service_name: str = "aegis-api"
    service_version: str = "0.1.0"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    api_host: str = "0.0.0.0"  # noqa: S104 - container bind address by config
    api_port: int = Field(default=8000, ge=1, le=65535)
    max_body_size_bytes: int = Field(default=1_048_576, ge=1024)

    database_url: str = "postgresql+asyncpg://aegis:aegis@localhost:5432/aegis"
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=10, ge=0, le=100)

    redis_url: str = "redis://localhost:6379/0"
    readiness_timeout_seconds: float = Field(default=2.0, gt=0.1, le=30.0)

    oidc_issuer: str = "http://localhost:8080/realms/aegis"
    oidc_jwks_url: str = "http://localhost:8080/realms/aegis/protocol/openid-connect/certs"
    oidc_audience: str = "aegis-api"
    oidc_allowed_algorithms: tuple[str, ...] = ("RS256", "ES256")
    jwt_clock_skew_seconds: int = Field(default=30, ge=0, le=300)
    jwks_cache_ttl_seconds: int = Field(default=300, ge=10, le=86400)
    jwks_force_refresh_cooldown_seconds: int = Field(default=10, ge=1, le=300)
    oidc_http_timeout_seconds: float = Field(default=5.0, gt=0.1, le=30.0)

    api_key_pepper: SecretStr = Field(default=SecretStr(_DEFAULT_DEV_PEPPER))

    @model_validator(mode="after")
    def _reject_default_secrets_in_hosted_envs(self) -> "Settings":
        if (
            self.env in {"dev", "demo", "prod"}
            and self.api_key_pepper.get_secret_value() == _DEFAULT_DEV_PEPPER
        ):
            raise ValueError("AEGIS_API_KEY_PEPPER must be overridden outside local/ci.")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance so config is parsed once per process."""
    return Settings()
