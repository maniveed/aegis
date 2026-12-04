"""Centralized configuration for AEGIS using pydantic-settings.

All runtime configuration enters through this module so no application code
reads process environment variables directly.
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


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


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance so config is parsed once per process."""
    return Settings()
