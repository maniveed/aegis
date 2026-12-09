"""Centralized configuration for AEGIS using pydantic-settings.

All runtime configuration enters through this module so no application code
reads process environment variables directly.
"""

import hashlib
import hmac
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

from aegis.guard.contracts import GuardrailLayerSwitch

_DEFAULT_DEV_PEPPER = "aegis-local-dev-pepper-not-for-prod"
_DEFAULT_APP_DB_PASSWORD = "aegis-app-local"  # noqa: S105 - dev/CI default rejected in hosted envs
_DEFAULT_PLATFORM_DB_PASSWORD = "aegis-platform-local"  # noqa: S105 - dev/CI default rejected in hosted envs
_DEFAULT_LOCAL_KEK_SECRET = "aegis-local-dev-kek-not-for-prod"  # noqa: S105 - dev/CI default rejected in hosted envs
_DEFAULT_GUARDRAIL_SIGNING_SECRET = "aegis-local-dev-guardrail-sign-not-for-prod"  # noqa: S105 - dev/CI default rejected in hosted envs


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
    service_version: str = "1.0.0"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    api_host: str = "0.0.0.0"  # noqa: S104  # nosec B104
    api_port: int = Field(default=8000, ge=1, le=65535)
    web_concurrency: int = Field(default=4, ge=1, le=32)
    max_body_size_bytes: int = Field(default=1_048_576, ge=1024)
    gzip_enabled: bool = True
    gzip_minimum_size: int = Field(default=512, ge=128, le=65536)

    database_url: str = "postgresql+asyncpg://aegis:aegis@localhost:5432/aegis"
    runtime_database_url: str | None = None
    platform_database_url: str | None = None
    app_db_password: SecretStr = Field(default=SecretStr(_DEFAULT_APP_DB_PASSWORD))
    platform_db_password: SecretStr = Field(default=SecretStr(_DEFAULT_PLATFORM_DB_PASSWORD))
    verify_db_role_on_startup: bool = True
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

    key_provider_backend: Literal["local", "aws_kms"] = "local"
    local_kek_secret: SecretStr = Field(default=SecretStr(_DEFAULT_LOCAL_KEK_SECRET))
    aws_kms_key_id: str | None = None
    aws_region: str = "ap-south-1"

    max_upload_bytes: int = Field(default=5_242_880, ge=1024, le=52_428_800)
    chunk_size_tokens: int = Field(default=180, ge=20, le=2000)
    chunk_overlap_tokens: int = Field(default=30, ge=0, le=500)
    rag_top_k: int = Field(default=6, ge=1, le=50)
    rag_hnsw_ef_search: int = Field(default=100, ge=10, le=500)

    llm_default_provider: Literal["mock", "ollama", "gemini", "openai"] = "mock"
    llm_fallback_provider: Literal["mock", "ollama", "gemini", "openai"] | None = None
    mock_llm_mode: Literal["echo", "scripted", "vulnerable"] = "echo"
    llm_timeout_seconds: float = Field(default=30.0, gt=0.5, le=300.0)
    llm_retry_max_attempts: int = Field(default=2, ge=1, le=6)
    llm_retry_budget: int = Field(default=10, ge=1, le=100)
    llm_circuit_failure_threshold: int = Field(default=3, ge=1, le=50)
    llm_circuit_recovery_seconds: float = Field(default=30.0, gt=1.0, le=600.0)

    ollama_base_url: str = "http://localhost:11434"
    ollama_default_model: str = "llama3.2:3b"
    gemini_api_key: SecretStr | None = None
    gemini_default_model: str = "gemini-4-hydrogen"
    gemini_embedding_model: str = "gemini-embedding-001"
    openai_base_url: str = "https://api.openai.com"
    openai_api_key: SecretStr | None = None
    openai_default_model: str = "gpt-4o-mini"

    celery_task_always_eager: bool = False

    pii_vault_ttl_seconds: int = Field(default=86400, ge=60, le=31_536_000)
    pii_detector_timeout_seconds: float = Field(default=5.0, gt=0.1, le=60.0)
    pii_format_preserving_default: bool = False
    pii_spacy_model: str = "en_core_web_sm"

    guardrails_enabled: bool = True
    guardrail_l0_enabled: bool = True
    guardrail_l1_enabled: bool = True
    guardrail_l2_enabled: bool = True
    guardrail_l3_enabled: bool = True
    guardrail_l4_enabled: bool = True
    guardrail_l5_enabled: bool = True
    guardrail_policy_signing_secret: SecretStr | None = None
    guardrail_classifier_max_workers: int = Field(default=2, ge=1, le=16)
    guardrail_classifier_timeout_seconds: float = Field(default=2.0, gt=0.1, le=30.0)
    guardrail_onnx_model_path: str | None = None
    guardrail_onnx_config_path: str | None = None
    guardrail_policy_cache_ttl_seconds: float = Field(default=30.0, ge=0.0, le=3600.0)

    telemetry_enabled: bool = True
    otel_exporter_endpoint: str | None = None
    otel_service_name: str | None = None
    telemetry_max_tenant_label_cardinality: int = Field(default=50, ge=1, le=5000)
    alert_webhook_url: str | None = None

    rate_limit_enabled: bool = True
    rate_limit_tenant_rpm: int = Field(default=120, ge=1, le=100_000)
    rate_limit_user_rpm: int = Field(default=60, ge=1, le=100_000)
    rate_limit_api_key_rpm: int = Field(default=120, ge=1, le=100_000)
    rate_limit_tenant_tpm: int = Field(default=200_000, ge=100, le=100_000_000)
    rate_limit_user_tpm: int = Field(default=100_000, ge=100, le=100_000_000)
    rate_limit_api_key_tpm: int = Field(default=200_000, ge=100, le=100_000_000)
    rate_limit_burst_multiplier: float = Field(default=1.5, ge=1.0, le=10.0)
    rate_limit_local_fallback_factor: float = Field(default=0.5, gt=0.05, le=1.0)

    llm_bulkhead_max_concurrency: int = Field(default=16, ge=1, le=512)
    ingest_bulkhead_max_concurrency: int = Field(default=8, ge=1, le=256)
    db_bulkhead_max_concurrency: int = Field(default=32, ge=1, le=512)
    wfq_max_queue_size: int = Field(default=256, ge=8, le=4096)
    wfq_wait_timeout_seconds: float = Field(default=15.0, gt=0.1, le=300.0)

    cors_allowed_origins: tuple[str, ...] = ()
    max_json_depth: int = Field(default=32, ge=4, le=256)
    request_timeout_seconds: float = Field(default=60.0, gt=0.5, le=600.0)
    idempotency_ttl_seconds: int = Field(default=86400, ge=60, le=604800)
    csp_policy: str = (
        "default-src 'self'; img-src 'self' data:; object-src 'none'; "
        "frame-ancestors 'none'; base-uri 'self'"
    )

    audit_worm_backend: Literal["local", "s3_object_lock"] = "local"
    audit_worm_local_dir: str | None = None
    audit_worm_s3_bucket: str | None = None
    audit_worm_s3_prefix: str = "audit-anchors/"
    audit_worm_retention_days: int = Field(default=365, ge=1, le=3650)
    audit_worm_endpoint_url: str | None = None

    @model_validator(mode="after")
    def _reject_default_secrets_in_hosted_envs(self) -> "Settings":
        if self.env == "prod" and self.mock_llm_mode == "vulnerable":
            raise ValueError("AEGIS_MOCK_LLM_MODE=vulnerable is forbidden in prod.")
        if self.env in {"dev", "demo", "prod"}:
            if self.api_key_pepper.get_secret_value() == _DEFAULT_DEV_PEPPER:
                raise ValueError("AEGIS_API_KEY_PEPPER must be overridden outside local/ci.")
            if (
                self.runtime_database_url is None
                and self.app_db_password.get_secret_value() == _DEFAULT_APP_DB_PASSWORD
            ):
                raise ValueError("AEGIS_APP_DB_PASSWORD must be overridden outside local/ci.")
            if (
                self.platform_database_url is None
                and self.platform_db_password.get_secret_value() == _DEFAULT_PLATFORM_DB_PASSWORD
            ):
                raise ValueError("AEGIS_PLATFORM_DB_PASSWORD must be overridden outside local/ci.")
            if (
                self.key_provider_backend == "local"
                and self.local_kek_secret.get_secret_value() == _DEFAULT_LOCAL_KEK_SECRET
            ):
                raise ValueError("AEGIS_LOCAL_KEK_SECRET must be overridden outside local/ci.")
            if (
                self.guardrail_policy_signing_secret is not None
                and self.guardrail_policy_signing_secret.get_secret_value()
                == _DEFAULT_GUARDRAIL_SIGNING_SECRET
            ):
                raise ValueError(
                    "AEGIS_GUARDRAIL_POLICY_SIGNING_SECRET must be overridden outside local/ci."
                )
            if (
                self.key_provider_backend == "aws_kms"
                and self.guardrail_policy_signing_secret is None
            ):
                raise ValueError(
                    "AEGIS_GUARDRAIL_POLICY_SIGNING_SECRET required with aws_kms outside local/ci."
                )
            if self.key_provider_backend == "aws_kms" and not (
                self.aws_kms_key_id and self.aws_kms_key_id.strip()
            ):
                raise ValueError("AEGIS_AWS_KMS_KEY_ID is required when backend is aws_kms.")
            if not self.verify_db_role_on_startup:
                raise ValueError(
                    "AEGIS_VERIFY_DB_ROLE_ON_STARTUP cannot be false outside local/ci."
                )
            if (
                self.env == "prod"
                and self.audit_worm_backend == "s3_object_lock"
                and not (self.audit_worm_s3_bucket and self.audit_worm_s3_bucket.strip())
            ):
                raise ValueError(
                    "AEGIS_AUDIT_WORM_S3_BUCKET is required for s3_object_lock in prod."
                )
        return self

    def effective_runtime_database_url(self) -> str:
        """Return the unprivileged aegis_app database URL used for runtime DML."""
        if self.runtime_database_url is not None:
            return self.runtime_database_url
        parsed = make_url(self.database_url)
        return parsed.set(
            username="aegis_app",
            password=self.app_db_password.get_secret_value(),
        ).render_as_string(hide_password=False)

    def effective_platform_database_url(self) -> str:
        """Return the unprivileged aegis_platform database URL used for platform routes."""
        if self.platform_database_url is not None:
            return self.platform_database_url
        parsed = make_url(self.database_url)
        return parsed.set(
            username="aegis_platform",
            password=self.platform_db_password.get_secret_value(),
        ).render_as_string(hide_password=False)

    def effective_audit_worm_dir(self) -> Path:
        """Return writable WORM directory used by the offline local audit anchor store."""
        if self.audit_worm_local_dir and self.audit_worm_local_dir.strip():
            return Path(self.audit_worm_local_dir.strip())
        return Path(tempfile.gettempdir()) / "aegis_worm_anchors"

    def effective_guardrail_signing_secret(self) -> str:
        """Return explicit policy signing secret or HMAC-derived key bound to local KEK."""
        if self.guardrail_policy_signing_secret is not None:
            return self.guardrail_policy_signing_secret.get_secret_value()
        return hmac.new(
            self.local_kek_secret.get_secret_value().encode("utf-8"),
            b"aegis:guardrail_policy_signing:v1",
            hashlib.sha256,
        ).hexdigest()

    def default_guardrail_switches(self) -> GuardrailLayerSwitch:
        """Return baseline L0-L5 guardrail feature switches honoring global ablation flag."""
        if not self.guardrails_enabled:
            return GuardrailLayerSwitch.all_disabled()
        return GuardrailLayerSwitch(
            l0_normalizer=self.guardrail_l0_enabled,
            l1_rules=self.guardrail_l1_enabled,
            l2_classifier=self.guardrail_l2_enabled,
            l3_spotlighting=self.guardrail_l3_enabled,
            l4_ingest_scan=self.guardrail_l4_enabled,
            l5_output_guard=self.guardrail_l5_enabled,
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance so config is parsed once per process."""
    return Settings()
