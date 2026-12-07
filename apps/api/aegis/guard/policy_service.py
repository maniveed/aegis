"""HMAC-signed per-tenant YAML guardrail policy verification, caching, and hot reload."""

import hashlib
import hmac
import logging
import time
from dataclasses import dataclass
from uuid import UUID

import yaml
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.tenancy import require_tenant_id
from aegis.db.models import GuardrailPolicy
from aegis.db.repositories import GuardrailPolicyRepository
from aegis.guard.contracts import GuardrailError, TenantGuardrailPolicy

logger = logging.getLogger("aegis.guard.policy")

DEFAULT_POLICY_YAML = """\
version: 1
input:
  normalizer_enabled: true
  classifier:
    enabled: true
    block_above: 0.92
    flag_above: 0.70
  rules:
    enabled: true
    pack: core-2026.12
    extra: []
retrieval:
  quarantine_on:
    - flag
    - block
  spotlight: true
  ingest_scan_enabled: true
output:
  enabled: true
  canary:
    action: block
    severity: critical
  urls:
    allow: []
    images: deny
  pii:
    action: redact
streaming:
  holdback_tokens: 64
"""


def sign_policy_yaml(
    signing_secret: str,
    *,
    tenant_id: UUID,
    version: int,
    policy_yaml: str,
) -> str:
    """Compute canonical HMAC-SHA256 signature binding tenant, version, and YAML body."""
    canonical = f"{tenant_id}|{version}|{policy_yaml}".encode()
    return hmac.new(
        signing_secret.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()


def verify_policy_signature(
    signing_secret: str,
    *,
    tenant_id: UUID,
    version: int,
    policy_yaml: str,
    signature_hmac: str,
) -> bool:
    """Verify tenant policy HMAC-SHA256 signature in constant time."""
    expected = sign_policy_yaml(
        signing_secret,
        tenant_id=tenant_id,
        version=version,
        policy_yaml=policy_yaml,
    )
    return hmac.compare_digest(expected, signature_hmac)


def parse_policy_yaml(policy_yaml: str) -> TenantGuardrailPolicy:
    """Parse and schema-validate YAML text safely using yaml.safe_load."""
    try:
        raw = yaml.safe_load(policy_yaml)
    except yaml.YAMLError as exc:
        raise GuardrailError(f"Invalid guardrail policy YAML syntax: {exc}") from exc
    if not isinstance(raw, dict):
        raise GuardrailError("Guardrail policy YAML must be a mapping document.")
    try:
        return TenantGuardrailPolicy.model_validate(raw)
    except ValidationError as exc:
        raise GuardrailError(f"Guardrail policy validation failed: {exc}") from exc


@dataclass(frozen=True, slots=True)
class LoadedPolicyRecord:
    """Verified active policy paired with its DB version and cache timestamp."""

    policy: TenantGuardrailPolicy
    raw_yaml: str
    signature_hmac: str
    key_id: str
    loaded_monotonic: float


class GuardrailPolicyService:
    """Tenant-scoped HMAC-verified policy loader with instant hot reload support."""

    def __init__(
        self,
        *,
        signing_secret: str,
        cache_ttl_seconds: float = 30.0,
    ) -> None:
        self._signing_secret = signing_secret
        self._cache_ttl_seconds = cache_ttl_seconds
        self._cache: dict[UUID, LoadedPolicyRecord] = {}
        self._default_policy = parse_policy_yaml(DEFAULT_POLICY_YAML)

    def invalidate_current_tenant(self) -> None:
        """Evict the active TenantContext policy entry to force immediate hot reload."""
        tenant_id = require_tenant_id()
        self._cache.pop(tenant_id, None)

    def invalidate_all(self) -> None:
        """Clear all cached policies across tenants."""
        self._cache.clear()

    def _verify_and_parse_row(
        self,
        *,
        tenant_id: UUID,
        row: GuardrailPolicy,
    ) -> LoadedPolicyRecord:
        if not verify_policy_signature(
            self._signing_secret,
            tenant_id=tenant_id,
            version=row.version,
            policy_yaml=row.policy_yaml,
            signature_hmac=row.signature_hmac,
        ):
            logger.critical(
                "guardrail_policy_signature_invalid",
                extra={"tenant_id": str(tenant_id), "version": row.version},
            )
            raise GuardrailError("Stored guardrail policy failed HMAC signature verification.")
        parsed = parse_policy_yaml(row.policy_yaml)
        if parsed.version != row.version:
            parsed = parsed.model_copy(update={"version": row.version})
        return LoadedPolicyRecord(
            policy=parsed,
            raw_yaml=row.policy_yaml,
            signature_hmac=row.signature_hmac,
            key_id=row.key_id,
            loaded_monotonic=time.monotonic(),
        )

    async def get_active_policy(
        self,
        session: AsyncSession,
        *,
        force_reload: bool = False,
    ) -> TenantGuardrailPolicy:
        """Return verified active TenantGuardrailPolicy, hot-reloading automatically."""
        tenant_id = require_tenant_id()
        now = time.monotonic()
        cached = self._cache.get(tenant_id)
        if (
            not force_reload
            and cached is not None
            and (now - cached.loaded_monotonic) < self._cache_ttl_seconds
        ):
            return cached.policy

        row = await GuardrailPolicyRepository.get_active_policy(session)
        if row is None:
            default_sig = sign_policy_yaml(
                self._signing_secret,
                tenant_id=tenant_id,
                version=self._default_policy.version,
                policy_yaml=DEFAULT_POLICY_YAML,
            )
            default_rec = LoadedPolicyRecord(
                policy=self._default_policy,
                raw_yaml=DEFAULT_POLICY_YAML,
                signature_hmac=default_sig,
                key_id="default",
                loaded_monotonic=now,
            )
            self._cache[tenant_id] = default_rec
            return default_rec.policy

        loaded = self._verify_and_parse_row(tenant_id=tenant_id, row=row)
        self._cache[tenant_id] = loaded
        return loaded.policy

    async def save_signed_policy(
        self,
        session: AsyncSession,
        *,
        policy_yaml: str,
        created_by_user_id: UUID | None,
    ) -> GuardrailPolicy:
        """Validate, sign with HMAC-SHA256, activate, and hot-reload tenant policy."""
        tenant_id = require_tenant_id()
        parse_policy_yaml(policy_yaml)
        next_version = await GuardrailPolicyRepository.next_version(session)
        parsed_dict = yaml.safe_load(policy_yaml)
        if not isinstance(parsed_dict, dict):
            raise GuardrailError("Policy YAML must deserialize to a mapping.")
        parsed_dict["version"] = next_version
        normalized_yaml = yaml.safe_dump(parsed_dict, sort_keys=False)
        # Re-validate after stamping version so version and YAML always match.
        parsed_final = parse_policy_yaml(normalized_yaml)
        signature = sign_policy_yaml(
            self._signing_secret,
            tenant_id=tenant_id,
            version=next_version,
            policy_yaml=normalized_yaml,
        )
        row = await GuardrailPolicyRepository.create_active_policy(
            session,
            version=next_version,
            policy_yaml=normalized_yaml,
            signature_hmac=signature,
            key_id="v1",
            created_by_user_id=created_by_user_id,
        )
        self._cache[tenant_id] = LoadedPolicyRecord(
            policy=parsed_final,
            raw_yaml=normalized_yaml,
            signature_hmac=signature,
            key_id=row.key_id,
            loaded_monotonic=time.monotonic(),
        )
        return row
