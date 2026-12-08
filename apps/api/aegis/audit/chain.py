"""Per-tenant SHA-256 audit hash-chain computation and tamper-pinpointing verifier."""

import hashlib
import hmac
import json
from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.tenancy import require_tenant_id
from aegis.db.models import AuditLog

GENESIS_PREV_HASH: str = "0" * 64


def canonicalize_audit_payload(metadata: dict[str, object] | None) -> str:
    """Encode structured metadata into deterministic canonical JSON without secrets."""
    return json.dumps(metadata or {}, sort_keys=True, separators=(",", ":"))


def compute_audit_payload_hash(metadata: dict[str, object] | None) -> str:
    """Return SHA-256 hex digest of canonicalized audit payload metadata."""
    canonical = canonicalize_audit_payload(metadata)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_audit_entry_hash(
    *,
    tenant_id: UUID,
    seq: int,
    actor: str,
    action: str,
    resource: str,
    payload_hash: str,
    prev_hash: str,
) -> str:
    """Compute SHA-256 link binding prev_hash and canonical record fields monotonically."""
    chain_input = (
        f"{tenant_id}|{seq}|{actor[:255]}|{action[:128]}|"
        f"{resource[:255]}|{payload_hash}|{prev_hash}"
    )
    return hashlib.sha256(chain_input.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class AuditVerificationResult:
    """Outcome of verifying one tenant's monotonic audit hash chain."""

    tenant_id: UUID
    valid: bool
    checked_count: int
    head_seq: int
    head_hash: str
    first_broken_seq: int | None = None
    first_broken_id: UUID | None = None
    reason: str | None = None


def verify_audit_rows(
    *,
    tenant_id: UUID,
    rows: Sequence[AuditLog],
) -> AuditVerificationResult:
    """Verify monotonic seq, prev_hash linkage, and SHA-256 hashes, pinpointing first break."""
    ordered = sorted(rows, key=lambda r: int(r.seq))
    if not ordered:
        return AuditVerificationResult(
            tenant_id=tenant_id,
            valid=True,
            checked_count=0,
            head_seq=0,
            head_hash=GENESIS_PREV_HASH,
        )

    expected_seq = 1
    expected_prev = GENESIS_PREV_HASH
    checked = 0
    for row in ordered:
        checked += 1
        row_seq = int(row.seq)
        if row_seq != expected_seq:
            return AuditVerificationResult(
                tenant_id=tenant_id,
                valid=False,
                checked_count=checked,
                head_seq=row_seq,
                head_hash=row.hash,
                first_broken_seq=row_seq,
                first_broken_id=row.id,
                reason=f"sequence_gap_expected_{expected_seq}_got_{row_seq}",
            )
        if not hmac.compare_digest(row.prev_hash, expected_prev):
            return AuditVerificationResult(
                tenant_id=tenant_id,
                valid=False,
                checked_count=checked,
                head_seq=row_seq,
                head_hash=row.hash,
                first_broken_seq=row_seq,
                first_broken_id=row.id,
                reason="prev_hash_mismatch",
            )
        recomputed = compute_audit_entry_hash(
            tenant_id=tenant_id,
            seq=row_seq,
            actor=row.actor,
            action=row.action,
            resource=row.resource,
            payload_hash=row.payload_hash,
            prev_hash=row.prev_hash,
        )
        if not hmac.compare_digest(row.hash, recomputed):
            return AuditVerificationResult(
                tenant_id=tenant_id,
                valid=False,
                checked_count=checked,
                head_seq=row_seq,
                head_hash=row.hash,
                first_broken_seq=row_seq,
                first_broken_id=row.id,
                reason="entry_hash_mismatch",
            )
        expected_seq += 1
        expected_prev = row.hash

    last = ordered[-1]
    return AuditVerificationResult(
        tenant_id=tenant_id,
        valid=True,
        checked_count=checked,
        head_seq=int(last.seq),
        head_hash=last.hash,
    )


async def verify_tenant_chain_in_session(session: AsyncSession) -> AuditVerificationResult:
    """Read and verify all audit_log entries strictly within active TenantContext."""
    tenant_id = require_tenant_id()
    stmt = select(AuditLog).where(AuditLog.tenant_id == tenant_id).order_by(AuditLog.seq.asc())
    rows = list((await session.execute(stmt)).scalars().all())
    return verify_audit_rows(tenant_id=tenant_id, rows=rows)
