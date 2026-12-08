"""Cross-tenant audit Merkle anchoring, WORM persistence, and full tamper verification."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegis.audit.chain import (
    GENESIS_PREV_HASH,
    AuditVerificationResult,
    verify_tenant_chain_in_session,
)
from aegis.audit.merkle import TenantChainHead, build_merkle_root, verify_anchor_snapshot
from aegis.audit.worm import WormAnchorStore, WormReceipt
from aegis.core.config import Settings
from aegis.core.metrics import MetricsRegistry
from aegis.core.tenancy import tenant_session_scope
from aegis.db.models import AuditLog, AuditMerkleAnchor, Tenant


@dataclass(frozen=True, slots=True)
class AnchorCreationResult:
    """Persisted DB and WORM receipt metadata for one cross-tenant Merkle anchor."""

    anchor_id: UUID
    merkle_root: str
    leaf_count: int
    worm_receipt: WormReceipt
    anchored_at: datetime


@dataclass(frozen=True, slots=True)
class PlatformAuditReport:
    """Combined per-tenant hash-chain and Merkle anchor verification result."""

    valid: bool
    tenant_results: tuple[AuditVerificationResult, ...]
    anchor_mismatches: tuple[str, ...]
    checked_anchor_id: UUID | None = None
    checked_merkle_root: str | None = None


async def _collect_tenant_heads(
    *,
    tenants: list[Tenant],
    app_sessions: async_sessionmaker[AsyncSession],
) -> list[TenantChainHead]:
    heads: list[TenantChainHead] = []
    for tenant in tenants:
        async with tenant_session_scope(app_sessions, tenant_id=tenant.id) as t_session:
            row = (
                await t_session.execute(
                    select(AuditLog.seq, AuditLog.hash).order_by(AuditLog.seq.desc()).limit(1)
                )
            ).first()
            if row is None:
                heads.append(
                    TenantChainHead(tenant_id=str(tenant.id), seq=0, head_hash=GENESIS_PREV_HASH)
                )
            else:
                heads.append(
                    TenantChainHead(
                        tenant_id=str(tenant.id),
                        seq=int(row.seq),
                        head_hash=str(row.hash),
                    )
                )
    return heads


async def anchor_audit_merkle_platform(
    *,
    settings: Settings,
    app_sessions: async_sessionmaker[AsyncSession],
    platform_sessions: async_sessionmaker[AsyncSession],
    worm_store: WormAnchorStore,
    metrics: MetricsRegistry | None = None,
) -> AnchorCreationResult:
    """Compute sorted binary Merkle root across all tenants and persist to WORM + platform DB."""
    now = datetime.now(UTC)
    retention_until = now + timedelta(days=settings.audit_worm_retention_days)
    anchor_id = uuid4()

    async with platform_sessions() as p_session:
        tenants = list(
            (await p_session.execute(select(Tenant).order_by(Tenant.id.asc()))).scalars().all()
        )

    heads = await _collect_tenant_heads(tenants=tenants, app_sessions=app_sessions)
    manifest = build_merkle_root(heads)
    worm_payload: dict[str, object] = {
        "anchor_id": str(anchor_id),
        "anchored_at": now.isoformat(),
        "merkle_root": manifest.merkle_root,
        "leaf_count": manifest.leaf_count,
        "heads": manifest.heads,
    }
    try:
        receipt = await worm_store.write_anchor(
            anchor_id=f"merkle_{now.strftime('%Y%m%dT%H%M%SZ')}_{anchor_id.hex[:8]}",
            payload=worm_payload,
            retention_until=retention_until,
        )
    except Exception:
        if metrics is not None:
            metrics.audit_anchor_runs_total.labels(outcome="error").inc()
        raise

    async with platform_sessions() as p_session:
        row = AuditMerkleAnchor(
            id=anchor_id,
            merkle_root=manifest.merkle_root,
            leaf_count=manifest.leaf_count,
            heads_json=manifest.heads,
            worm_uri=receipt.uri,
            worm_version_id=receipt.version_id,
            retention_until=retention_until,
            anchored_at=now,
        )
        p_session.add(row)
        await p_session.commit()

    if metrics is not None:
        metrics.audit_anchor_runs_total.labels(outcome="ok").inc()

    return AnchorCreationResult(
        anchor_id=anchor_id,
        merkle_root=manifest.merkle_root,
        leaf_count=manifest.leaf_count,
        worm_receipt=receipt,
        anchored_at=now,
    )


async def verify_audit_platform(
    *,
    app_sessions: async_sessionmaker[AsyncSession],
    platform_sessions: async_sessionmaker[AsyncSession],
    target_tenant: str | None = None,
    check_anchors: bool = True,
    worm_store: WormAnchorStore | None = None,
    metrics: MetricsRegistry | None = None,
) -> PlatformAuditReport:
    """Verify tenant audit chains and latest Merkle WORM anchor across all or selected tenants."""
    async with platform_sessions() as p_session:
        all_tenants = list(
            (await p_session.execute(select(Tenant).order_by(Tenant.id.asc()))).scalars().all()
        )
        latest_anchor = (
            (
                await p_session.execute(
                    select(AuditMerkleAnchor)
                    .order_by(AuditMerkleAnchor.anchored_at.desc(), AuditMerkleAnchor.id.desc())
                    .limit(1)
                )
            )
            .scalars()
            .first()
        )

    selected: list[Tenant] = all_tenants
    if target_tenant is not None:
        selected = [t for t in all_tenants if t.slug == target_tenant or str(t.id) == target_tenant]
        if not selected:
            raise LookupError(f"Tenant not found: {target_tenant}")

    results: list[AuditVerificationResult] = []
    historical_hash_lookup: dict[tuple[str, int], str] = {}
    latest_seq_lookup: dict[str, int] = {}

    anchored_heads: dict[str, dict[str, object]] = (
        dict(latest_anchor.heads_json) if latest_anchor is not None else {}  # type: ignore[arg-type]
    )

    tenants_for_anchor = all_tenants if (check_anchors and latest_anchor is not None) else selected
    selected_ids = {t.id for t in selected}

    for tenant in tenants_for_anchor:
        async with tenant_session_scope(app_sessions, tenant_id=tenant.id) as t_session:
            res = await verify_tenant_chain_in_session(t_session)
            if tenant.id in selected_ids:
                results.append(res)
            tid_str = str(tenant.id)
            latest_seq_lookup[tid_str] = res.head_seq

            head_entry = anchored_heads.get(tid_str)
            if isinstance(head_entry, dict):
                seq_val = head_entry.get("seq")
                if isinstance(seq_val, int) and seq_val > 0:
                    hist_row = (
                        await t_session.execute(
                            select(AuditLog.hash).where(AuditLog.seq == seq_val).limit(1)
                        )
                    ).scalar_one_or_none()
                    if hist_row is not None:
                        historical_hash_lookup[(tid_str, seq_val)] = str(hist_row)

    anchor_mismatches: list[str] = []
    checked_anchor_id: UUID | None = None
    checked_merkle_root: str | None = None

    if check_anchors and latest_anchor is not None:
        checked_anchor_id = latest_anchor.id
        checked_merkle_root = latest_anchor.merkle_root
        anchor_mismatches.extend(
            verify_anchor_snapshot(
                expected_root=latest_anchor.merkle_root,
                anchored_heads=anchored_heads,
                historical_hash_lookup=historical_hash_lookup,
                latest_seq_lookup=latest_seq_lookup,
            )
        )
        if worm_store is not None:
            try:
                worm_doc = await worm_store.read_anchor(uri=latest_anchor.worm_uri)
                if str(worm_doc.get("merkle_root", "")) != latest_anchor.merkle_root:
                    anchor_mismatches.append("worm_merkle_root_mismatch")
            except Exception as exc:
                anchor_mismatches.append(f"worm_read_failed:{type(exc).__name__}")

    all_chains_valid = all(r.valid for r in results)
    overall_valid = all_chains_valid and not anchor_mismatches
    if not overall_valid and metrics is not None:
        metrics.record_audit_verify_failure()

    return PlatformAuditReport(
        valid=overall_valid,
        tenant_results=tuple(results),
        anchor_mismatches=tuple(anchor_mismatches),
        checked_anchor_id=checked_anchor_id,
        checked_merkle_root=checked_merkle_root,
    )
