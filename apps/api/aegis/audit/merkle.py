"""Cross-tenant binary SHA-256 Merkle root computation and anchor mismatch verification."""

import hashlib
import hmac
from collections.abc import Mapping, Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TenantChainHead:
    """Latest audit sequence number and hash head for one tenant."""

    tenant_id: str
    seq: int
    head_hash: str


@dataclass(frozen=True, slots=True)
class MerkleAnchorManifest:
    """Deterministic cross-tenant Merkle snapshot anchored to WORM storage."""

    merkle_root: str
    leaf_count: int
    heads: dict[str, dict[str, object]]


def _leaf_digest(head: TenantChainHead) -> str:
    raw = f"leaf:{head.tenant_id}:{head.seq}:{head.head_hash}".encode()
    return hashlib.sha256(raw).hexdigest()


def _node_digest(left: str, right: str) -> str:
    return hashlib.sha256(f"node:{left}:{right}".encode()).hexdigest()


def build_merkle_root(heads: Sequence[TenantChainHead]) -> MerkleAnchorManifest:
    """Compute a deterministic sorted-leaf binary SHA-256 Merkle root over all chain heads."""
    ordered = sorted(heads, key=lambda h: h.tenant_id)
    heads_map: dict[str, dict[str, object]] = {
        h.tenant_id: {"seq": h.seq, "hash": h.head_hash} for h in ordered
    }
    if not ordered:
        empty_root = hashlib.sha256(b"aegis:merkle:empty:v1").hexdigest()
        return MerkleAnchorManifest(merkle_root=empty_root, leaf_count=0, heads=heads_map)

    level = [_leaf_digest(h) for h in ordered]
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if (idx + 1) < len(level) else left
            next_level.append(_node_digest(left, right))
        level = next_level

    return MerkleAnchorManifest(
        merkle_root=level[0],
        leaf_count=len(ordered),
        heads=heads_map,
    )


def verify_anchor_snapshot(
    *,
    expected_root: str,
    anchored_heads: Mapping[str, Mapping[str, object]],
    historical_hash_lookup: Mapping[tuple[str, int], str],
    latest_seq_lookup: Mapping[str, int],
) -> list[str]:
    """Verify stored Merkle root integrity and prove no anchored tail was rewritten or truncated."""
    mismatches: list[str] = []
    rebuilt_heads: list[TenantChainHead] = []

    for tid_str, entry in sorted(anchored_heads.items()):
        seq_obj = entry.get("seq", 0)
        seq = seq_obj if isinstance(seq_obj, int) else 0
        head_hash = str(entry.get("hash", ""))
        rebuilt_heads.append(TenantChainHead(tenant_id=tid_str, seq=seq, head_hash=head_hash))

        latest_seq = latest_seq_lookup.get(tid_str, 0)
        if seq > 0 and latest_seq < seq:
            mismatches.append(
                f"tenant={tid_str} truncated_chain:anchored_seq={seq}:current_seq={latest_seq}"
            )
            continue
        if seq > 0:
            actual_at_seq = historical_hash_lookup.get((tid_str, seq))
            if actual_at_seq is None:
                mismatches.append(f"tenant={tid_str} missing_anchored_seq={seq}")
            elif not hmac.compare_digest(actual_at_seq, head_hash):
                mismatches.append(f"tenant={tid_str} anchor_hash_mismatch_at_seq={seq}")

    recomputed = build_merkle_root(rebuilt_heads)
    if not hmac.compare_digest(recomputed.merkle_root, expected_root):
        mismatches.append("merkle_root_mismatch")

    return mismatches
