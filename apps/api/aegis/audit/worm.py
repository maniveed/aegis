"""Write-once (WORM) storage abstraction supporting S3 Object Lock (COMPLIANCE) & local WORM."""

import asyncio
import base64
import hashlib
import importlib
import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol, cast

from aegis.core.breaker import CircuitBreaker
from aegis.core.config import Settings


@dataclass(frozen=True, slots=True)
class WormReceipt:
    """Immutable storage confirmation for an anchored audit Merkle root."""

    uri: str
    version_id: str | None
    retention_until: datetime
    backend: str


class WormAnchorStore(Protocol):
    """Protocol implemented by S3 Object Lock and offline local WORM stores."""

    async def write_anchor(
        self,
        *,
        anchor_id: str,
        payload: dict[str, object],
        retention_until: datetime,
    ) -> WormReceipt:
        """Persist an immutable JSON anchor manifest under WORM retention."""

    async def read_anchor(self, *, uri: str) -> dict[str, object]:
        """Load a previously persisted anchor manifest from WORM storage."""


class LocalWormAnchorStore:
    """Write-once immutable filesystem store used in local/CI without cloud credentials."""

    def __init__(self, base_dir: Path) -> None:
        """Initialize directory root holding exclusive read-only anchor JSON files."""
        self._base_dir = base_dir
        self._base_dir.mkdir(parents=True, exist_ok=True)

    async def write_anchor(
        self,
        *,
        anchor_id: str,
        payload: dict[str, object],
        retention_until: datetime,
    ) -> WormReceipt:
        """Create immutable read-only JSON file using O_CREAT|O_EXCL semantics."""
        safe_id = "".join(c for c in anchor_id if c.isalnum() or c in {"-", "_"})[:64]
        target = self._base_dir / f"{safe_id}.json"
        raw_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(raw_bytes).hexdigest()

        def _write_once() -> str:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            fd = os.open(target, flags, 0o600)
            try:
                os.write(fd, raw_bytes)
            finally:
                os.close(fd)
            os.chmod(target, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            return digest

        version_id = await asyncio.to_thread(_write_once)
        return WormReceipt(
            uri=str(target.resolve()),
            version_id=version_id,
            retention_until=retention_until,
            backend="local",
        )

    async def read_anchor(self, *, uri: str) -> dict[str, object]:
        """Read JSON anchor payload cleanly from local WORM path."""
        raw = await asyncio.to_thread(Path(uri).read_text, encoding="utf-8")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("Anchored manifest JSON must be an object.")
        return cast(dict[str, object], parsed)


class S3Client(Protocol):
    """Minimal synchronous boto3 S3 interface wrapped in CircuitBreaker."""

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        """Upload object bytes cleanly with optional ObjectLockMode."""

    def get_object(self, **kwargs: Any) -> dict[str, Any]:
        """Retrieve object stream cleanly."""


class S3ObjectLockWormStore:
    """Production WORM store enforcing S3 Object Lock COMPLIANCE mode per anchor."""

    def __init__(
        self,
        *,
        bucket: str,
        prefix: str = "audit-anchors/",
        region: str = "ap-south-1",
        endpoint_url: str | None = None,
        client: S3Client | None = None,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        """Configure S3 bucket/prefix, region, optional endpoint override, and breaker."""
        if not bucket.strip():
            raise ValueError("S3ObjectLockWormStore requires a non-empty S3 bucket name.")
        self._bucket = bucket.strip()
        self._prefix = prefix.strip("/")
        self._region = region
        self._endpoint_url = endpoint_url
        self._client = client
        self._breaker = breaker or CircuitBreaker(failure_threshold=3, recovery_seconds=30.0)

    def _get_client(self) -> S3Client:
        if self._client is None:
            boto3_mod = importlib.import_module("boto3")
            kwargs: dict[str, Any] = {"region_name": self._region}
            if self._endpoint_url:
                kwargs["endpoint_url"] = self._endpoint_url
            self._client = cast(S3Client, boto3_mod.client("s3", **kwargs))
        return self._client

    async def write_anchor(
        self,
        *,
        anchor_id: str,
        payload: dict[str, object],
        retention_until: datetime,
    ) -> WormReceipt:
        """Upload Merkle manifest to S3 with ObjectLockMode='COMPLIANCE' under CircuitBreaker."""
        if not self._breaker.allow_request():
            raise RuntimeError("S3 WORM circuit breaker is open.")
        safe_id = "".join(c for c in anchor_id if c.isalnum() or c in {"-", "_"})[:64]
        key = f"{self._prefix}/{safe_id}.json" if self._prefix else f"{safe_id}.json"
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sha_b64 = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
        client = self._get_client()

        try:
            resp = await asyncio.to_thread(
                client.put_object,
                Bucket=self._bucket,
                Key=key,
                Body=body,
                ContentType="application/json",
                ObjectLockMode="COMPLIANCE",
                ObjectLockRetainUntilDate=retention_until,
                ChecksumSHA256=sha_b64,
            )
            self._breaker.record_success()
        except Exception:
            self._breaker.record_failure()
            raise

        version_id = resp.get("VersionId")
        return WormReceipt(
            uri=f"s3://{self._bucket}/{key}",
            version_id=str(version_id) if version_id is not None else None,
            retention_until=retention_until,
            backend="s3_object_lock",
        )

    async def read_anchor(self, *, uri: str) -> dict[str, object]:
        """Fetch immutable JSON manifest back from S3 under CircuitBreaker."""
        if not self._breaker.allow_request():
            raise RuntimeError("S3 WORM circuit breaker is open.")
        prefix = f"s3://{self._bucket}/"
        if not uri.startswith(prefix):
            raise ValueError(f"S3 URI does not belong to configured bucket {self._bucket}.")
        key = uri[len(prefix) :]
        client = self._get_client()
        try:
            resp = await asyncio.to_thread(client.get_object, Bucket=self._bucket, Key=key)
            raw_bytes: bytes = resp["Body"].read()
            self._breaker.record_success()
        except Exception:
            self._breaker.record_failure()
            raise
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Anchored manifest JSON must be an object.")
        return cast(dict[str, object], parsed)


def build_worm_store(settings: Settings) -> WormAnchorStore:
    """Instantiate configured WORM anchor store from typed AEGIS Settings."""
    if settings.audit_worm_backend == "s3_object_lock":
        bucket = settings.audit_worm_s3_bucket or ""
        return S3ObjectLockWormStore(
            bucket=bucket,
            prefix=settings.audit_worm_s3_prefix,
            region=settings.aws_region,
            endpoint_url=settings.audit_worm_endpoint_url,
        )
    return LocalWormAnchorStore(settings.effective_audit_worm_dir())
