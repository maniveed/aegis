"""Per-tenant AES-256-GCM envelope encryption, KeyProvider backends, and crypto-shredding."""

import asyncio
import importlib
import os
from dataclasses import dataclass
from typing import Any, Protocol, cast
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from aegis.core.config import Settings

_NONCE_LEN = 12
_DEK_LEN = 32
_MIN_GCM_BLOB_LEN = _NONCE_LEN + 16


class DecryptionError(Exception):
    """Raised when ciphertext, wrapped DEK, AAD, or key status fails verification."""


@dataclass(frozen=True, slots=True)
class WrappedDek:
    """Opaque encrypted data encryption key paired with provider key metadata."""

    wrapped_dek: bytes
    kms_key_ref: str


class KeyProvider(Protocol):
    """Abstract KEK boundary wrapping and unwrapping 256-bit per-tenant DEKs."""

    async def wrap_dek(self, *, tenant_id: UUID, raw_dek: bytes) -> WrappedDek:
        """Encrypt a 256-bit raw DEK bound cryptographically to tenant_id."""

    async def unwrap_dek(
        self,
        *,
        tenant_id: UUID,
        wrapped_dek: bytes,
        kms_key_ref: str,
    ) -> bytes:
        """Recover a 256-bit raw DEK after authenticating tenant_id context."""


def generate_dek() -> bytes:
    """Return a freshly generated CSPRNG 256-bit AES-GCM data encryption key."""
    return AESGCM.generate_key(bit_length=256)


def compute_column_aad(*, tenant_id: UUID, table: str, column: str, row_id: UUID) -> bytes:
    """Bind ciphertext integrity to exact (tenant_id, table, column, row_id) coordinates."""
    return f"{tenant_id}|{table}|{column}|{row_id}".encode()


def encrypt_column(
    *,
    raw_dek: bytes,
    plaintext: bytes,
    tenant_id: UUID,
    table: str,
    column: str,
    row_id: UUID,
) -> bytes:
    """Encrypt sensitive column bytes using AES-256-GCM and structural row AAD."""
    if len(raw_dek) != _DEK_LEN:
        raise DecryptionError("Invalid DEK length for AES-256-GCM encryption.")
    nonce = os.urandom(_NONCE_LEN)
    aad = compute_column_aad(tenant_id=tenant_id, table=table, column=column, row_id=row_id)
    ciphertext = AESGCM(raw_dek).encrypt(nonce, plaintext, aad)
    return nonce + ciphertext


def decrypt_column(
    *,
    raw_dek: bytes,
    ciphertext: bytes,
    tenant_id: UUID,
    table: str,
    column: str,
    row_id: UUID,
) -> bytes:
    """Decrypt column bytes, failing closed on tampered bytes or mismatched row/tenant AAD."""
    if len(raw_dek) != _DEK_LEN or len(ciphertext) < _MIN_GCM_BLOB_LEN:
        raise DecryptionError("Malformed ciphertext or key material.")
    nonce = ciphertext[:_NONCE_LEN]
    payload = ciphertext[_NONCE_LEN:]
    aad = compute_column_aad(tenant_id=tenant_id, table=table, column=column, row_id=row_id)
    try:
        return AESGCM(raw_dek).decrypt(nonce, payload, aad)
    except InvalidTag as exc:
        raise DecryptionError("Ciphertext authentication failed.") from exc


class LocalKeyProvider:
    """Development and CI KEK provider using HKDF-SHA256 + AES-256-GCM with tenant AAD."""

    KEY_REF = "local://hkdf-aes256gcm/v1"

    def __init__(self, master_secret: str) -> None:
        if not master_secret:
            raise ValueError("LocalKeyProvider master secret must be non-empty.")
        self._master_bytes = master_secret.encode("utf-8")
        self._kek_cache: dict[UUID, bytes] = {}

    def _derive_kek(self, tenant_id: UUID) -> bytes:
        cached = self._kek_cache.get(tenant_id)
        if cached is not None:
            return cached
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=_DEK_LEN,
            salt=None,
            info=f"aegis:tenant-kek:v1:{tenant_id}".encode(),
        )
        derived = hkdf.derive(self._master_bytes)
        if len(self._kek_cache) >= 4096:
            self._kek_cache.clear()
        self._kek_cache[tenant_id] = derived
        return derived

    @staticmethod
    def _wrap_aad(tenant_id: UUID) -> bytes:
        return f"tenant_id={tenant_id}".encode()

    async def wrap_dek(self, *, tenant_id: UUID, raw_dek: bytes) -> WrappedDek:
        """Wrap raw_dek under a tenant-derived KEK with tenant_id associated data."""
        if len(raw_dek) != _DEK_LEN:
            raise DecryptionError("Invalid DEK length.")
        kek = self._derive_kek(tenant_id)
        nonce = os.urandom(_NONCE_LEN)
        wrapped = AESGCM(kek).encrypt(nonce, raw_dek, self._wrap_aad(tenant_id))
        return WrappedDek(wrapped_dek=nonce + wrapped, kms_key_ref=self.KEY_REF)

    async def unwrap_dek(
        self,
        *,
        tenant_id: UUID,
        wrapped_dek: bytes,
        kms_key_ref: str,
    ) -> bytes:
        """Unwrap raw_dek, rejecting shredded keys, unknown key refs, or cross-tenant blobs."""
        if kms_key_ref != self.KEY_REF or len(wrapped_dek) < _MIN_GCM_BLOB_LEN:
            raise DecryptionError("Wrapped DEK cannot be decrypted.")
        kek = self._derive_kek(tenant_id)
        nonce = wrapped_dek[:_NONCE_LEN]
        payload = wrapped_dek[_NONCE_LEN:]
        try:
            raw = AESGCM(kek).decrypt(nonce, payload, self._wrap_aad(tenant_id))
        except InvalidTag as exc:
            raise DecryptionError("Wrapped DEK authentication failed.") from exc
        if len(raw) != _DEK_LEN:
            raise DecryptionError("Unwrapped DEK has invalid length.")
        return raw


class KmsClient(Protocol):
    """Minimal synchronous AWS KMS client interface wrapped asynchronously."""

    def encrypt(self, **kwargs: Any) -> dict[str, Any]:
        """Encrypt plaintext under KeyId and EncryptionContext."""

    def decrypt(self, **kwargs: Any) -> dict[str, Any]:
        """Decrypt CiphertextBlob requiring matching EncryptionContext."""


class AwsKmsKeyProvider:
    """Production KEK provider delegating wrap/unwrap to AWS KMS with tenant context."""

    def __init__(
        self,
        *,
        key_id: str,
        region: str = "ap-south-1",
        client: KmsClient | None = None,
    ) -> None:
        if not key_id.strip():
            raise ValueError("AwsKmsKeyProvider requires a non-empty KMS key ID/ARN.")
        self._key_id = key_id
        self._region = region
        self._client = client

    def _get_client(self) -> KmsClient:
        if self._client is None:
            boto3_mod = importlib.import_module("boto3")
            self._client = cast(KmsClient, boto3_mod.client("kms", region_name=self._region))
        return self._client

    async def wrap_dek(self, *, tenant_id: UUID, raw_dek: bytes) -> WrappedDek:
        """Wrap raw_dek via AWS KMS bound to EncryptionContext={'tenant_id': ...}."""
        if len(raw_dek) != _DEK_LEN:
            raise DecryptionError("Invalid DEK length.")
        client = self._get_client()
        response = await asyncio.to_thread(
            client.encrypt,
            KeyId=self._key_id,
            Plaintext=raw_dek,
            EncryptionContext={"tenant_id": str(tenant_id)},
        )
        blob = response.get("CiphertextBlob")
        if not isinstance(blob, bytes) or not blob:
            raise DecryptionError("KMS encrypt returned invalid CiphertextBlob.")
        return WrappedDek(wrapped_dek=blob, kms_key_ref=self._key_id)

    async def unwrap_dek(
        self,
        *,
        tenant_id: UUID,
        wrapped_dek: bytes,
        kms_key_ref: str,
    ) -> bytes:
        """Unwrap raw_dek via AWS KMS, enforcing EncryptionContext={'tenant_id': ...}."""
        if not wrapped_dek:
            raise DecryptionError("Wrapped DEK has been shredded or is empty.")
        client = self._get_client()
        try:
            response = await asyncio.to_thread(
                client.decrypt,
                CiphertextBlob=wrapped_dek,
                KeyId=kms_key_ref or self._key_id,
                EncryptionContext={"tenant_id": str(tenant_id)},
            )
        except Exception as exc:
            raise DecryptionError("KMS decrypt failed.") from exc
        plaintext = response.get("Plaintext")
        if not isinstance(plaintext, bytes) or len(plaintext) != _DEK_LEN:
            raise DecryptionError("KMS decrypt returned invalid plaintext length.")
        return plaintext


def build_key_provider(settings: Settings) -> KeyProvider:
    """Construct configured KeyProvider backend from validated Settings."""
    if settings.key_provider_backend == "aws_kms":
        if not settings.aws_kms_key_id:
            raise ValueError("AEGIS_AWS_KMS_KEY_ID is required for aws_kms backend.")
        return AwsKmsKeyProvider(key_id=settings.aws_kms_key_id, region=settings.aws_region)
    return LocalKeyProvider(settings.local_kek_secret.get_secret_value())
