"""Unit tests for AES-256-GCM envelope encryption, KeyProviders, and Settings guards."""

from typing import Any
from uuid import UUID, uuid4

import pytest

from aegis.core.config import Settings
from aegis.core.crypto import (
    AwsKmsKeyProvider,
    DecryptionError,
    LocalKeyProvider,
    decrypt_column,
    encrypt_column,
    generate_dek,
)


async def test_local_key_provider_binds_wrapped_dek_to_tenant_id() -> None:
    """Wrapped DEKs cannot be unwrapped under another tenant_id or corrupted bytes."""
    provider = LocalKeyProvider("test-master-secret-entropy")
    tenant_a = uuid4()
    tenant_b = uuid4()
    raw_dek = generate_dek()

    wrapped = await provider.wrap_dek(tenant_id=tenant_a, raw_dek=raw_dek)
    recovered = await provider.unwrap_dek(
        tenant_id=tenant_a,
        wrapped_dek=wrapped.wrapped_dek,
        kms_key_ref=wrapped.kms_key_ref,
    )
    assert recovered == raw_dek

    with pytest.raises(DecryptionError):
        await provider.unwrap_dek(
            tenant_id=tenant_b,
            wrapped_dek=wrapped.wrapped_dek,
            kms_key_ref=wrapped.kms_key_ref,
        )

    with pytest.raises(DecryptionError):
        await provider.unwrap_dek(
            tenant_id=tenant_a,
            wrapped_dek=b"",
            kms_key_ref=wrapped.kms_key_ref,
        )


def test_column_ciphertext_rejects_cross_tenant_table_column_or_row_swap() -> None:
    """Column AES-GCM authentication binds ciphertext to exact (tenant, table, column, row)."""
    dek = generate_dek()
    tenant_a = uuid4()
    tenant_b = uuid4()
    row_1 = uuid4()
    row_2 = uuid4()
    plaintext = b"Sensitive HIPAA oncology note"

    blob = encrypt_column(
        raw_dek=dek,
        plaintext=plaintext,
        tenant_id=tenant_a,
        table="documents",
        column="content_enc",
        row_id=row_1,
    )
    assert plaintext not in blob

    assert (
        decrypt_column(
            raw_dek=dek,
            ciphertext=blob,
            tenant_id=tenant_a,
            table="documents",
            column="content_enc",
            row_id=row_1,
        )
        == plaintext
    )

    for bad_coords in (
        (tenant_b, "documents", "content_enc", row_1),
        (tenant_a, "chunks", "content_enc", row_1),
        (tenant_a, "documents", "text_enc", row_1),
        (tenant_a, "documents", "content_enc", row_2),
    ):
        t_id, tbl, col, r_id = bad_coords
        with pytest.raises(DecryptionError):
            decrypt_column(
                raw_dek=dek,
                ciphertext=blob,
                tenant_id=t_id,
                table=tbl,
                column=col,
                row_id=r_id,
            )


async def test_aws_kms_key_provider_enforces_encryption_context() -> None:
    """AwsKmsKeyProvider passes EncryptionContext={'tenant_id': ...} and fails on mismatch."""

    class _FakeKmsClient:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict[str, str]]] = []
            self._store: dict[bytes, tuple[bytes, dict[str, str]]] = {}

        def encrypt(self, **kwargs: Any) -> dict[str, Any]:
            ctx = dict(kwargs["EncryptionContext"])
            plaintext = bytes(kwargs["Plaintext"])
            self.calls.append(("encrypt", ctx))
            token = f"kms:{ctx['tenant_id']}:".encode() + plaintext[::-1]
            self._store[token] = (plaintext, ctx)
            return {"CiphertextBlob": token}

        def decrypt(self, **kwargs: Any) -> dict[str, Any]:
            ctx = dict(kwargs["EncryptionContext"])
            self.calls.append(("decrypt", ctx))
            blob = bytes(kwargs["CiphertextBlob"])
            saved = self._store.get(blob)
            if saved is None or saved[1] != ctx:
                raise RuntimeError("InvalidCiphertextException: EncryptionContext mismatch")
            return {"Plaintext": saved[0]}

    fake_kms = _FakeKmsClient()
    provider = AwsKmsKeyProvider(
        key_id="arn:aws:kms:ap-south-1:123456789012:key/test-key",
        region="ap-south-1",
        client=fake_kms,
    )
    tenant_orbit = UUID("11111111-1111-1111-1111-111111111111")
    tenant_vertex = UUID("22222222-2222-2222-2222-222222222222")
    raw_dek = generate_dek()

    wrapped = await provider.wrap_dek(tenant_id=tenant_orbit, raw_dek=raw_dek)
    assert fake_kms.calls[-1] == ("encrypt", {"tenant_id": str(tenant_orbit)})

    unwrapped = await provider.unwrap_dek(
        tenant_id=tenant_orbit,
        wrapped_dek=wrapped.wrapped_dek,
        kms_key_ref=wrapped.kms_key_ref,
    )
    assert unwrapped == raw_dek

    with pytest.raises(DecryptionError):
        await provider.unwrap_dek(
            tenant_id=tenant_vertex,
            wrapped_dek=wrapped.wrapped_dek,
            kms_key_ref=wrapped.kms_key_ref,
        )


def test_hosted_envs_reject_default_db_and_kek_secrets() -> None:
    """Hosted envs refuse default dev pepper, DB passwords, and KEK secret."""
    with pytest.raises(ValueError, match="AEGIS_APP_DB_PASSWORD"):
        Settings(
            env="prod",
            api_key_pepper="custom-pepper",
            platform_db_password="custom-platform-pw",
            local_kek_secret="custom-kek",
        )

    with pytest.raises(ValueError, match="AEGIS_LOCAL_KEK_SECRET"):
        Settings(
            env="prod",
            api_key_pepper="custom-pepper",
            app_db_password="custom-app-pw",
            platform_db_password="custom-platform-pw",
        )

    ok = Settings(
        env="prod",
        api_key_pepper="custom-pepper",
        app_db_password="custom-app-pw",
        platform_db_password="custom-platform-pw",
        local_kek_secret="custom-kek",
    )
    assert "aegis_app:custom-app-pw@" in ok.effective_runtime_database_url()
