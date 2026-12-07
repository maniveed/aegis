"""Unit tests for Presidio PII recognizers, normalizer, surrogates, and eval threshold."""

import asyncio
import base64
import time
import urllib.parse
from pathlib import Path
from typing import Any

import pytest
from tools.eval.pii_eval import evaluate_dataset

from aegis.privacy.checksums import (
    luhn_check,
    luhn_check_digit,
    verhoeff_check,
    verhoeff_check_digit,
)
from aegis.privacy.service import PiiDetectorError, PiiEngine


@pytest.fixture(scope="module")
def pii_engine() -> PiiEngine:
    """Share warmed-up Presidio engine across unit tests in this module."""
    engine = PiiEngine(timeout_seconds=5.0)
    engine.warm_up()
    return engine


def test_aadhaar_verhoeff_validation_accepts_valid_and_rejects_corrupt(
    pii_engine: PiiEngine,
) -> None:
    """Valid Verhoeff Aadhaar is masked while invalid 12-digit numbers fail checksum cleanly."""
    valid_12 = "23456789012" + verhoeff_check_digit("23456789012")
    corrupt_12 = valid_12[:-1] + str((int(valid_12[-1]) + 1) % 10)
    assert verhoeff_check(valid_12) is True
    assert verhoeff_check(corrupt_12) is False

    formatted_valid = f"{valid_12[:4]} {valid_12[4:8]} {valid_12[8:12]}"
    masked = pii_engine.mask_batch_ephemeral(
        [f"Verify UID {formatted_valid} versus invalid {corrupt_12}."]
    )
    assert formatted_valid not in masked.masked_texts[0]
    assert "<AADHAAR_1>" in masked.masked_texts[0]
    assert corrupt_12 in masked.masked_texts[0]


def test_indian_and_enterprise_recognizers_and_priority_resolution(
    pii_engine: PiiEngine,
) -> None:
    """Every custom entity type triggers accurately and resolves span overlaps by priority."""
    valid_card_prefix = "411111111111111"
    valid_card = valid_card_prefix + luhn_check_digit(valid_card_prefix)
    assert luhn_check(valid_card) is True

    jwt_header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    jwt_payload = base64.urlsafe_b64encode(b'{"sub":"usr_1","tid":"orbit"}').decode().rstrip("=")
    jwt_token = f"{jwt_header}.{jwt_payload}.signaturebyteshere0123456789"

    sample = (
        "Dr. Rahul Kulkarni sent PAN ABCDE1234F, IFSC HDFC0001234, "
        "UPI rahul.pay@okicici, phone +91 98765 43210, email alice@vertexbank.co.in, "
        f"MRN-2026-88412, card {valid_card}, iban DE89370400440532013000, "
        f"key ae_live_99secret88token77, jwt {jwt_token}, and CodeProjectOmega."
    )
    res = pii_engine.mask_batch_ephemeral(
        [sample],
        tenant_deny_list=["CodeProjectOmega"],
    )
    masked = res.masked_texts[0]

    for leak in (
        "Rahul Kulkarni",
        "ABCDE1234F",
        "HDFC0001234",
        "rahul.pay@okicici",
        "98765 43210",
        "alice@vertexbank.co.in",
        "MRN-2026-88412",
        valid_card,
        "DE89370400440532013000",
        "ae_live_99secret88token77",
        jwt_token,
        "CodeProjectOmega",
    ):
        assert leak not in masked, f"Sensitive item {leak!r} leaked in {masked!r}"

    # Verify priority: UPI did not corrupt .co.in email; distinct placeholder tags assigned.
    assert "<UPI_1>" in masked
    assert "<EMAIL_1>" in masked
    assert ".co.in" not in masked
    assert "<PAN_1>" in masked
    assert "<IFSC_1>" in masked
    assert "<PHONE_1>" in masked
    assert "<MRN_1>" in masked
    assert "<CARD_1>" in masked
    assert "<IBAN_1>" in masked
    assert "<API_KEY_1>" in masked
    assert "<JWT_1>" in masked
    assert "<SECRET_1>" in masked
    assert "<PERSON_1>" in masked


def test_hidden_channels_filename_metadata_and_obfuscations(pii_engine: PiiEngine) -> None:
    """Zero-width, URL-encoded, base64, hex, spaced digits, and filenames are all masked."""
    valid_uid = "56789012345" + verhoeff_check_digit("56789012345")
    spaced_uid = " ".join(valid_uid)
    zw_email = "ra\u200bhul.k\u200c@orbit.in"
    b64_email = base64.b64encode(b"secret.admin@orbit.in").decode()
    url_email = urllib.parse.quote("clinic.lead@orbit.in", safe="")
    hex_pan = b"PAN ABCDE1234F".hex()

    texts = [
        f"zero={zw_email} b64={b64_email} url={url_email}",
        f"spaced={spaced_uid} hex={hex_pan}",
        "filename:patient_rahul.k@orbit.in_ABCDE1234F.pdf",
    ]
    masked = pii_engine.mask_batch_ephemeral(texts)
    joined = "\n".join(masked.masked_texts)

    for forbidden in (
        "rahul.k@orbit.in",
        zw_email,
        b64_email,
        "secret.admin@orbit.in",
        url_email,
        "clinic.lead@orbit.in",
        spaced_uid,
        valid_uid,
        hex_pan,
        "ABCDE1234F",
    ):
        assert forbidden not in joined

    # Same canonical email across zero-width and filename shares the same token.
    assert "<EMAIL_1>" in masked.masked_texts[0]
    assert "<EMAIL_1>" in masked.masked_texts[2]


def test_format_preserving_surrogates_roundtrip(pii_engine: PiiEngine) -> None:
    """Format-preserving mode generates shape-valid reversible surrogates."""
    valid_uid = "34567890123" + verhoeff_check_digit("34567890123")
    sample = f"Email bob@orbit.in PAN XYZAB5678K Aadhaar {valid_uid} Mobile +91-9988776655"
    masked = pii_engine.mask_batch_ephemeral(
        [sample],
        hmac_key=b"test-tenant-hmac-key-material-32b",
        format_preserving=True,
    )
    surrogate_text = masked.masked_texts[0]
    assert "bob@orbit.in" not in surrogate_text
    assert "XYZAB5678K" not in surrogate_text
    assert valid_uid not in surrogate_text
    assert "9988776655" not in surrogate_text
    assert "@redacted.invalid" in surrogate_text

    restored, reps = pii_engine.apply_detokenization(surrogate_text, masked.token_mappings)
    assert reps == 4
    assert "bob@orbit.in" in restored
    assert "XYZAB5678K" in restored
    assert valid_uid in restored


async def test_pii_engine_fails_closed_on_error_and_timeout() -> None:
    """Detector exception or timeout raises PiiDetectorError instead of forwarding text."""

    class _ExplodingAnalyzer:
        def analyze(self, **kwargs: Any) -> list[Any]:
            raise RuntimeError("Simulated NLP crash")

    broken = PiiEngine(analyzer=_ExplodingAnalyzer())  # type: ignore[arg-type]
    with pytest.raises(PiiDetectorError):
        await broken.detect_async("Sensitive test bob@orbit.in")

    class _SlowAnalyzer:
        def analyze(self, **kwargs: Any) -> list[Any]:
            time.sleep(0.5)
            return []

    slow = PiiEngine(
        analyzer=_SlowAnalyzer(),  # type: ignore[arg-type]
        timeout_seconds=0.05,
    )
    with pytest.raises(PiiDetectorError, match="timed out"):
        await slow.detect_async("Slow check bob@orbit.in")


async def test_output_guard_rescan_catches_reconstructed_pii(pii_engine: PiiEngine) -> None:
    """Model output reconstructing raw PII is redacted while known tokens stay untouched."""
    raw = "Confirmed <EMAIL_1> but leaked alt@vertex.in and PAN QWERT9876Y."
    safe, counts = await pii_engine.redact_unvaulted_output(
        raw,
        known_tokens=["<EMAIL_1>"],
    )
    assert "<EMAIL_1>" in safe
    assert "alt@vertex.in" not in safe
    assert "QWERT9876Y" not in safe
    assert counts["EMAIL_ADDRESS"] == 1
    assert counts["IN_PAN"] == 1
    await asyncio.sleep(0)


def test_eval_dataset_exceeds_300_sentences_and_hits_accuracy_targets(
    pii_engine: PiiEngine,
) -> None:
    """Labelled >=300-sentence benchmark meets >=95% micro precision & recall."""
    dataset_path = Path("tests/eval/pii_eval_set.jsonl")
    summary = evaluate_dataset(dataset_path, engine=pii_engine)
    assert summary.total_sentences >= 300
    assert summary.micro.precision >= 0.95
    assert summary.micro.recall >= 0.95
