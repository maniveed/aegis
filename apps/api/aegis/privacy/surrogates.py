"""Reversible PII placeholder and format-preserving surrogate generation."""

import hashlib
import hmac

from aegis.privacy.checksums import luhn_check_digit, verhoeff_check_digit

_ENTITY_TAG_MAP: dict[str, str] = {
    "EMAIL_ADDRESS": "EMAIL",
    "IN_AADHAAR": "AADHAAR",
    "IN_PAN": "PAN",
    "IN_IFSC": "IFSC",
    "UPI_ID": "UPI",
    "IN_PHONE": "PHONE",
    "PHONE_NUMBER": "PHONE",
    "CREDIT_CARD": "CARD",
    "IBAN_CODE": "IBAN",
    "MEDICAL_RECORD_NUMBER": "MRN",
    "API_KEY": "API_KEY",
    "JWT_TOKEN": "JWT",
    "TENANT_SECRET": "SECRET",
    "PERSON": "PERSON",
}


def canonical_entity_tag(entity_type: str) -> str:
    """Return canonical token prefix for an entity type."""
    return _ENTITY_TAG_MAP.get(entity_type, entity_type.upper())


def format_placeholder_token(entity_type: str, ordinal: int) -> str:
    """Render deterministic placeholder token matching blueprint convention (<EMAIL_1>)."""
    return f"<{canonical_entity_tag(entity_type)}_{ordinal}>"


def generate_format_preserving_surrogate(
    *,
    entity_type: str,
    raw_value: str,
    hmac_key: bytes,
    ordinal: int,
) -> str:
    """Generate a deterministic keyed format-preserving synthetic surrogate for reversible PII."""
    tag = canonical_entity_tag(entity_type)
    digest = hmac.new(hmac_key, f"{tag}:{ordinal}:{raw_value}".encode(), hashlib.sha256).digest()
    num = int.from_bytes(digest[:8], "big")

    if tag == "EMAIL":
        return f"surrogate.{ordinal}.{digest[:3].hex()}@redacted.invalid"
    if tag == "PHONE":
        suffix = f"{(num % 800000000):09d}"
        return f"+91-6{suffix}"
    if tag == "AADHAAR":
        body = f"2{ordinal:04d}{(num % 1000000):06d}"[:11]
        full = body + verhoeff_check_digit(body)
        return f"{full[:4]} {full[4:8]} {full[8:12]}"
    if tag == "PAN":
        letters = "".join(chr(65 + ((digest[i] + ordinal) % 26)) for i in range(4))
        return f"SYN{letters[0]}{letters[1]}{ordinal % 10000:04d}Z"
    if tag == "IFSC":
        return f"SYNT0{ordinal:06d}"
    if tag == "UPI":
        return f"acct{ordinal}.{digest[:2].hex()}@redacted"
    if tag == "CARD":
        prefix = f"400000{ordinal:04d}{(num % 100000):05d}"[:15]
        return prefix + luhn_check_digit(prefix)
    if tag == "MRN":
        return f"MRN-SYN-{ordinal:06d}"
    if tag == "PERSON":
        return f"Redacted Person {ordinal}"
    return f"<{tag}_{ordinal}>"
