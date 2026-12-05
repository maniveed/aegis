"""Service API key generation, prefix parsing, and constant-time HMAC verification."""

import hashlib
import hmac
import re
import secrets

_API_KEY_PATTERN = re.compile(r"^(ae_live_[0-9a-f]{8})_([A-Za-z0-9_-]{24,128})$")


def hash_api_key(plaintext_key: str, pepper: str) -> str:
    """Compute a hex HMAC-SHA256 digest of a plaintext API key using the server pepper."""
    return hmac.new(
        pepper.encode("utf-8"),
        plaintext_key.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def generate_api_key(pepper: str) -> tuple[str, str, str]:
    """Create a new API key returning (plaintext_once, visible_prefix, hmac_digest)."""
    prefix = f"ae_live_{secrets.token_hex(4)}"
    secret_part = secrets.token_urlsafe(32)
    plaintext = f"{prefix}_{secret_part}"
    return plaintext, prefix, hash_api_key(plaintext, pepper)


def extract_api_key_prefix(token: str) -> str | None:
    """Validate API key shape and extract its visible prefix without hashing junk input."""
    match = _API_KEY_PATTERN.fullmatch(token.strip())
    if match is None:
        return None
    return match.group(1)


def verify_api_key_digest(plaintext_key: str, expected_digest: str, pepper: str) -> bool:
    """Compare plaintext API key HMAC digest against stored hex digest in constant time."""
    candidate = hash_api_key(plaintext_key, pepper)
    return hmac.compare_digest(candidate, expected_digest)
