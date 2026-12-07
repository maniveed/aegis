"""Per-tenant canary token generation and cryptographic hashing helpers."""

import hashlib
import secrets


def generate_canary_token() -> str:
    """Create an unguessable opaque canary string encoding zero tenant identifiers."""
    return f"ae_canary_{secrets.token_hex(12)}"


def hash_canary_token(token: str) -> str:
    """Return lowercase hex SHA-256 hash stored for leakage detection."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
