"""Code generation, hashing and constant-time comparison."""

from __future__ import annotations

import hashlib
import hmac
import secrets

CODE_LENGTH = 6


def generate_code() -> str:
    """Cryptographically random 6-digit code (leading zeros allowed)."""
    return f"{secrets.randbelow(10**CODE_LENGTH):0{CODE_LENGTH}d}"


def generate_request_id() -> str:
    """Unguessable request ID (~256 bits)."""
    return secrets.token_urlsafe(32)


def hash_code(secret: str, request_id: str, code: str) -> str:
    """HMAC-SHA256 keyed with the server secret and bound to the request ID.

    A plain hash of a 6-digit code is trivially brute-forced (only 10^6 values),
    so the key keeps a leaked database from revealing codes.
    """
    message = f"{request_id}:{code}".encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def codes_match(expected_hash: str, candidate_hash: str) -> bool:
    """Constant-time comparison of two hashes."""
    return hmac.compare_digest(expected_hash.encode(), candidate_hash.encode())
