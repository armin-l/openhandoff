"""Token generation and hashing.

Token formats:
    Principal token:  ohp_<urlsafe 32 bytes>
    Handoff code:     hs_<urlsafe 32 bytes>
    Scoped token:     oh_<urlsafe 32 bytes>

Only SHA-256 hashes are stored; comparisons use hmac.compare_digest.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

PRINCIPAL_PREFIX = "ohp"
CODE_PREFIX = "hs"
SCOPED_TOKEN_PREFIX = "oh"
REF_PREFIX = "sref"


def _random_body() -> str:
    return secrets.token_urlsafe(32)


def new_principal_token() -> str:
    return f"{PRINCIPAL_PREFIX}_{_random_body()}"


def new_handoff_code() -> str:
    return f"{CODE_PREFIX}_{_random_body()}"


def new_scoped_token() -> str:
    return f"{SCOPED_TOKEN_PREFIX}_{_random_body()}"


def new_secret_ref() -> str:
    return f"{REF_PREFIX}_{secrets.token_urlsafe(24)}"


def hash_token(plain: str) -> str:
    """SHA-256 hex digest of a token; this is what gets stored."""
    return hashlib.sha256(plain.encode("utf-8")).hexdigest()


def token_matches(plain: str, stored_hash: str) -> bool:
    """Constant-time comparison of a plain token against its stored hash."""
    return hmac.compare_digest(hash_token(plain), stored_hash)