"""Envelope encryption (AES-256-GCM) for secret values and handoff codes.

Per secret:
    - a random 32-byte DEK encrypts the plaintext (AES-256-GCM)
    - the DEK itself is wrapped with the master key (AES-256-GCM)

Tampering with any component raises ``cryptography.exceptions.InvalidTag``;
callers must translate that into a 500-series error and never leak plaintext.
The same envelope functions are reused for handoff code delivery at rest.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_LEN = 12
_DEK_LEN = 32


@dataclass(frozen=True)
class Envelope:
    """Encrypted payload plus the wrapped-DEK material needed to open it."""

    dek_wrapped: bytes
    nonce_wrap: bytes
    ciphertext: bytes
    nonce_ct: bytes


class CryptoEngine:
    """Envelope encryption against a 32-byte master key."""

    def __init__(self, master: bytes):
        if len(master) != _DEK_LEN:
            raise ValueError("Master key must be exactly 32 bytes")
        self._master = AESGCM(master)

    def encrypt_value(self, plain: bytes) -> Envelope:
        dek = secrets.token_bytes(_DEK_LEN)
        nonce_wrap = secrets.token_bytes(_NONCE_LEN)
        nonce_ct = secrets.token_bytes(_NONCE_LEN)
        dek_wrapped = self._master.encrypt(nonce_wrap, dek, None)
        ciphertext = AESGCM(dek).encrypt(nonce_ct, plain, None)
        return Envelope(
            dek_wrapped=dek_wrapped,
            nonce_wrap=nonce_wrap,
            ciphertext=ciphertext,
            nonce_ct=nonce_ct,
        )

    def decrypt_value(self, env: Envelope) -> bytes:
        dek = self._master.decrypt(env.nonce_wrap, env.dek_wrapped, None)
        return AESGCM(dek).decrypt(env.nonce_ct, env.ciphertext, None)