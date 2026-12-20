"""Envelope crypto: roundtrip, wrong-key failure, tamper detection."""

import os

import pytest
from cryptography.exceptions import InvalidTag

from openhandoff.crypto import CryptoEngine, Envelope


def test_roundtrip():
    engine = CryptoEngine(os.urandom(32))
    plain = "roundtrip-payload".encode("utf-8")
    env = engine.encrypt_value(plain)
    assert engine.decrypt_value(env) == plain


def test_same_plaintext_encrypts_differently_each_time():
    engine = CryptoEngine(os.urandom(32))
    plain = "same".encode("utf-8")
    env_a = engine.encrypt_value(plain)
    env_b = engine.encrypt_value(plain)
    # fresh DEK per encryption -> distinct wrapped key and ciphertext
    assert env_a.dek_wrapped != env_b.dek_wrapped
    assert env_a.ciphertext != env_b.ciphertext
    assert engine.decrypt_value(env_a) == engine.decrypt_value(env_b) == plain


def test_wrong_master_key_fails():
    engine_a = CryptoEngine(os.urandom(32))
    engine_b = CryptoEngine(os.urandom(32))
    env = engine_a.encrypt_value("secret".encode("utf-8"))
    with pytest.raises(InvalidTag):
        engine_b.decrypt_value(env)


def test_tampered_ciphertext_fails():
    engine = CryptoEngine(os.urandom(32))
    env = engine.encrypt_value("payload".encode("utf-8"))
    tampered = bytearray(env.ciphertext)
    tampered[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        engine.decrypt_value(
            Envelope(
                dek_wrapped=env.dek_wrapped,
                nonce_wrap=env.nonce_wrap,
                ciphertext=bytes(tampered),
                nonce_ct=env.nonce_ct,
            )
        )


def test_tampered_wrapped_dek_fails():
    engine = CryptoEngine(os.urandom(32))
    env = engine.encrypt_value("payload".encode("utf-8"))
    tampered = bytearray(env.dek_wrapped)
    tampered[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        engine.decrypt_value(
            Envelope(
                dek_wrapped=bytes(tampered),
                nonce_wrap=env.nonce_wrap,
                ciphertext=env.ciphertext,
                nonce_ct=env.nonce_ct,
            )
        )


def test_master_key_length_validated():
    with pytest.raises(ValueError):
        CryptoEngine(os.urandom(16))