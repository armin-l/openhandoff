"""Configuration loaded from environment variables.

Environment variables:
    OH_DB_URL           SQLAlchemy database URL (default sqlite:///./data/openhandoff.db)
    OH_MASTER_KEY       32-byte master key, base64- or hex-encoded
    OH_MASTER_KEY_FILE  Path to a file containing the master key.
                        The file MUST have mode 0600, otherwise startup is refused.
    OH_CODE_TTL         Handoff code TTL in seconds (default 600)
    OH_TOKEN_TTL        Scoped token TTL in seconds (default 86400)

Either OH_MASTER_KEY or OH_MASTER_KEY_FILE must be set, not both.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

DEFAULT_DB_URL = "sqlite:///./data/openhandoff.db"
DEFAULT_CODE_TTL = 600
DEFAULT_TOKEN_TTL = 86400

_HEX32_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class ConfigError(RuntimeError):
    """Raised when the configuration is missing or invalid."""


def decode_master_key(raw: str) -> bytes:
    """Decode a master key string (base64 or hex) and validate its length."""
    raw = raw.strip()
    if not raw:
        raise ConfigError("Master key is empty")
    if _HEX32_RE.match(raw):
        key = binascii.unhexlify(raw)
    else:
        try:
            key = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ConfigError(
                "Master key is neither valid base64 nor 64-char hex"
            ) from exc
    if len(key) != 32:
        raise ConfigError(
            f"Master key must be exactly 32 bytes, got {len(key)}"
        )
    return key


def load_master_key_file(path: str) -> bytes:
    """Read the master key from a file; the file mode must be 0600."""
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"OH_MASTER_KEY_FILE points to a missing file: {path}")
    mode = stat.S_IMODE(p.stat().st_mode)
    if mode != 0o600:
        raise ConfigError(
            f"Refusing to start: master key file {path} must have mode 0600 "
            f"(found {oct(mode)}). Fix with: chmod 600 {path}"
        )
    return decode_master_key(p.read_text())


@dataclass(frozen=True)
class Settings:
    db_url: str = DEFAULT_DB_URL
    master: bytes = field(repr=False, default=b"")
    code_ttl: int = DEFAULT_CODE_TTL
    token_ttl: int = DEFAULT_TOKEN_TTL

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        db_url = env.get("OH_DB_URL") or DEFAULT_DB_URL

        key_env = env.get("OH_MASTER_KEY", "").strip()
        file_path = env.get("OH_MASTER_KEY_FILE", "").strip()
        if key_env and file_path:
            raise ConfigError(
                "Set either OH_MASTER_KEY or OH_MASTER_KEY_FILE, not both"
            )
        if key_env:
            master = decode_master_key(key_env)
        elif file_path:
            master = load_master_key_file(file_path)
        else:
            raise ConfigError(
                "Missing master key: set OH_MASTER_KEY (32 bytes, base64 or hex) "
                "or OH_MASTER_KEY_FILE (file with mode 0600)"
            )

        try:
            code_ttl = int(env.get("OH_CODE_TTL") or DEFAULT_CODE_TTL)
            token_ttl = int(env.get("OH_TOKEN_TTL") or DEFAULT_TOKEN_TTL)
        except ValueError as exc:
            raise ConfigError("OH_CODE_TTL / OH_TOKEN_TTL must be integers") from exc
        if code_ttl < 0 or token_ttl < 0:
            raise ConfigError("OH_CODE_TTL / OH_TOKEN_TTL must be >= 0")

        return cls(db_url, master, code_ttl, token_ttl)