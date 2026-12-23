"""Configuration loaded from environment variables.

Environment variables:
    OH_DB_URL           SQLAlchemy database URL (default sqlite:///./data/openhandoff.db)
    OH_MASTER_KEY       32-byte master key, base64- or hex-encoded
    OH_MASTER_KEY_FILE  Path to a file containing the master key.
                        The file MUST have mode 0600, otherwise startup is refused.
    OH_CODE_TTL         Handoff code TTL in seconds (default 600)
    OH_TOKEN_TTL        Scoped token TTL in seconds (default 86400)

Approval channels (Unit 3 — all optional, all off by default):
    OH_TELEGRAM_ENABLED         Enable the Telegram bridge (bool)
    OH_TELEGRAM_BOT_TOKEN       Telegram bot token (from @BotFather)
    OH_TELEGRAM_ALLOWED_CHAT_IDS  Comma-separated chat ids allowed to approve
    OH_APPROVER_PRINCIPAL_ID    Principal channel approvals act as; without it
                                a synthetic service principal named "telegram"
                                is used (token never disclosed)
    OH_WEBHOOK_URL              Generic outbound webhook URL for handoff.request
    OH_WEBHOOK_SECRET           HMAC-SHA256 secret for webhook signatures and
                                for inbound ?sig= approval links
    OH_PUBLIC_URL               Public base URL of this server, used to build
                                approve/deny URLs shipped in webhook payloads
                                and web approval pages

Owner drop page (optional, see bridges/ownerdrop.py):
    OH_OWNER_DROP_TOKEN      Bearer value gating the /owner/drop link
                                (page stays off when empty)
    OH_DROP_REQUESTER_NAME   Principal name the drop page creates requests
                                for (default hermes-agent)
    OH_DROP_OWNER_NAME       Principal name secrets are stored under
                                (default owner)

Principal registration (security — see SECURITY_AUDIT.md H-01/K-02):
    OH_REGISTRATION_TOKEN    Enrollment token gating POST /v1/principals.
                                Empty (default) => registration is DISABLED
                                (fail closed). Set a high-entropy value and
                                hand it out to principals that may enroll;
                                the CLI reads it from --registration-token
                                or the OH_REGISTRATION_TOKEN env var.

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
DEFAULT_PUBLIC_URL = "http://127.0.0.1:8000"

_TRUTHY = frozenset({"1", "true", "yes", "on"})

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
    # Approval channels (Unit 3). All optional; defaults keep Units 1/2
    # behaviour exactly as it was.
    telegram_enabled: bool = False
    telegram_bot_token: str = field(default="", repr=False)
    telegram_allowed_chat_ids: tuple[str, ...] = ()
    approver_principal_id: str = ""
    webhook_url: str = ""
    webhook_secret: str = field(default="", repr=False)
    public_url: str = DEFAULT_PUBLIC_URL
    # Owner secret drop page (bridges/ownerdrop.py); off unless a token is set.
    owner_drop_token: str = field(default="", repr=False)
    drop_requester_name: str = "hermes-agent"
    drop_owner_name: str = "owner"
    # Interactive API docs (/docs, /openapi.json) are OFF by default so a
    # publicly reachable instance does not advertise its full API surface.
    enable_docs: bool = False
    # Principal registration gate (H-01/K-02): empty => registration is
    # disabled (fail closed). repr=False — this is an enrollment credential.
    registration_token: str = field(default="", repr=False)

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

        telegram_enabled = (env.get("OH_TELEGRAM_ENABLED") or "").strip().lower() in _TRUTHY
        chat_ids = tuple(
            part.strip()
            for part in (env.get("OH_TELEGRAM_ALLOWED_CHAT_IDS") or "").split(",")
            if part.strip()
        )

        return cls(
            db_url,
            master,
            code_ttl,
            token_ttl,
            telegram_enabled=telegram_enabled,
            telegram_bot_token=(env.get("OH_TELEGRAM_BOT_TOKEN") or "").strip(),
            telegram_allowed_chat_ids=chat_ids,
            approver_principal_id=(env.get("OH_APPROVER_PRINCIPAL_ID") or "").strip(),
            webhook_url=(env.get("OH_WEBHOOK_URL") or "").strip(),
            webhook_secret=(env.get("OH_WEBHOOK_SECRET") or "").strip(),
            public_url=(env.get("OH_PUBLIC_URL") or DEFAULT_PUBLIC_URL).strip(),
            owner_drop_token=(env.get("OH_OWNER_DROP_TOKEN") or "").strip(),
            drop_requester_name=(env.get("OH_DROP_REQUESTER_NAME") or "hermes-agent").strip(),
            drop_owner_name=(env.get("OH_DROP_OWNER_NAME") or "owner").strip(),
            enable_docs=(env.get("OH_ENABLE_DOCS") or "").strip().lower() in _TRUTHY,
            registration_token=(env.get("OH_REGISTRATION_TOKEN") or "").strip(),
        )