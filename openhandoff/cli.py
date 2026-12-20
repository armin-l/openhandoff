"""OpenHandoff command-line interface.

Subcommands:
    doctor    Run environment self-checks (exit 0 when healthy, 1 otherwise).

The CLI is intentionally thin and dependency-light: it only imports the
standard library plus this package, so ``openhandoff doctor`` works even
when the server stack is only partially configured. Handoff commands
(request/approve/redeem/...) are added by later units.

Value-free rule: doctor never prints secret values — only presence and
status of configuration (keys, tokens, credentials).
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import stat
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import IO, Mapping, Sequence

from . import __version__

# Result markers (checklist style).
OK = "\u2713"    # ✓
FAIL = "\u2717"  # ✗
WARN = "\u26a0"  # ⚠
INFO = "\u2139"  # ℹ

MIN_PYTHON = (3, 12)
REQUIRED_DEPS = ("fastapi", "sqlalchemy", "cryptography", "uvicorn")
DEFAULT_DB_URL = "sqlite:///./data/openhandoff.db"
DEFAULT_SERVER = "http://127.0.0.1:8000"


# --------------------------------------------------------------------------
# Individual checks — each returns (marker, text); FAIL marker = required.
# --------------------------------------------------------------------------

def _check_python() -> tuple[str, str]:
    info = sys.version_info
    current = ".".join(str(part) for part in info[:3])
    if info[:2] >= MIN_PYTHON:
        return OK, f"Python {current} >= 3.12"
    return (
        FAIL,
        f"Python {current} < 3.12 — OpenHandoff requires Python 3.12+",
    )


def _check_dependencies() -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    for name in REQUIRED_DEPS:
        try:
            importlib.import_module(name)
            results.append((OK, f"dependency importable: {name}"))
        except Exception as exc:  # noqa: BLE001 — report any import problem
            results.append(
                (FAIL, f"dependency not importable: {name} ({type(exc).__name__})")
            )
    return results


def _url_scheme(db_url: str) -> str:
    """Extract only the scheme of a database URL — never credentials."""
    if "://" in db_url:
        return db_url.split("://", 1)[0]
    if db_url.startswith("sqlite:"):
        return "sqlite"
    return "unknown"


def _check_config(env: Mapping[str, str]) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []

    db_url = (env.get("OH_DB_URL") or "").strip()
    if db_url:
        results.append((OK, f"OH_DB_URL set (scheme: {_url_scheme(db_url)})"))
    else:
        results.append((OK, f"OH_DB_URL not set — using default ({DEFAULT_DB_URL})"))

    key_env = (env.get("OH_MASTER_KEY") or "").strip()
    key_file = (env.get("OH_MASTER_KEY_FILE") or "").strip()
    if key_env and key_file:
        results.append(
            (FAIL, "master key: both OH_MASTER_KEY and OH_MASTER_KEY_FILE set "
                   "— set exactly one")
        )
    elif key_env:
        from .config import ConfigError, decode_master_key

        try:
            decode_master_key(key_env)
            results.append((OK, "master key: OH_MASTER_KEY present and valid (32 bytes)"))
        except ConfigError:
            results.append(
                (FAIL, "master key: OH_MASTER_KEY present but invalid — must be "
                       "exactly 32 bytes, base64- or 64-char hex-encoded")
            )
    elif key_file:
        path = Path(key_file)
        if not path.is_file():
            results.append(
                (FAIL, f"master key file missing: {key_file} — set OH_MASTER_KEY "
                       "or point OH_MASTER_KEY_FILE at an existing file")
            )
        else:
            mode = stat.S_IMODE(path.stat().st_mode)
            if mode != 0o600:
                results.append(
                    (FAIL, f"master key file {key_file} has mode {oct(mode)} — "
                           f"must be 0600 (fix: chmod 600 {key_file})")
                )
            else:
                results.append(
                    (OK, f"master key file {key_file} present (mode 0600)")
                )
    else:
        results.append(
            (FAIL, "master key missing: set OH_MASTER_KEY (32 bytes, base64 or "
                   "hex) or OH_MASTER_KEY_FILE (file with mode 0600)")
        )
    return results


def _check_db_writable(env: Mapping[str, str]) -> list[tuple[str, str]]:
    db_url = (env.get("OH_DB_URL") or "").strip() or DEFAULT_DB_URL
    if not db_url.startswith("sqlite"):
        return [(INFO, f"database: non-SQLite URL (scheme: {_url_scheme(db_url)}) "
                       "— connectivity is not probed by doctor")]
    if db_url in ("sqlite://", "sqlite:///:memory:"):
        return [(OK, "database: in-memory SQLite — no filesystem check needed")]

    # sqlite:///relative.db  ->  relative.db
    # sqlite:////absolute.db ->  /absolute.db
    rel = db_url[len("sqlite:///"):]
    if not rel:
        return [(OK, "database: in-memory SQLite — no filesystem check needed")]
    db_path = Path(rel)
    parent = db_path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
        probe = parent / ".openhandoff-doctor-probe"
        probe.write_text("")
        probe.unlink()
    except OSError as exc:
        return [(FAIL, f"database path not writable: {db_path} ({exc})")]
    return [(OK, f"database path writable: {db_path}")]


def _http_get(url: str, timeout: float = 2.0) -> tuple[int, str]:
    """GET a URL; returns (status, body). Raises on connection errors."""
    request = urllib.request.Request(url, headers={"User-Agent": "openhandoff-doctor"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4096).decode("utf-8", "replace")


def _check_server(env: Mapping[str, str]) -> list[tuple[str, str]]:
    """Server checks are informational — a missing server is never a FAIL."""
    server = (env.get("OH_SERVER") or "").strip() or DEFAULT_SERVER
    server = server.rstrip("/")
    results: list[tuple[str, str]] = []

    try:
        status, body = _http_get(f"{server}/healthz")
        if status == 200:
            try:
                version = json.loads(body).get("version", "?")
            except (ValueError, AttributeError):
                version = "?"
            results.append((OK, f"server /healthz ok at {server} (version {version})"))
        else:
            results.append((WARN, f"server at {server} responded, but /healthz "
                                  f"returned HTTP {status}"))
    except OSError:
        results.append((INFO, f"no server detected at {server} — fine when the "
                              "stack runs elsewhere or is not started yet"))

    mcp_note = ("MCP endpoint /mcp not reachable — ships with a later unit; "
                "not a problem for v0.1 core")
    try:
        status, _ = _http_get(f"{server}/mcp")
        if status == 200:
            results.append((OK, f"MCP endpoint /mcp reachable at {server}"))
        else:
            results.append((INFO, mcp_note))
    except OSError:
        results.append((INFO, mcp_note))
    return results


def _check_credentials_file() -> list[tuple[str, str]]:
    path = Path.home() / ".config" / "openhandoff" / "credentials"
    if not path.is_file():
        return [(INFO, "no CLI credentials file yet (~/.config/openhandoff/"
                       "credentials) — created on first principal registration")]
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode == 0o600:
        return [(OK, "CLI credentials file present (mode 0600)")]
    return [(WARN, f"CLI credentials file {path} has mode {oct(mode)} — "
                   f"recommended: chmod 600 {path}")]


# --------------------------------------------------------------------------
# doctor command
# --------------------------------------------------------------------------

def run_doctor(
    env: Mapping[str, str] | None = None, out: IO[str] | None = None
) -> int:
    """Run all self-checks; return 0 when no REQUIRED check fails."""
    env = os.environ if env is None else env
    out = sys.stdout if out is None else out

    checks: list[tuple[str, str]] = [_check_python()]
    checks.extend(_check_dependencies())
    checks.extend(_check_config(env))
    checks.extend(_check_db_writable(env))
    checks.extend(_check_server(env))
    checks.extend(_check_credentials_file())

    failures = [text for marker, text in checks if marker == FAIL]
    warnings = [text for marker, text in checks if marker == WARN]

    out.write(f"openhandoff doctor — environment self-check (v{__version__})\n")
    for marker, text in checks:
        out.write(f"{marker} {text}\n")
    out.write("\n")
    if failures:
        out.write(f"RESULT: FAIL — {len(failures)} required check(s) failed, "
                  f"{len(warnings)} warning(s)\n")
        return 1
    out.write(f"RESULT: OK — all required checks passed, {len(warnings)} warning(s)\n")
    return 0


# --------------------------------------------------------------------------
# argument parsing / entry point
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="openhandoff",
        description="OpenHandoff — open, self-hosted one-time handoff protocol "
                    "for credentials between humans and AI agents.",
    )
    parser.add_argument(
        "--version", action="version", version=f"openhandoff {__version__}"
    )
    subcommands = parser.add_subparsers(dest="command")
    subcommands.add_parser(
        "doctor", help="run environment self-checks (exit 0 = healthy)"
    )
    # Later units add: request, approve, deny, redeem, grants, audit, ...
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "doctor":
        return run_doctor()
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())