"""OpenHandoff command-line interface.

Subcommands:
    doctor    Run environment self-checks (exit 0 when healthy, 1 otherwise).
    register  Register a principal; its token is shown once and saved to the
              credentials file (~/.config/openhandoff/credentials, mode 0600).
    request   Request access to a secret reference (human approval required).
    approve   Approve a handoff request (owner); prints the one-time code.
    deny      Deny a handoff request (owner).
    redeem    Redeem a handoff code for a scoped grant token.
    grants    List the caller's grants.
    revoke    Revoke one of the caller's grants.
    audit     Query the caller's own audit entries (value-free).
    mint      Mint a scoped grant for another agent/service principal.
    raw       Fetch a secret's raw value to stdout — pipe it into the target
              process (stdin/env); NEVER into model context or logs.

The doctor path is intentionally thin and dependency-light (standard library
only), so ``openhandoff doctor`` works even when the server stack is only
partially configured. The handoff commands (Unit 2) talk HTTP via httpx, a
declared dependency of this package.

Configuration:
    Server URL:  --server  >  OH_SERVER env  >  http://127.0.0.1:8000
    Bearer token: --token  >  saved credentials for this server
                  >  OH_TOKEN env

Value-free rule: doctor never prints secret values — only presence and
status of configuration (keys, tokens, credentials). Handoff commands print
protocol metadata (ids, states, one-time tokens); only ``raw`` outputs a
secret value, explicitly, to stdout for piping into a target process.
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
from typing import IO, Any, Mapping, Sequence
from urllib.parse import quote

import httpx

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


def _http_post_json(
    url: str, payload: dict, timeout: float = 2.0
) -> tuple[int, str]:
    """POST JSON to a URL; returns (status, body). Raises on connection errors."""
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "User-Agent": "openhandoff-doctor",
            "Content-Type": "application/json",
        },
    )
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

    # MCP endpoint: POST a JSON-RPC initialize probe. The endpoint is
    # auth-protected, so HTTP 401 is the expected healthy answer; only
    # connection errors / other statuses are informational.
    mcp_note = ("MCP endpoint /mcp not reachable — not a problem for the "
                "v0.1 core flow")
    try:
        status, _ = _http_post_json(
            f"{server}/mcp",
            {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "openhandoff-doctor",
                                   "version": __version__},
                },
            },
        )
        if status == 200:
            results.append((OK, f"MCP endpoint /mcp reachable at {server}"))
        elif status == 401:
            results.append(
                (OK, f"MCP endpoint /mcp reachable at {server} (auth enforced)")
            )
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
# Unit 2: handoff commands — config resolution + HTTP helpers
# --------------------------------------------------------------------------


class CliError(Exception):
    """User-facing CLI error; main() prints it and exits non-zero."""


def _norm_server(url: str) -> str:
    return url.rstrip("/")


def _credentials_path() -> Path:
    # Resolved at call time (not import time) so tests can point HOME elsewhere.
    return Path.home() / ".config" / "openhandoff" / "credentials"


def _load_credentials() -> dict:
    """Load {server_url: token} mappings; missing/corrupt file -> {}."""
    path = _credentials_path()
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_token(server: str, token: str) -> Path:
    """Persist {server: token} with mode 0600; never prints the token."""
    path = _credentials_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = _load_credentials()
    data[_norm_server(server)] = token
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    os.chmod(path, 0o600)
    return path


def _resolve_server(args: Any) -> str:
    server = (
        getattr(args, "server", None)
        or os.environ.get("OH_SERVER")
        or DEFAULT_SERVER
    )
    return _norm_server(server)


def _resolve_token(args: Any, server: str) -> str | None:
    """--token *** > saved credentials for this server > OH_TOKEN."""
    token = getattr(args, "token", None)
    if token:
        return token
    for key, value in _load_credentials().items():
        if isinstance(value, str) and _norm_server(key) == server:
            return value
    return os.environ.get("OH_TOKEN") or None


def _require_token(args: Any, server: str) -> str:
    token = _resolve_token(args, server)
    if not token:
        raise CliError(
            f"no token for server {server} — run `oh register --name NAME "
            "--kind human|agent|service` first, or set OH_TOKEN, or pass --token"
        )
    return token


def _error_detail(resp: httpx.Response) -> str:
    """Extract the server's error detail for clear CLI diagnostics."""
    try:
        data = resp.json()
        if isinstance(data, dict) and data.get("detail") is not None:
            return str(data["detail"])
    except ValueError:
        pass
    text = resp.text.strip()
    return text[:200] if text else (resp.reason_phrase or "unknown error")


def _api(
    server: str,
    token: str | None,
    method: str,
    path: str,
    *,
    json_body: dict | None = None,
    params: dict | None = None,
) -> httpx.Response:
    """One HTTP call to the server; raises CliError on transport/HTTP errors."""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        with httpx.Client(timeout=30.0) as client:
            resp = client.request(
                method, f"{server}{path}", json=json_body, params=params,
                headers=headers,
            )
    except httpx.HTTPError as exc:
        raise CliError(f"cannot reach server at {server}: {exc}") from exc
    if resp.status_code >= 400:
        raise CliError(f"HTTP {resp.status_code}: {_error_detail(resp)}")
    return resp


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2))


def cmd_register(args: Any, server: str) -> int:
    # H-01: the server gates registration with its enrollment token
    # (OH_REGISTRATION_TOKEN in the server's .env). Fail fast with a
    # clear message instead of a confusing 401/403 round-trip.
    enrollment = (
        getattr(args, "registration_token", None)
        or os.environ.get("OH_REGISTRATION_TOKEN")
        or ""
    ).strip()
    if not enrollment:
        raise CliError(
            "no registration token — pass --registration-token or set "
            "OH_REGISTRATION_TOKEN (the server's enrollment token, see "
            "the server's .env)"
        )
    resp = _api(
        server, enrollment, "POST", "/v1/principals",
        json_body={"name": args.name, "kind": args.kind},
    )
    data = resp.json()
    path = _save_token(server, data["token"])
    _print_json(data)
    print(
        f"token saved to {path} (mode 0600) — it is shown here exactly once "
        f"and only its hash is stored server-side",
        file=sys.stderr,
    )
    return 0


def cmd_request(args: Any, server: str) -> int:
    token = _require_token(args, server)
    resp = _api(
        server, token, "POST", "/v1/handoffs",
        json_body={"secret_ref": args.ref, "reason": args.reason},
    )
    _print_json(resp.json())
    return 0


def cmd_approve(args: Any, server: str) -> int:
    token = _require_token(args, server)
    resp = _api(
        server, token, "POST", f"/v1/handoffs/{quote(args.handoff_id)}/approve"
    )
    data = resp.json()
    _print_json(data)
    print(
        "deliver this code to the requester through the approved channel — "
        "it is shown once",
        file=sys.stderr,
    )
    return 0


def cmd_deny(args: Any, server: str) -> int:
    token = _require_token(args, server)
    resp = _api(
        server, token, "POST", f"/v1/handoffs/{quote(args.handoff_id)}/deny",
        json_body={"reason": args.reason},
    )
    _print_json(resp.json())
    return 0


def cmd_redeem(args: Any, server: str) -> int:
    token = _require_token(args, server)
    resp = _api(
        server, token, "POST", "/v1/handoffs/redeem",
        json_body={"code": args.code},
    )
    _print_json(resp.json())
    return 0


def cmd_grants(args: Any, server: str) -> int:
    token = _require_token(args, server)
    _print_json(_api(server, token, "GET", "/v1/grants").json())
    return 0


def cmd_revoke(args: Any, server: str) -> int:
    token = _require_token(args, server)
    resp = _api(
        server, token, "POST", f"/v1/grants/{quote(args.grant_id)}/revoke"
    )
    _print_json(resp.json())
    return 0


def cmd_audit(args: Any, server: str) -> int:
    token = _require_token(args, server)
    params: dict = {}
    if args.since:
        params["since"] = args.since
    if args.action:
        params["action"] = args.action
    if args.limit is not None:
        params["limit"] = args.limit
    _print_json(_api(server, token, "GET", "/v1/audit", params=params).json())
    return 0


def cmd_mint(args: Any, server: str) -> int:
    token = _require_token(args, server)
    body: dict = {"principal_id": args.to_principal, "scopes": list(args.scope)}
    if args.ttl is not None:
        body["ttl"] = args.ttl
    resp = _api(server, token, "POST", "/v1/grants/mint", json_body=body)
    data = resp.json()
    _print_json(data)
    print(
        "the scoped token is shown exactly once; only its hash is stored",
        file=sys.stderr,
    )
    return 0


def cmd_raw(args: Any, server: str) -> int:
    token = _require_token(args, server)
    resp = _api(server, token, "GET", f"/v1/secrets/{quote(args.ref)}/raw")
    # No trailing newline: the value must be pipeable byte-exact into the
    # target process (stdin/env). This output is NEVER meant for model
    # context, transcripts or logs.
    sys.stdout.write(resp.json()["value"])
    sys.stdout.flush()
    return 0


_COMMANDS = {
    "register": cmd_register,
    "request": cmd_request,
    "approve": cmd_approve,
    "deny": cmd_deny,
    "redeem": cmd_redeem,
    "grants": cmd_grants,
    "revoke": cmd_revoke,
    "audit": cmd_audit,
    "mint": cmd_mint,
    "raw": cmd_raw,
}


# --------------------------------------------------------------------------
# argument parsing / entry point
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    # Shared global options; SUPPRESS keeps unset values out of the namespace
    # so resolution order (--server *** > OH_SERVER > default) stays intact
    # whether the flag is given before or after the subcommand.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--server", default=argparse.SUPPRESS,
        help=f"OpenHandoff server URL (default: OH_SERVER env or {DEFAULT_SERVER})",
    )
    common.add_argument(
        "--token", default=argparse.SUPPRESS,
        help="Bearer token override (default: saved credentials for this "
             "server, then OH_TOKEN)",
    )

    parser = argparse.ArgumentParser(
        prog="openhandoff",
        description="OpenHandoff — open, self-hosted one-time handoff protocol "
                    "for credentials between humans and AI agents.",
        parents=[common],
    )
    parser.add_argument(
        "--version", action="version", version=f"openhandoff {__version__}"
    )
    subcommands = parser.add_subparsers(dest="command")
    subcommands.add_parser(
        "doctor", help="run environment self-checks (exit 0 = healthy)",
        parents=[common],
    )

    p = subcommands.add_parser(
        "register", parents=[common],
        help="register a principal; token shown once, saved to credentials file",
    )
    p.add_argument("--name", required=True, help="principal name")
    p.add_argument(
        "--kind", required=True, choices=["human", "agent", "service"],
        help="principal kind",
    )
    p.add_argument(
        "--registration-token", default=None,
        help="server enrollment token (default: $OH_REGISTRATION_TOKEN; "
             "required — registration is gated server-side, see H-01)",
    )

    p = subcommands.add_parser(
        "request", parents=[common],
        help="request access to a secret (human owner must approve)",
    )
    p.add_argument("--ref", required=True, help="secret reference (sref_...)")
    p.add_argument("--reason", default="", help="why the secret is needed")

    p = subcommands.add_parser(
        "approve", parents=[common],
        help="approve a handoff request (owner); prints the one-time code",
    )
    p.add_argument("handoff_id", help="handoff request id")

    p = subcommands.add_parser(
        "deny", parents=[common], help="deny a handoff request (owner)"
    )
    p.add_argument("handoff_id", help="handoff request id")
    p.add_argument("--reason", default="", help="why the request is denied")

    p = subcommands.add_parser(
        "redeem", parents=[common],
        help="redeem a handoff code for a scoped grant token",
    )
    p.add_argument("code", help="handoff code (hs_...)")

    subcommands.add_parser(
        "grants", parents=[common], help="list the caller's grants"
    )

    p = subcommands.add_parser(
        "revoke", parents=[common], help="revoke one of the caller's grants"
    )
    p.add_argument("grant_id", help="grant id")

    p = subcommands.add_parser(
        "audit", parents=[common],
        help="query the caller's own audit entries (value-free)",
    )
    p.add_argument("--since", default=None, help="ISO-8601 timestamp filter")
    p.add_argument("--action", default=None, help="action filter (e.g. secret.fetch)")
    p.add_argument("--limit", type=int, default=None, help="max entries (1-1000)")

    p = subcommands.add_parser(
        "mint", parents=[common],
        help="mint a scoped grant for another agent/service principal",
    )
    p.add_argument(
        "--to-principal", required=True, dest="to_principal",
        help="target principal id",
    )
    p.add_argument(
        "--scope", action="append", required=True, dest="scope",
        metavar="read:KEY",
        help="read scope (repeatable; only read:* scopes in v0.1)",
    )
    p.add_argument(
        "--ttl", type=int, default=None,
        help="token TTL in seconds (default: server setting)",
    )

    p = subcommands.add_parser(
        "raw", parents=[common],
        help="fetch a secret's raw value to stdout (for piping, see below)",
        description="Fetch a secret's raw value to stdout. WARNING: the output "
                    "is meant to be piped into a target process (stdin/env) — "
                    "NEVER into model context, transcripts or logs. "
                    "Example: oh raw sref_... | some-command",
    )
    p.add_argument("ref", help="secret reference (sref_...)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "doctor":
        return run_doctor()
    if args.command is None:
        parser.print_help()
        return 1
    server = _resolve_server(args)
    try:
        return _COMMANDS[args.command](args, server)
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())