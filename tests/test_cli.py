"""End-to-end CLI tests: real uvicorn server + `oh` as a subprocess.

Covers the task-card acceptance criteria for U2 §3:
  register -> (human stores secret via REST) -> agent request -> approve ->
  redeem -> grants -> revoke -> audit, asserting exit codes and output
  (token formats ohp_ / hs_ / oh_).
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from conftest import TEST_REGISTRATION_TOKEN

REPO_ROOT = Path(__file__).resolve().parent.parent
SECRET_VALUE = "sk-l…cret"
KEY_NAME = "STRIPE_KEY"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server():
    """Run the real app under uvicorn in a thread; yield its base URL."""
    import uvicorn

    from openhandoff.app import create_app
    from openhandoff.config import Settings

    db_dir = tempfile.mkdtemp(prefix="oh-cli-e2e-")
    settings = Settings(
        f"sqlite:///{db_dir}/openhandoff.db",
        bytes(range(32)),
        600,
        86400,
        registration_token=TEST_REGISTRATION_TOKEN,
    )
    app = create_app(settings)

    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    uv = uvicorn.Server(config)
    thread = threading.Thread(target=uv.run, daemon=True)
    thread.start()
    deadline = time.time() + 15
    while not uv.started and time.time() < deadline:
        time.sleep(0.1)
    assert uv.started, "uvicorn did not start within 15s"
    yield f"http://127.0.0.1:{port}"
    uv.should_exit = True
    thread.join(timeout=10)


def _run(home: Path, server_url: str, *args: str) -> subprocess.CompletedProcess:
    """Run `oh <args>` against the live server with an isolated HOME."""
    env = os.environ.copy()
    env["HOME"] = str(home)
    # Explicit isolation: no ambient server/token config may leak in.
    env.pop("OH_SERVER", None)
    env.pop("OH_TOKEN", None)
    # H-01: registration is gated server-side; hand the enrollment token
    # to the subprocess via the documented env var (never a CLI argument,
    # so it does not show up in process listings).
    env["OH_REGISTRATION_TOKEN"] = TEST_REGISTRATION_TOKEN
    return subprocess.run(
        [sys.executable, "-m", "openhandoff.cli", "--server", server_url, *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(REPO_ROOT),
        timeout=60,
    )


def _json(stdout: str) -> Any:
    return json.loads(stdout)


@pytest.fixture()
def homes(tmp_path):
    """One isolated HOME per principal (credentials files are per-HOME)."""
    def _home(name: str) -> Path:
        home = tmp_path / name
        home.mkdir()
        return home
    return _home


def test_register_saves_token_once_and_0600(server, homes):
    home = homes("alice")
    proc = _run(home, server, "register", "--name", "alice", "--kind", "human")
    assert proc.returncode == 0, proc.stderr
    body = _json(proc.stdout)
    assert body["token"].startswith("ohp_")
    assert body["name"] == "alice"
    assert body["kind"] == "human"

    creds = home / ".config" / "openhandoff" / "credentials"
    assert creds.exists()
    assert oct(creds.stat().st_mode & 0o777) == "0o600"
    saved = json.loads(creds.read_text())
    assert saved[server.rstrip("/")] == body["token"]


def test_full_handoff_flow_via_cli(server, homes):
    """register -> REST store -> request -> approve -> redeem -> grants -> revoke -> audit."""
    alice_home = homes("alice-e2e")
    worker_home = homes("worker-e2e")

    # 1. register two principals through the CLI
    #    (names are unique per test now: principals.name is UNIQUE — K-02/M-01)
    alice = _json(_run(alice_home, server, "register", "--name", "alice-flow",
                       "--kind", "human").stdout)
    worker = _json(_run(worker_home, server, "register", "--name", "worker-flow",
                        "--kind", "agent").stdout)
    assert alice["token"].startswith("ohp_")
    assert worker["token"].startswith("ohp_")

    # 2. human stores a secret over REST (store is not an `oh` command —
    #    secrets arrive via the REST API / bootstrap)
    import httpx

    resp = httpx.post(
        f"{server}/v1/secrets",
        json={"key_name": KEY_NAME, "value": SECRET_VALUE},
        headers={"Authorization": f"Bearer {alice['token']}"},
        timeout=30,
    )
    assert resp.status_code == 200, resp.text
    ref = resp.json()["ref"]
    assert ref.startswith("sref_")

    # 3. agent requests access via the CLI (token comes from the credentials
    #    file — no --token needed)
    proc = _run(worker_home, server, "request", "--ref", ref,
                "--reason", "nightly deploy needs it")
    assert proc.returncode == 0, proc.stderr
    request_body = _json(proc.stdout)
    assert request_body["state"] == "pending"
    handoff_id = request_body["id"]

    # 4. human approves via the CLI; the one-time code is hs_...
    proc = _run(alice_home, server, "approve", handoff_id)
    assert proc.returncode == 0, proc.stderr
    approve_body = _json(proc.stdout)
    assert approve_body["code"].startswith("hs_")

    # 5. agent redeems the code for a scoped grant token (oh_...)
    proc = _run(worker_home, server, "redeem", approve_body["code"])
    assert proc.returncode == 0, proc.stderr
    redeem_body = _json(proc.stdout)
    assert redeem_body["token"].startswith("oh_")
    assert redeem_body["scopes"] == [f"read:{KEY_NAME}"]
    grant_id = redeem_body["grant_id"]

    # 6. grants lists it as active
    proc = _run(worker_home, server, "grants")
    assert proc.returncode == 0, proc.stderr
    grants = _json(proc.stdout)
    mine = [g for g in grants if g["id"] == grant_id]
    assert len(mine) == 1
    assert mine[0]["state"] == "active"
    assert mine[0]["scopes"] == [f"read:{KEY_NAME}"]

    # 7. revoke flips the grant
    proc = _run(worker_home, server, "revoke", grant_id)
    assert proc.returncode == 0, proc.stderr
    assert _json(proc.stdout)["state"] == "revoked"
    proc = _run(worker_home, server, "grants")
    mine = [g for g in _json(proc.stdout) if g["id"] == grant_id]
    assert mine[0]["state"] == "revoked"

    # 8. audit shows the agent's own actions, value-free
    proc = _run(worker_home, server, "audit", "--action", "handoff.redeem")
    assert proc.returncode == 0, proc.stderr
    audit_body = _json(proc.stdout)
    assert audit_body["count"] >= 1
    assert all(e["actor_id"] == worker["id"] for e in audit_body["events"])
    assert SECRET_VALUE not in proc.stdout


def test_deny_flow_via_cli(server, homes):
    alice_home = homes("alice-deny")
    worker_home = homes("worker-deny")
    alice = _json(_run(alice_home, server, "register", "--name", "alice-d",
                       "--kind", "human").stdout)
    worker = _json(_run(worker_home, server, "register", "--name", "worker-d",
                        "--kind", "agent").stdout)

    import httpx

    resp = httpx.post(
        f"{server}/v1/secrets",
        json={"key_name": "GITHUB_TOKEN", "value": "ghp_secret"},
        headers={"Authorization": f"Bearer {alice['token']}"},
        timeout=30,
    )
    ref = resp.json()["ref"]

    proc = _run(worker_home, server, "request", "--ref", ref,
                "--reason", "please")
    handoff_id = _json(proc.stdout)["id"]

    proc = _run(alice_home, server, "deny", handoff_id, "--reason", "no")
    assert proc.returncode == 0, proc.stderr
    assert _json(proc.stdout)["state"] == "denied"

    # a denied request can no longer be approved
    proc = _run(alice_home, server, "approve", handoff_id)
    assert proc.returncode != 0
    assert "409" in proc.stderr


def test_raw_outputs_byte_exact_and_requires_grant(server, homes):
    alice_home = homes("alice-raw")
    worker_home = homes("worker-raw")
    alice = _json(_run(alice_home, server, "register", "--name", "alice-r",
                       "--kind", "human").stdout)
    worker = _json(_run(worker_home, server, "register", "--name", "worker-r",
                        "--kind", "agent").stdout)

    import httpx

    resp = httpx.post(
        f"{server}/v1/secrets",
        json={"key_name": "PIPE_KEY", "value": "piped-value-no-newline"},
        headers={"Authorization": f"Bearer {alice['token']}"},
        timeout=30,
    )
    ref = resp.json()["ref"]

    # Unit-1 semantics: raw fetch requires an active read grant — even the
    # owner's principal token alone is not enough (identity != access).
    proc = _run(alice_home, server, "raw", ref)
    assert proc.returncode != 0
    assert "403" in proc.stderr
    assert "piped-value-no-newline" not in proc.stdout

    # agent WITHOUT a grant: 403, clear error, non-zero exit
    proc = _run(worker_home, server, "raw", ref)
    assert proc.returncode != 0
    assert "403" in proc.stderr
    assert "piped-value-no-newline" not in proc.stdout

    # after a proper handoff the agent can raw-fetch with the scoped token
    proc = _run(worker_home, server, "request", "--ref", ref)
    handoff_id = _json(proc.stdout)["id"]
    proc = _run(alice_home, server, "approve", handoff_id)
    code = _json(proc.stdout)["code"]
    proc = _run(worker_home, server, "redeem", code)
    scoped = _json(proc.stdout)["token"]
    proc = _run(worker_home, server, "raw", ref, "--token", scoped)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == "piped-value-no-newline"


def test_mint_scoped_token_for_agent(server, homes):
    svc_home = homes("svc-mint")
    worker_home = homes("worker-mint")
    svc = _json(_run(svc_home, server, "register", "--name", "ci",
                     "--kind", "service").stdout)
    worker = _json(_run(worker_home, server, "register", "--name", "worker-m",
                        "--kind", "agent").stdout)

    proc = _run(
        svc_home, server, "mint",
        "--to-principal", worker["id"],
        "--scope", "read:DEPLOY_KEY",
        "--scope", "read:STAGING_*",
        "--ttl", "3600",
    )
    assert proc.returncode == 0, proc.stderr
    body = _json(proc.stdout)
    assert body["token"].startswith("oh_")
    assert body["scopes"] == ["read:DEPLOY_KEY", "read:STAGING_*"]

    # humans may not mint (agent/service only)
    alice_home = homes("alice-mint")
    alice = _json(_run(alice_home, server, "register", "--name", "alice-m",
                       "--kind", "human").stdout)
    proc = _run(alice_home, server, "mint", "--to-principal", worker["id"],
                "--scope", "read:X")
    assert proc.returncode != 0
    assert "403" in proc.stderr


def test_error_reporting_and_missing_token(server, homes):
    # unknown secret ref -> HTTP 404 with server detail, non-zero exit
    home = homes("errs")
    _run(home, server, "register", "--name", "err-user", "--kind", "human")
    proc = _run(home, server, "request", "--ref", "sref_does_not_exist",
                "--reason", "x")
    assert proc.returncode != 0
    assert "404" in proc.stderr
    assert "Unknown secret ref" in proc.stderr

    # no token configured at all -> clear guidance, non-zero exit
    fresh = homes("no-token")
    proc = _run(fresh, server, "grants")
    assert proc.returncode != 0
    assert "no token" in proc.stderr
    assert "oh register" in proc.stderr


def test_unreachable_server_clear_error(homes):
    home = homes("offline")
    proc = _run(home, "http://127.0.0.1:1", "grants", "--token", "ohp_x")
    assert proc.returncode != 0
    assert "cannot reach server" in proc.stderr


def test_version_and_help_still_work():
    proc = subprocess.run(
        [sys.executable, "-m", "openhandoff.cli", "--version"],
        capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=60,
    )
    assert proc.returncode == 0
    assert "openhandoff" in proc.stdout

    proc = subprocess.run(
        [sys.executable, "-m", "openhandoff.cli", "--help"],
        capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=60,
    )
    assert proc.returncode == 0
    for command in ("doctor", "register", "request", "approve", "deny",
                    "redeem", "grants", "revoke", "audit", "mint", "raw"):
        assert command in proc.stdout