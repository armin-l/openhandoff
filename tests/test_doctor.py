"""Tests for `openhandoff doctor` — environment self-check command."""

from __future__ import annotations

import os
import secrets
import socket
import stat
import threading
import time

import pytest

from openhandoff import cli


@pytest.fixture
def clean_env(monkeypatch, tmp_path):
    """Isolated environment: no OH_* vars, HOME inside tmp_path."""
    for var in list(os.environ):
        if var.startswith("OH_"):
            monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    return monkeypatch


def _run_doctor(capsys) -> tuple[int, str]:
    rc = cli.main(["doctor"])
    return rc, capsys.readouterr().out


# ---------------------------------------------------------------------------
# (a) fresh environment without master key -> exit 1 + clear FAIL text
# ---------------------------------------------------------------------------

def test_doctor_missing_master_key_fails(clean_env, tmp_path, capsys):
    clean_env.setenv("OH_DB_URL", f"sqlite:///{tmp_path / 'doctor.db'}")

    rc, out = _run_doctor(capsys)

    assert rc == 1
    assert "FAIL" in out
    assert "master key missing" in out.lower()
    assert "RESULT: FAIL" in out


def test_doctor_both_key_modes_set_fails(clean_env, tmp_path, capsys):
    clean_env.setenv("OH_DB_URL", f"sqlite:///{tmp_path / 'doctor.db'}")
    clean_env.setenv("OH_MASTER_KEY", secrets.token_hex(32))
    clean_env.setenv("OH_MASTER_KEY_FILE", str(tmp_path / "keyfile"))

    rc, out = _run_doctor(capsys)

    assert rc == 1
    assert "exactly one" in out


def test_doctor_invalid_master_key_fails(clean_env, tmp_path, capsys):
    clean_env.setenv("OH_DB_URL", f"sqlite:///{tmp_path / 'doctor.db'}")
    clean_env.setenv("OH_MASTER_KEY", "too-short")

    rc, out = _run_doctor(capsys)

    assert rc == 1
    assert "invalid" in out


# ---------------------------------------------------------------------------
# master key file mode enforcement
# ---------------------------------------------------------------------------

def test_doctor_key_file_wrong_mode_fails(clean_env, tmp_path, capsys):
    key_file = tmp_path / "master.key"
    key_file.write_text(secrets.token_hex(32))
    key_file.chmod(0o644)
    clean_env.setenv("OH_DB_URL", f"sqlite:///{tmp_path / 'doctor.db'}")
    clean_env.setenv("OH_MASTER_KEY_FILE", str(key_file))

    rc, out = _run_doctor(capsys)

    assert rc == 1
    assert "chmod 600" in out


def test_doctor_key_file_mode_600_passes(clean_env, tmp_path, capsys):
    key_file = tmp_path / "master.key"
    key_file.write_text(secrets.token_hex(32))
    key_file.chmod(0o600)
    clean_env.setenv("OH_DB_URL", f"sqlite:///{tmp_path / 'doctor.db'}")
    clean_env.setenv("OH_MASTER_KEY_FILE", str(key_file))

    rc, out = _run_doctor(capsys)

    assert rc == 0
    assert "master key file" in out


def test_doctor_key_file_missing_fails(clean_env, tmp_path, capsys):
    clean_env.setenv("OH_DB_URL", f"sqlite:///{tmp_path / 'doctor.db'}")
    clean_env.setenv("OH_MASTER_KEY_FILE", str(tmp_path / "nope.key"))

    rc, out = _run_doctor(capsys)

    assert rc == 1
    assert "missing" in out


# ---------------------------------------------------------------------------
# (b) full configuration -> exit 0 with ✓ for all required checks
# ---------------------------------------------------------------------------

def test_doctor_full_config_exits_zero(clean_env, tmp_path, capsys):
    clean_env.setenv("OH_DB_URL", f"sqlite:///{tmp_path / 'data' / 'doctor.db'}")
    clean_env.setenv("OH_MASTER_KEY", secrets.token_hex(32))

    rc, out = _run_doctor(capsys)

    assert rc == 0
    assert "FAIL" not in out
    assert "RESULT: OK" in out
    # required checks all reported as passing
    assert f"{cli.OK} Python" in out
    assert f"{cli.OK} dependency importable: fastapi" in out
    assert f"{cli.OK} dependency importable: sqlalchemy" in out
    assert f"{cli.OK} dependency importable: cryptography" in out
    assert f"{cli.OK} dependency importable: uvicorn" in out
    assert f"{cli.OK} OH_DB_URL set" in out
    assert f"{cli.OK} master key: OH_MASTER_KEY present" in out
    assert f"{cli.OK} database path writable" in out
    # the data directory was created for the DB path
    assert (tmp_path / "data").is_dir()


def test_doctor_never_prints_secret_values(clean_env, tmp_path, capsys):
    key = secrets.token_hex(32)
    clean_env.setenv("OH_DB_URL", f"sqlite:///{tmp_path / 'doctor.db'}")
    clean_env.setenv("OH_MASTER_KEY", key)

    rc, out = _run_doctor(capsys)

    assert rc == 0
    assert key not in out


def test_doctor_unwritable_db_path_fails(clean_env, tmp_path, capsys):
    if os.geteuid() == 0:  # pragma: no cover — root ignores permission bits
        pytest.skip("root cannot be blocked from writing")
    readonly = tmp_path / "readonly"
    readonly.mkdir()
    readonly.chmod(0o500)
    clean_env.setenv("OH_DB_URL", f"sqlite:///{readonly / 'sub' / 'doctor.db'}")
    clean_env.setenv("OH_MASTER_KEY", secrets.token_hex(32))

    try:
        rc, out = _run_doctor(capsys)
    finally:
        readonly.chmod(0o700)

    assert rc == 1
    assert "not writable" in out


# ---------------------------------------------------------------------------
# server checks (WARN/INFO level — never a FAIL) + live server detection
# ---------------------------------------------------------------------------

def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_doctor_no_server_is_not_a_failure(clean_env, tmp_path, capsys):
    clean_env.setenv("OH_DB_URL", f"sqlite:///{tmp_path / 'doctor.db'}")
    clean_env.setenv("OH_MASTER_KEY", secrets.token_hex(32))
    clean_env.setenv("OH_SERVER", "http://127.0.0.1:1")  # nothing listens here

    rc, out = _run_doctor(capsys)

    assert rc == 0
    assert "no server detected" in out
    assert "FAIL" not in out


def test_doctor_detects_live_server(clean_env, tmp_path, capsys):
    """Full config + live app (like the Unit-1 fixtures) -> exit 0, /healthz ✓."""
    import uvicorn

    from openhandoff.app import create_app
    from openhandoff.config import Settings

    db_path = tmp_path / "live" / "openhandoff.db"
    settings = Settings(f"sqlite:///{db_path}", bytes(range(32)), 600, 86400)
    app = create_app(settings)

    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.time() + 15
    while not server.started and time.time() < deadline:
        time.sleep(0.1)
    assert server.started, "uvicorn did not start within 15s"

    try:
        clean_env.setenv("OH_DB_URL", f"sqlite:///{db_path}")
        clean_env.setenv("OH_MASTER_KEY", secrets.token_hex(32))
        clean_env.setenv("OH_SERVER", f"http://127.0.0.1:{port}")

        rc, out = _run_doctor(capsys)

        assert rc == 0
        assert "FAIL" not in out
        assert f"{cli.OK} server /healthz ok" in out
        assert "0.1.0" in out  # version reported from /healthz
        # U2: /mcp now ships; the unauthenticated initialize probe must be
        # answered with 401 (auth enforced) and reported as OK — never FAIL.
        assert "MCP endpoint /mcp reachable" in out
        assert "(auth enforced)" in out
    finally:
        server.should_exit = True
        thread.join(timeout=10)


# ---------------------------------------------------------------------------
# credentials file check (WARN level)
# ---------------------------------------------------------------------------

def test_doctor_credentials_file_mode_warn(clean_env, tmp_path, capsys):
    creds_dir = tmp_path / "home" / ".config" / "openhandoff"
    creds_dir.mkdir(parents=True)
    creds = creds_dir / "credentials"
    creds.write_text("token=***\n")
    creds.chmod(0o644)
    clean_env.setenv("OH_DB_URL", f"sqlite:///{tmp_path / 'doctor.db'}")
    clean_env.setenv("OH_MASTER_KEY", secrets.token_hex(32))

    rc, out = _run_doctor(capsys)

    assert rc == 0  # WARN level — never blocks
    assert "credentials" in out
    assert "chmod 600" in out


def test_doctor_cli_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])
    assert excinfo.value.code == 0
    assert "0.1.0" in capsys.readouterr().out