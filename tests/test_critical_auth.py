"""Regression tests for the critical auth cluster — K-01, K-02, H-01, M-01.

Source: SECURITY_AUDIT.md (branch ``sec/audit``, Kap. 3) + follow-up card
t_c531f551. Every test pins one Definition-of-Done criterion:

* **K-01** — approving/denying a handoff requires authority over the
  resource: the secret's owner (or the explicitly configured approver
  principal, or a decided-through approval channel). A valid identity
  alone must NOT be enough (the audit PoC: two anonymous principals,
  the second one approves the first one's request and drains the secret).
* **H-01** — ``POST /v1/principals`` is operator-gated: without the
  server's registration token (``OH_REGISTRATION_TOKEN``) the endpoint
  refuses instead of minting identities; with no token configured it is
  disabled (fail closed).
* **K-02** — principal names are unique (duplicate registration → 409,
  never a second identity under the same name) and the synthetic
  channel-approver name is reserved.
* **M-01** — the owner-drop flow answers name collisions with **409**
  (``one_or_none()`` DoS → clean conflict), never a 500, and never
  silently binds the drop to a squatted name.
"""

from __future__ import annotations

import sqlite3

from fastapi.testclient import TestClient

from openhandoff.app import create_app
from openhandoff.config import Settings
from openhandoff.models import Principal
from openhandoff.tokens import hash_token

from conftest import TEST_REGISTRATION_TOKEN, auth, register, store_secret

# Test fixture constants — never credentials of a real deployment.
DROP_FORM_QUERY = "drop-test-query"
MASTER_HEX = "00" * 32  # 32 zero bytes, hex-encoded


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _env_app(tmp_path, name: str, **extra_env: str) -> TestClient:
    """App built from an explicit env mapping (isolation from ambient env)."""
    env = {
        "OH_DB_URL": f"sqlite:///{tmp_path / (name + '.db')}",
        "OH_MASTER_KEY": MASTER_HEX,
    }
    env.update(extra_env)
    return TestClient(create_app(Settings.from_env(env)))


def _drop_env(tmp_path, name: str, db_url: str | None = None, **extra_env: str) -> dict:
    env = {
        "OH_DB_URL": db_url or f"sqlite:///{tmp_path / (name + '.db')}",
        "OH_MASTER_KEY": MASTER_HEX,
        "OH_OWNER_DROP_TOKEN": DROP_FORM_QUERY,
        "OH_WEBHOOK_SECRET": "whsec_test",
        "OH_REGISTRATION_TOKEN": TEST_REGISTRATION_TOKEN,
    }
    env.update(extra_env)
    return env


def _legacy_db_with_duplicate_names(tmp_path, name: str, dup_names: list[str]) -> str:
    """Create a DB whose principals table predates the unique constraint
    (legacy schema — no UNIQUE on name) containing the given names.

    This simulates the squatting state K-02/M-01 describe: duplicate
    principal names in an existing database. create_all() leaves the
    existing table untouched, so the app runs against the legacy schema.
    """
    db_path = tmp_path / (name + ".db")
    con = sqlite3.connect(db_path)
    con.execute(
        "CREATE TABLE principals ("
        " id VARCHAR(36) NOT NULL PRIMARY KEY,"
        " name VARCHAR(200) NOT NULL,"
        " kind VARCHAR(16) NOT NULL,"
        " token_hash VARCHAR(64) NOT NULL UNIQUE,"
        " created_at DATETIME)"
    )
    for i, row_name in enumerate(dup_names):
        con.execute(
            "INSERT INTO principals (id, name, kind, token_hash, created_at)"
            " VALUES (?, ?, ?, ?, datetime('now'))",
            (f"legacy-{i}", row_name, "agent", f"legacy-hash-{i}"),
        )
    con.commit()
    con.close()
    return f"sqlite:///{db_path}"


def _insert_principal(client: TestClient, name: str, kind: str = "agent") -> str:
    """Insert a principal via the ORM (unique name required)."""
    session = client.app.state.db.session()
    try:
        row = Principal(name=name, kind=kind, token_hash=hash_token(f"tok-{name}"))
        session.add(row)
        session.commit()
        return row.id
    finally:
        session.close()


# ---------------------------------------------------------------------------
# K-01 — approve/deny requires authority over the resource
# ---------------------------------------------------------------------------


def test_approve_by_non_owner_is_403(make_client):
    """The K-01 PoC: a third principal must NOT be able to approve (or
    deny) a handoff request for someone else's secret."""
    client = make_client()
    alice = register(client, "alice-owner", "human")
    worker = register(client, "worker", "agent")
    attacker = register(client, "attacker", "agent")

    ref = store_secret(client, alice, "STRIPE_KEY", "sk-liv...cret")
    hid = client.post(
        "/v1/handoffs",
        json={"secret_ref": ref, "reason": "deploy night"},
        headers=auth(worker),
    ).json()["id"]

    # Approve by a non-owner → 403 (was: 200 + one-time code = bypass).
    resp = client.post(f"/v1/handoffs/{hid}/approve", headers=auth(attacker))
    assert resp.status_code == 403, resp.text
    assert "code" not in resp.json()

    # The request must still be pending — no bypass side effects.
    state = client.get(f"/v1/handoffs/{hid}", headers=auth(worker)).json()
    assert state["state"] == "pending"

    # Deny by a non-owner → 403 as well.
    resp = client.post(f"/v1/handoffs/{hid}/deny", headers=auth(attacker))
    assert resp.status_code == 403, resp.text

    # The owner can still approve — the legitimate flow keeps working.
    resp = client.post(f"/v1/handoffs/{hid}/approve", headers=auth(alice))
    assert resp.status_code == 200, resp.text
    assert resp.json()["code"].startswith("hs_")


def test_configured_approver_principal_may_approve(make_client):
    """OH_APPROVER_PRINCIPAL_ID names an explicitly trusted approver:
    decisions by that principal are allowed even though it is not the
    secret's owner."""
    client = make_client()
    worker = register(client, "worker", "agent")

    # Insert the configured approver principal directly (its id is only
    # known after the app exists; settings are frozen at create time).
    approver_id = _insert_principal(client, "channel-approver", "service")
    # Rebuild the app on the SAME db with the approver configured.
    db_url = client.app.state.settings.db_url
    env = {
        "OH_DB_URL": db_url,
        "OH_MASTER_KEY": MASTER_HEX,
        "OH_APPROVER_PRINCIPAL_ID": approver_id,
        "OH_REGISTRATION_TOKEN": TEST_REGISTRATION_TOKEN,
    }
    client = TestClient(create_app(Settings.from_env(env)))

    owner = register(client, "bob-owner", "human")
    ref = store_secret(client, owner, "GITHUB_TOKEN", "ghp_test")
    hid = client.post(
        "/v1/handoffs",
        json={"secret_ref": ref, "reason": "ci"},
        headers=auth(worker),
    ).json()["id"]

    approver_token = "tok-channel-approver"  # matches _insert_principal
    resp = client.post(
        f"/v1/handoffs/{hid}/approve",
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["code"].startswith("hs_")


# ---------------------------------------------------------------------------
# H-01 — registration is operator-gated (fail closed)
# ---------------------------------------------------------------------------


def test_registration_requires_registration_token(tmp_path):
    """Without the server's registration token, POST /v1/principals must
    not mint an identity (was: 200 + ohp_ token for anyone)."""
    client = _env_app(tmp_path, "reg", OH_REGISTRATION_TOKEN=TEST_REGISTRATION_TOKEN)

    # No credentials → refused.
    resp = client.post("/v1/principals", json={"name": "x", "kind": "agent"})
    assert resp.status_code == 401, resp.text

    # Wrong token → refused.
    resp = client.post(
        "/v1/principals",
        json={"name": "x", "kind": "agent"},
        headers={"Authorization": "Bearer invalid-registration-value"},
    )
    assert resp.status_code == 401, resp.text

    # Correct token → registered.
    resp = client.post(
        "/v1/principals",
        json={"name": "x", "kind": "agent"},
        headers={"Authorization": f"Bearer {TEST_REGISTRATION_TOKEN}"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["token"].startswith("ohp_")


def test_registration_disabled_without_token(tmp_path):
    """No OH_REGISTRATION_TOKEN configured → registration is disabled
    entirely (fail closed), not open by default."""
    client = _env_app(tmp_path, "reg-off")
    resp = client.post(
        "/v1/principals",
        json={"name": "x", "kind": "agent"},
        headers={"Authorization": f"Bearer {TEST_REGISTRATION_TOKEN}"},
    )
    assert resp.status_code == 403, resp.text


# ---------------------------------------------------------------------------
# K-02 — unique names + reserved approver name
# ---------------------------------------------------------------------------


def test_duplicate_registration_returns_409(tmp_path):
    """Registering a name that already exists → 409; no second identity
    under the same name is handed out."""
    client = _env_app(tmp_path, "dup", OH_REGISTRATION_TOKEN=TEST_REGISTRATION_TOKEN)
    headers = {"Authorization": f"Bearer {TEST_REGISTRATION_TOKEN}"}

    first = client.post(
        "/v1/principals", json={"name": "alice", "kind": "human"}, headers=headers
    )
    assert first.status_code == 200, first.text

    second = client.post(
        "/v1/principals", json={"name": "alice", "kind": "agent"}, headers=headers
    )
    assert second.status_code == 409, second.text
    assert "token" not in second.json()


def test_reserved_approver_name_cannot_be_registered(tmp_path):
    """The synthetic channel-approver name is reserved: squatting it must
    not hijack channel-approval attribution."""
    client = _env_app(tmp_path, "reserved", OH_REGISTRATION_TOKEN=TEST_REGISTRATION_TOKEN)
    resp = client.post(
        "/v1/principals",
        json={"name": "telegram", "kind": "service"},
        headers={"Authorization": f"Bearer {TEST_REGISTRATION_TOKEN}"},
    )
    assert resp.status_code == 409, resp.text


# ---------------------------------------------------------------------------
# K-02 + M-01 — drop flow: squatting refused, collisions → 409 not 500
# ---------------------------------------------------------------------------


def test_drop_squatting_rejected(tmp_path):
    """The K-02 chain: an unauthenticated attacker registers the drop
    requester's name to hijack the drop. With registration gated the
    squat fails and the drop flow still finds NO requester (409)."""
    client = TestClient(create_app(Settings.from_env(_drop_env(tmp_path, "squat"))))

    # Attacker tries to register the requester name without credentials.
    resp = client.post(
        "/v1/principals", json={"name": "hermes-agent", "kind": "agent"}
    )
    assert resp.status_code in (401, 403), resp.text

    # The drop form therefore still reports "requester not registered".
    resp = client.get("/owner/drop", params={"t": DROP_FORM_QUERY})
    assert resp.status_code == 409, resp.text
    assert "Requester not registered" in resp.text


def test_drop_flow_duplicate_requester_name_is_409_not_500(tmp_path):
    """M-01: legacy duplicate principal names must not crash the drop
    flow (one_or_none() → 500 DoS); the flow answers 409 instead."""
    db_url = _legacy_db_with_duplicate_names(
        tmp_path, "dupdrop", ["hermes-agent", "hermes-agent"]
    )
    client = TestClient(
        create_app(Settings.from_env(_drop_env(tmp_path, "dupdrop", db_url=db_url)))
    )

    # GET form path: collision → 409 (was: unhandled 500).
    resp = client.get("/owner/drop", params={"t": DROP_FORM_QUERY})
    assert resp.status_code == 409, resp.text

    # POST submit path: collision → 409 (was: broad-except 500), and no
    # secret/request may be created from a collided name.
    resp = client.post(
        "/owner/drop",
        data={"t": DROP_FORM_QUERY, "key_name": "STRIPE_KEY", "value": "sk-test"},
    )
    assert resp.status_code == 409, resp.text


def test_drop_flow_duplicate_owner_name_is_409_not_500(tmp_path):
    """M-01 on the owner side: a duplicated drop-owner name is a clean
    409 — the drop must never silently bind to a squatted 'owner'."""
    db_url = _legacy_db_with_duplicate_names(
        tmp_path, "ownere", ["owner", "owner", "hermes-agent"]
    )
    client = TestClient(
        create_app(Settings.from_env(_drop_env(tmp_path, "ownere", db_url=db_url)))
    )

    resp = client.post(
        "/owner/drop",
        data={"t": DROP_FORM_QUERY, "key_name": "STRIPE_KEY", "value": "sk-test"},
    )
    assert resp.status_code == 409, resp.text