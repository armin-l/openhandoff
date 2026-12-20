"""Happy path: register -> store -> request -> approve -> redeem -> fetch."""

from conftest import auth, handoff_to_token, register, store_secret

SECRET_VALUE = "***"


def test_full_handoff_flow(client):
    human = register(client, "Alice", "human")
    agent = register(client, "worker", "agent")

    ref = store_secret(client, human, "STRIPE_KEY", SECRET_VALUE)

    resp = client.post(
        "/v1/handoffs",
        json={"secret_ref": ref, "reason": "need it for task X"},
        headers=auth(agent),
    )
    assert resp.status_code == 200
    body = resp.json()
    handoff_id = body["id"]
    assert body["state"] == "pending"

    # Approve (human != requester)
    resp = client.post(
        f"/v1/handoffs/{handoff_id}/approve", headers=auth(human)
    )
    assert resp.status_code == 200
    code = resp.json()["code"]
    assert code.startswith("hs_")
    assert resp.json()["expires_at"]

    # Receiver can see the code via detail while it is valid
    resp = client.get(f"/v1/handoffs/{handoff_id}", headers=auth(agent))
    assert resp.status_code == 200
    assert resp.json()["code"] == code

    # Redeem
    resp = client.post(
        "/v1/handoffs/redeem", json={"code": code}, headers=auth(agent)
    )
    assert resp.status_code == 200
    granted = resp.json()
    assert granted["token"].startswith("oh_")
    assert granted["scopes"] == ["read:STRIPE_KEY"]
    assert granted["expires_at"]

    # After redeem the code is gone from the detail view
    resp = client.get(f"/v1/handoffs/{handoff_id}", headers=auth(agent))
    assert resp.status_code == 200
    assert resp.json()["code"] is None

    # Raw fetch with the scoped token
    resp = client.get(
        f"/v1/secrets/{ref}/raw", headers=auth(granted)
    )
    assert resp.status_code == 200
    assert resp.json()["value"] == SECRET_VALUE
    assert resp.headers["cache-control"] == "no-store"


def test_wrong_scope_is_403(client):
    human = register(client, "Alice", "human")
    agent = register(client, "worker", "agent")

    ref_stripe = store_secret(client, human, "STRIPE_KEY", SECRET_VALUE)
    ref_db = store_secret(client, human, "DB_URL", "postgres://x")

    granted = handoff_to_token(client, human, agent, "STRIPE_KEY", SECRET_VALUE)

    # Grant only covers STRIPE_KEY, not DB_URL
    resp = client.get(f"/v1/secrets/{ref_db}/raw", headers=auth(granted))
    assert resp.status_code == 403


def test_fetch_without_auth_is_401(client):
    human = register(client, "Alice", "human")
    ref = store_secret(client, human, "STRIPE_KEY", SECRET_VALUE)

    resp = client.get(f"/v1/secrets/{ref}/raw")
    assert resp.status_code == 401


def test_fetch_unknown_ref_is_404(client):
    human = register(client, "Alice", "human")
    resp = client.get("/v1/secrets/sref_doesnotexist/raw", headers=auth(human))
    assert resp.status_code == 404


def test_requester_cannot_approve_own_request(client):
    agent = register(client, "worker", "agent")
    ref = store_secret(client, agent, "STRIPE_KEY", SECRET_VALUE)

    resp = client.post(
        "/v1/handoffs",
        json={"secret_ref": ref, "reason": "self"},
        headers=auth(agent),
    )
    handoff_id = resp.json()["id"]

    resp = client.post(
        f"/v1/handoffs/{handoff_id}/approve", headers=auth(agent)
    )
    assert resp.status_code == 403


def test_healthz(client):
    resp = client.get("/healthz")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["version"]


def test_me(client):
    human = register(client, "Alice", "human")
    resp = client.get("/v1/me", headers=auth(human))
    assert resp.status_code == 200
    body = resp.json()
    assert body["name"] == "Alice"
    assert body["kind"] == "human"
    assert "token" not in body