"""Grant revocation blocks further raw fetches."""

from conftest import auth, register, store_secret


def _flow_with_ref(client):
    """store -> request -> approve -> redeem; returns (agent, ref, grant_body)."""
    human = register(client, "Alice", "human")
    agent = register(client, "worker", "agent")
    ref = store_secret(client, human, "STRIPE_KEY", "sk_test_123")

    resp = client.post(
        "/v1/handoffs",
        json={"secret_ref": ref, "reason": "t"},
        headers=auth(agent),
    )
    handoff_id = resp.json()["id"]
    resp = client.post(
        f"/v1/handoffs/{handoff_id}/approve", headers=auth(human)
    )
    code = resp.json()["code"]
    resp = client.post(
        "/v1/handoffs/redeem", json={"code": code}, headers=auth(agent)
    )
    assert resp.status_code == 200
    return agent, ref, resp.json()


def test_revoke_grant_blocks_fetch(client):
    agent, ref, granted = _flow_with_ref(client)

    # Before revocation the fetch works
    resp = client.get(f"/v1/secrets/{ref}/raw", headers=auth(granted))
    assert resp.status_code == 200

    resp = client.get("/v1/grants", headers=auth(agent))
    assert resp.status_code == 200
    grants = resp.json()
    assert len(grants) == 1
    grant_id = grants[0]["id"]

    resp = client.post(f"/v1/grants/{grant_id}/revoke", headers=auth(agent))
    assert resp.status_code == 200
    assert resp.json()["state"] == "revoked"

    # After revocation the fetch fails
    resp = client.get(f"/v1/secrets/{ref}/raw", headers=auth(granted))
    assert resp.status_code == 403

    # Revoking again conflicts
    resp = client.post(f"/v1/grants/{grant_id}/revoke", headers=auth(agent))
    assert resp.status_code == 409


def test_revoke_someone_elses_grant_is_403(client):
    agent, _ref, _granted = _flow_with_ref(client)
    other = register(client, "mallory", "agent")

    resp = client.get("/v1/grants", headers=auth(agent))
    grant_id = resp.json()[0]["id"]

    resp = client.post(f"/v1/grants/{grant_id}/revoke", headers=auth(other))
    assert resp.status_code == 403


def test_human_cannot_mint_grants_directly(client):
    human = register(client, "Alice", "human")
    agent = register(client, "worker", "agent")

    resp = client.post(
        "/v1/grants/mint",
        json={"principal_id": agent["id"], "scopes": ["read:*"]},
        headers=auth(human),
    )
    assert resp.status_code == 403