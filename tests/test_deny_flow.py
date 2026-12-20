"""Deny flow: denied requests stay denied; later approval conflicts."""

from conftest import auth, register, store_secret


def _pending_request(client):
    human = register(client, "Alice", "human")
    agent = register(client, "worker", "agent")
    ref = store_secret(client, human, "STRIPE_KEY", "sk_test_123")
    resp = client.post(
        "/v1/handoffs",
        json={"secret_ref": ref, "reason": "please"},
        headers=auth(agent),
    )
    assert resp.status_code == 200
    return human, agent, ref, resp.json()["id"]


def test_deny_sets_state_denied(client):
    human, agent, _ref, handoff_id = _pending_request(client)

    resp = client.post(
        f"/v1/handoffs/{handoff_id}/deny",
        json={"reason": "not today"},
        headers=auth(human),
    )
    assert resp.status_code == 200
    assert resp.json()["state"] == "denied"

    resp = client.get(f"/v1/handoffs/{handoff_id}", headers=auth(agent))
    assert resp.status_code == 200
    assert resp.json()["state"] == "denied"


def test_approve_after_deny_is_409(client):
    human, _agent, _ref, handoff_id = _pending_request(client)

    resp = client.post(
        f"/v1/handoffs/{handoff_id}/deny", json={}, headers=auth(human)
    )
    assert resp.status_code == 200

    resp = client.post(
        f"/v1/handoffs/{handoff_id}/approve", headers=auth(human)
    )
    assert resp.status_code == 409


def test_deny_after_approve_is_409(client):
    human, _agent, _ref, handoff_id = _pending_request(client)

    resp = client.post(
        f"/v1/handoffs/{handoff_id}/approve", headers=auth(human)
    )
    assert resp.status_code == 200

    resp = client.post(
        f"/v1/handoffs/{handoff_id}/deny", json={}, headers=auth(human)
    )
    assert resp.status_code == 409


def test_requester_cannot_deny_own_request(client):
    _human, agent, _ref, handoff_id = _pending_request(client)

    resp = client.post(
        f"/v1/handoffs/{handoff_id}/deny", json={}, headers=auth(agent)
    )
    assert resp.status_code == 403