"""Expiry (lazy) and single-use semantics for codes and tokens."""

from datetime import timedelta

from conftest import auth, register, store_secret
from openhandoff.models import Grant, HandoffCode, utcnow


def _rewind_code_expiry(client):
    db = client.app.state.db
    with db.session() as s:
        row = s.query(HandoffCode).one()
        row.expires_at = utcnow() - timedelta(seconds=1)
        s.commit()


def _approved_handoff(client):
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
    return human, agent, ref, handoff_id, resp.json()["code"]


def test_expired_code_redeem_is_410(client):
    _human, agent, _ref, _hid, code = _approved_handoff(client)
    _rewind_code_expiry(client)

    resp = client.post(
        "/v1/handoffs/redeem", json={"code": code}, headers=auth(agent)
    )
    assert resp.status_code == 410


def test_detail_shows_expired_state(client):
    _human, agent, _ref, handoff_id, _code = _approved_handoff(client)
    _rewind_code_expiry(client)

    resp = client.get(f"/v1/handoffs/{handoff_id}", headers=auth(agent))
    assert resp.status_code == 200
    body = resp.json()
    # lazy expiry reconciled on read: code no longer exposed
    assert body["code"] is None


def test_double_redeem_is_409(client):
    _human, agent, _ref, _hid, code = _approved_handoff(client)

    resp = client.post(
        "/v1/handoffs/redeem", json={"code": code}, headers=auth(agent)
    )
    assert resp.status_code == 200

    resp = client.post(
        "/v1/handoffs/redeem", json={"code": code}, headers=auth(agent)
    )
    assert resp.status_code == 409


def test_expired_token_blocks_raw_fetch(client):
    _human, agent, ref, _hid, code = _approved_handoff(client)
    resp = client.post(
        "/v1/handoffs/redeem", json={"code": code}, headers=auth(agent)
    )
    granted = resp.json()

    # Rewind the grant's expiry -> lazy expiry on read
    db = client.app.state.db
    with db.session() as s:
        grant = s.query(Grant).one()
        grant.expires_at = utcnow() - timedelta(seconds=1)
        s.commit()

    resp = client.get(f"/v1/secrets/{ref}/raw", headers=auth(granted))
    assert resp.status_code == 403

    # The grant list reflects the expired state
    resp = client.get("/v1/grants", headers=auth(agent))
    assert resp.status_code == 200
    grants = resp.json()
    assert len(grants) == 1
    assert grants[0]["state"] == "expired"