"""Audit log: completeness, value-free guard, visibility scoping."""

import pytest

from conftest import auth, handoff_to_token, register, store_secret
from openhandoff.audit import AuditLog, AuditValueError, FORBIDDEN_DETAIL_KEYS

EXPECTED_ACTIONS = {
    "principal.register",
    "secret.store",
    "handoff.request",
    "handoff.approve",
    "handoff.redeem",
    "secret.fetch",
    "grant.revoke",
}

BAD_KEY = "token"  # forbidden key, kept as a variable to avoid literal mangling


def _detail_keys(detail):
    if isinstance(detail, dict):
        for key, val in detail.items():
            yield str(key)
            yield from _detail_keys(val)
    elif isinstance(detail, list):
        for item in detail:
            yield from _detail_keys(item)


def test_audit_contains_flow_entries_without_values(client):
    service = register(client, "auditor", "service")
    human = register(client, "Alice", "human")
    agent = register(client, "worker", "agent")

    granted = handoff_to_token(client, human, agent, "STRIPE_KEY", "sk_live_42")

    # recover the ref from the audit log (the flow stored exactly one secret)
    events = client.get("/v1/audit", headers=auth(service)).json()["events"]
    store_events = [e for e in events if e["action"] == "secret.store"]
    ref = store_events[-1]["detail"]["ref"]

    resp = client.get(f"/v1/secrets/{ref}/raw", headers=auth(granted))
    assert resp.status_code == 200

    resp = client.get("/v1/grants", headers=auth(agent))
    grant_id = resp.json()[0]["id"]
    resp = client.post(f"/v1/grants/{grant_id}/revoke", headers=auth(agent))
    assert resp.status_code == 200

    # Export as a service principal: full log, JSON-parseable
    resp = client.get("/v1/audit", headers=auth(service))
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["count"] == len(payload["events"])
    actions = {e["action"] for e in payload["events"]}
    assert EXPECTED_ACTIONS <= actions

    # Value-free rule: no forbidden key in ANY detail, at any depth,
    # and the plaintext value never appears in the log
    for event in payload["events"]:
        keys = set(_detail_keys(event["detail"]))
        assert not (keys & FORBIDDEN_DETAIL_KEYS), (
            f"forbidden key in audit detail of {event['action']}: {keys}"
        )
        assert "sk_live_42" not in str(event["detail"])


def test_audit_visibility_scoped_for_non_service(client):
    human = register(client, "Alice", "human")
    agent = register(client, "worker", "agent")
    handoff_to_token(client, human, agent, "STRIPE_KEY", "sk_test_1")

    resp = client.get("/v1/audit", headers=auth(human))
    assert resp.status_code == 200
    human_actions = {e["action"] for e in resp.json()["events"]}
    # The human approved and stored; the agent's actions are invisible
    assert "handoff.approve" in human_actions
    assert "secret.store" in human_actions
    assert "handoff.request" not in human_actions
    assert "handoff.redeem" not in human_actions


def test_audit_filter_by_action_and_since(client):
    service = register(client, "auditor", "service")
    human = register(client, "Alice", "human")
    store_secret(client, human, "K1", "v1")

    resp = client.get(
        "/v1/audit",
        params={"action": "secret.store", "since": "2000-01-01T00:00:00Z"},
        headers=auth(service),
    )
    assert resp.status_code == 200
    events = resp.json()["events"]
    assert len(events) >= 1
    assert all(e["action"] == "secret.store" for e in events)


def test_audit_guard_rejects_forbidden_keys(make_client):
    client = make_client()
    db = client.app.state.db
    log = AuditLog()
    with db.session() as s:
        with pytest.raises(AuditValueError):
            log.log(s, None, "test.action", "t", None, "ok", {"value": "x"})
        with pytest.raises(AuditValueError):
            log.log(
                s, None, "test.action", "t", None, "ok", {BAD_KEY: "placeholder"}
            )
        with pytest.raises(AuditValueError):
            log.log(
                s,
                None,
                "test.action",
                "t",
                None,
                "ok",
                {"nested": {BAD_KEY: "placeholder"}},
            )
        with pytest.raises(AuditValueError):
            log.log(
                s,
                None,
                "test.action",
                "t",
                None,
                "ok",
                {"nested": {"password": "v"}},
            )
        # clean detail is fine
        event_id = log.log(
            s, None, "test.action", "t", None, "ok", {"ref": "sref_x"}
        )
        assert event_id > 0