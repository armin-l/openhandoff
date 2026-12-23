"""Tests for the link-gated owner secret drop page (bridges/ownerdrop.py)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from openhandoff.app import create_app
from openhandoff.config import Settings
from openhandoff.models import HandoffRequest, Principal, SecretRef

from conftest import TEST_REGISTRATION_TOKEN

DROP_TOKEN = "test-value-42"
REQUESTER = "hermes-agent"


def make_drop_client(tmp_path, token=DROP_TOKEN, requester=REQUESTER):
    settings = Settings(
        f"sqlite:///{tmp_path / 'openhandoff-drop.db'}",
        bytes(range(32)),
        600,
        86400,
        webhook_secret="whsec_test",
        owner_drop_token=token,
        drop_requester_name=requester,
        registration_token=TEST_REGISTRATION_TOKEN,
    )
    return TestClient(create_app(settings))


def register_requester(client, name=REQUESTER):
    # H-01: registration is gated by the server enrollment token.
    resp = client.post(
        "/v1/principals",
        json={"name": name, "kind": "agent"},
        headers={"Authorization": f"Bearer {TEST_REGISTRATION_TOKEN}"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_drop_form_gated_by_token(tmp_path):
    client = make_drop_client(tmp_path)
    assert client.get("/owner/drop").status_code == 401
    assert client.get("/owner/drop", params={"t": "wrong"}).status_code == 401
    # Gate passed, but the requester is not registered yet -> 409.
    assert client.get("/owner/drop", params={"t": DROP_TOKEN}).status_code == 409


def test_drop_stores_secret_and_creates_request(tmp_path):
    client = make_drop_client(tmp_path)
    register_requester(client)
    assert client.get("/owner/drop", params={"t": DROP_TOKEN}).status_code == 200
    resp = client.post(
        "/owner/drop",
        data={
            "t": DROP_TOKEN,
            "key_name": "STRIPE_KEY",
            "value": "test-value-42",
            "reason": "demo",
        },
    )
    assert resp.status_code == 200, resp.text
    assert "sk-test-123" not in resp.text  # value never echoed back
    assert "/approve/" in resp.text  # signature-gated approval links shown

    session = client.app.state.db.session()
    try:
        ref = session.query(SecretRef).one()
        assert ref.key_name == "STRIPE_KEY"
        assert b"sk-test-123" not in ref.ciphertext + ref.dek_wrapped
        req = session.query(HandoffRequest).one()
        assert req.state == "pending"
        requester = session.get(Principal, req.requester_id)
        assert requester.name == REQUESTER
    finally:
        session.close()


def test_drop_without_requester_fails(tmp_path):
    client = make_drop_client(tmp_path)
    resp = client.post(
        "/owner/drop",
        data={"t": DROP_TOKEN, "key_name": "X", "value": "test-value-42"},
    )
    assert resp.status_code == 409


def test_drop_wrong_token_rejected(tmp_path):
    client = make_drop_client(tmp_path)
    register_requester(client)
    resp = client.post(
        "/owner/drop", data={"t": "nope", "key_name": "X", "value": "test-value-42"}
    )
    assert resp.status_code == 401
