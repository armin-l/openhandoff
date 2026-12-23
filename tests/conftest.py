"""Shared fixtures and helpers for the OpenHandoff test suite."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from openhandoff.app import create_app
from openhandoff.config import Settings

TEST_MASTER = bytes(range(32))
# Test fixture enrollment token — mirrors the server-side registration
# gate (Settings.registration_token / OH_REGISTRATION_TOKEN, H-01 fix).
TEST_REGISTRATION_TOKEN = "test-registration-token"


@pytest.fixture
def make_client(tmp_path):
    """Factory producing fresh app/client instances with isolated state."""
    clients = []

    def _make(
        code_ttl=600,
        token_ttl=86400,
        master=TEST_MASTER,
        registration_token=TEST_REGISTRATION_TOKEN,
    ):
        settings = Settings(
            f"sqlite:///{tmp_path / 'openhandoff-test.db'}",
            master,
            code_ttl,
            token_ttl,
            registration_token=registration_token,
        )
        client = TestClient(create_app(settings))
        clients.append(client)
        return client

    yield _make
    for client in clients:
        client.close()


@pytest.fixture
def client(make_client):
    return make_client()


def register(client, name: str, kind: str = "agent") -> dict:
    """Register a principal and return its body (incl. one-time token).

    Sends the server's registration token (H-01 enrollment gate). Tests
    that need different gate behaviour (wrong token, registration
    disabled) post to /v1/principals directly.
    """
    resp = client.post(
        "/v1/principals",
        json={"name": name, "kind": kind},
        headers={"Authorization": f"Bearer {TEST_REGISTRATION_TOKEN}"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["token"].startswith(("ohp_",))
    return body


def auth(body: dict) -> dict:
    return {"Authorization": f"Bearer {body['token']}"}


def store_secret(client, owner: dict, key_name: str, value: str) -> str:
    resp = client.post(
        "/v1/secrets",
        json={"key_name": key_name, "value": value},
        headers=auth(owner),
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["ref"]


def handoff_to_token(client, owner: dict, requester: dict, key_name: str, value: str) -> dict:
    """Run store -> request -> approve -> redeem; return the redeem body."""
    ref = store_secret(client, owner, key_name, value)
    resp = client.post(
        "/v1/handoffs",
        json={"secret_ref": ref, "reason": "test"},
        headers=auth(requester),
    )
    assert resp.status_code == 200, resp.text
    handoff_id = resp.json()["id"]

    resp = client.post(
        f"/v1/handoffs/{handoff_id}/approve", headers=auth(owner)
    )
    assert resp.status_code == 200, resp.text
    code = resp.json()["code"]

    resp = client.post(
        "/v1/handoffs/redeem", json={"code": code}, headers=auth(requester)
    )
    assert resp.status_code == 200, resp.text
    return resp.json()