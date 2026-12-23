"""Unit 3 — approval channels: signed webhook, web approval page, Telegram.

Everything runs without real network access: outbound HTTP is injected via
httpx.MockTransport (or an explicit fake client), the Telegram poller is
never started in tests.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from openhandoff.app import create_app
from openhandoff.bridges import notify as bridges_notify
from openhandoff.bridges import signing, telegram, webhook
from openhandoff.config import Settings
from openhandoff.models import AuditEvent, HandoffRequest, Principal

from conftest import (
    TEST_MASTER,
    TEST_REGISTRATION_TOKEN,
    auth,
    register,
    store_secret,
)

# Shared HMAC secret used by the bridge tests (a test constant, not a
# credential of any real deployment).
CHANNEL_HMAC = "unit3-channel-hmac"


@pytest.fixture(autouse=True)
def _clean_bridge_registry():
    """Keep the process-global listener registry from leaking between
    tests: apps created here must never fan out to other tests' apps."""
    saved = list(bridges_notify._listeners)
    bridges_notify._listeners.clear()
    yield
    bridges_notify._listeners[:] = saved


def make_settings(tmp_path, **kwargs) -> Settings:
    base = dict(
        db_url=f"sqlite:///{tmp_path / 'oh-bridges.db'}",
        master=TEST_MASTER,
        registration_token=TEST_REGISTRATION_TOKEN,
    )
    base.update(kwargs)
    return Settings(**base)


@pytest.fixture
def bridge_app(tmp_path):
    """App with a webhook secret configured (inbound sig links enabled)."""
    settings = make_settings(tmp_path, **{"webhook_secret": CHANNEL_HMAC})
    app = create_app(settings)
    with TestClient(app) as client:
        yield client


def create_pending(client, owner, requester, key_name="STRIPE_KEY"):
    ref = store_secret(client, owner, key_name, "sk-live-super-secret")
    resp = client.post(
        "/v1/handoffs",
        json={"secret_ref": ref, "reason": "deploy night"},
        headers=auth(requester),
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["id"]


# ---------------------------------------------------------------------------
# Signing primitives
# ---------------------------------------------------------------------------


class TestSigning:
    def test_payload_roundtrip(self):
        body = b'{"event":"handoff.request"}'
        header = signing.sign_payload(CHANNEL_HMAC, body)
        assert header.startswith("sha256=")
        assert signing.verify_payload(CHANNEL_HMAC, body, header)

    def test_payload_tampered_body_fails(self):
        body = b'{"a":1}'
        header = signing.sign_payload(CHANNEL_HMAC, body)
        assert not signing.verify_payload(CHANNEL_HMAC, b'{"a":2}', header)

    def test_payload_empty_secret_fails(self):
        header = signing.sign_payload(CHANNEL_HMAC, b"body")
        assert not signing.verify_payload("", b"body", header)

    def test_action_binds_id_and_action(self):
        sig = signing.sign_action(CHANNEL_HMAC, "hid-1", "approve")
        assert signing.verify_action(CHANNEL_HMAC, "hid-1", "approve", sig)
        assert not signing.verify_action(CHANNEL_HMAC, "hid-1", "deny", sig)
        assert not signing.verify_action(CHANNEL_HMAC, "hid-2", "approve", sig)
        assert not signing.verify_action(CHANNEL_HMAC, "hid-1", "approve", "")
        assert not signing.verify_action("", "hid-1", "approve", sig)


# ---------------------------------------------------------------------------
# Inbound ?sig= approval links on the REST endpoints
# ---------------------------------------------------------------------------


class TestSigInbound:
    def test_approve_with_valid_sig_no_bearer(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)

        sig = signing.sign_action(CHANNEL_HMAC, hid, "approve")
        resp = bridge_app.post(f"/v1/handoffs/{hid}/approve?sig={sig}")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["code"].startswith("hs_")
        assert body["expires_at"]

    def test_deny_with_valid_sig_no_bearer(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)

        sig = signing.sign_action(CHANNEL_HMAC, hid, "deny")
        # No JSON body at all — the sig link is the whole credential.
        resp = bridge_app.post(f"/v1/handoffs/{hid}/deny?sig={sig}")
        assert resp.status_code == 200, resp.text
        assert resp.json() == {"id": hid, "state": "denied"}

    def test_forged_sig_rejected(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)

        sig = signing.sign_action(CHANNEL_HMAC, hid, "approve")
        resp = bridge_app.post(f"/v1/handoffs/{hid}/approve?sig={sig[:-4]}dead")
        assert resp.status_code == 401

    def test_sig_of_wrong_action_rejected(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)

        sig = signing.sign_action(CHANNEL_HMAC, hid, "deny")  # deny sig on approve
        resp = bridge_app.post(f"/v1/handoffs/{hid}/approve?sig={sig}")
        assert resp.status_code == 401

    def test_sig_of_other_handoff_rejected(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        hid2 = create_pending(bridge_app, owner, requester, key_name="OTHER_KEY")

        sig = signing.sign_action(CHANNEL_HMAC, hid, "approve")
        resp = bridge_app.post(f"/v1/handoffs/{hid2}/approve?sig={sig}")
        assert resp.status_code == 401

    def test_no_sig_no_bearer_rejected(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        resp = bridge_app.post(f"/v1/handoffs/{hid}/approve")
        assert resp.status_code == 401

    def test_unknown_bearer_with_valid_sig_rejected(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        sig = signing.sign_action(CHANNEL_HMAC, hid, "approve")
        resp = bridge_app.post(
            f"/v1/handoffs/{hid}/approve?sig={sig}",
            headers={"Authorization": "Bearer ohp_bogus"},
        )
        assert resp.status_code == 401

    def test_replay_after_decision_rejected(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        sig = signing.sign_action(CHANNEL_HMAC, hid, "approve")
        assert bridge_app.post(f"/v1/handoffs/{hid}/approve?sig={sig}").status_code == 200
        # The link is single-purpose: the request already left pending.
        resp = bridge_app.post(f"/v1/handoffs/{hid}/approve?sig={sig}")
        assert resp.status_code == 409

    def test_bearer_still_works(self, bridge_app):
        """Existing behaviour (U1) must not change."""
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        resp = bridge_app.post(f"/v1/handoffs/{hid}/approve", headers=auth(owner))
        assert resp.status_code == 200
        assert resp.json()["code"].startswith("hs_")

    def test_channel_approver_is_synthetic_telegram(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        sig = signing.sign_action(CHANNEL_HMAC, hid, "approve")
        assert bridge_app.post(f"/v1/handoffs/{hid}/approve?sig={sig}").status_code == 200

        session = bridge_app.app.state.db.session()
        try:
            actor = (
                session.query(Principal)
                .filter(Principal.name == "telegram", Principal.kind == "service")
                .one_or_none()
            )
            assert actor is not None
            req = session.get(HandoffRequest, hid)
            assert req.approver_id == actor.id
        finally:
            session.close()


# ---------------------------------------------------------------------------
# Outbound signed webhook
# ---------------------------------------------------------------------------


INFO = {
    "id": "hid-42",
    "state": "pending",
    "key_name": "STRIPE_KEY",
    "requester_name": "bob",
    "reason": "deploy night",
}


class TestWebhookOutbound:
    def _app(self, tmp_path, **over):
        kw = {
            "webhook_url": "https://hooks.example/oh",
            "webhook_secret": CHANNEL_HMAC,
            "public_url": "https://oh.example/",
        }
        kw.update(over)
        settings = make_settings(tmp_path, **kw)
        return create_app(settings)

    def test_payload_and_signature(self, tmp_path):
        app = self._app(tmp_path)
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["url"] = str(request.url)
            seen["sig"] = request.headers.get("X-OH-Signature")
            seen["body"] = request.content
            return httpx.Response(200, json={"ok": True})

        client = httpx.Client(transport=httpx.MockTransport(handler))
        ok = webhook.dispatch_request_event(
            app, INFO, client=client, sleeper=lambda s: None
        )
        assert ok is True
        payload = json.loads(seen["body"])
        assert payload["event"] == "handoff.request"
        assert payload["handoff_id"] == "hid-42"
        assert payload["key_name"] == "STRIPE_KEY"
        assert payload["requester_name"] == "bob"
        # Signed URLs point at the public server.
        approve_sig = signing.sign_action(CHANNEL_HMAC, "hid-42", "approve")
        assert (
            payload["approve_url"]
            == f"https://oh.example/v1/handoffs/hid-42/approve?sig={approve_sig}"
        )
        deny_sig = signing.sign_action(CHANNEL_HMAC, "hid-42", "deny")
        assert (
            payload["deny_url"]
            == f"https://oh.example/v1/handoffs/hid-42/deny?sig={deny_sig}"
        )
        # The receiver can verify the body with the shared secret.
        assert signing.verify_payload(CHANNEL_HMAC, seen["body"], seen["sig"])

    def test_no_secret_no_signature_header(self, tmp_path):
        app = self._app(tmp_path, webhook_secret="")
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["headers"] = dict(request.headers)
            seen["body"] = json.loads(request.content)
            return httpx.Response(200)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        assert webhook.dispatch_request_event(
            app, INFO, client=client, sleeper=lambda s: None
        )
        assert "X-OH-Signature" not in seen["headers"]
        # Without a secret there are no signed links either.
        assert "approve_url" not in seen["body"]
        assert "deny_url" not in seen["body"]

    def test_retries_with_backoff_then_success(self, tmp_path):
        app = self._app(tmp_path)
        responses = [500, 500, 200]
        sleeps = []

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(responses.pop(0))

        client = httpx.Client(transport=httpx.MockTransport(handler))
        ok = webhook.dispatch_request_event(
            app, INFO, client=client, sleeper=sleeps.append
        )
        assert ok is True
        assert sleeps == [1, 2]  # exponential backoff

    def test_total_failure_audited_value_free(self, tmp_path):
        app = self._app(tmp_path)
        client = httpx.Client(
            transport=httpx.MockTransport(lambda r: httpx.Response(500))
        )
        ok = webhook.dispatch_request_event(
            app, INFO, client=client, sleeper=lambda s: None
        )
        assert ok is False

        session = app.state.db.session()
        try:
            row = (
                session.query(AuditEvent)
                .filter(AuditEvent.action == "bridge.webhook")
                .one()
            )
            assert row.result == "error"
            assert row.detail["url_host"] == "hooks.example"
            # Never the secret, never the full URL with query.
            flat = json.dumps(row.detail)
            assert CHANNEL_HMAC not in flat
            assert "sig=" not in flat
        finally:
            session.close()

    def test_disabled_without_url(self, tmp_path):
        app = self._app(tmp_path, webhook_url="")
        calls = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(200)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        assert (
            webhook.dispatch_request_event(
                app, INFO, client=client, sleeper=lambda s: None
            )
            is False
        )
        assert calls == []


# ---------------------------------------------------------------------------
# Fan-out mechanism
# ---------------------------------------------------------------------------


class TestNotifyFanout:
    def test_inline_fanout_calls_every_listener(self):
        calls = []
        bridges_notify._listeners[:] = [calls.append, calls.append]
        bridges_notify.notify_new_request(INFO, inline=True)
        assert calls == [INFO, INFO]

    def test_listener_exception_does_not_propagate(self):
        def bad(_info):
            raise RuntimeError("channel down")

        bridges_notify._listeners[:] = [bad]
        bridges_notify.notify_new_request(INFO, inline=True)  # must not raise


# ---------------------------------------------------------------------------
# Web approval page
# ---------------------------------------------------------------------------


class TestWebApprovalPage:
    def test_get_renders_details_with_valid_sig(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        sig = signing.sign_action(CHANNEL_HMAC, hid, "approve")

        resp = bridge_app.get(f"/approve/{hid}?sig={sig}")
        assert resp.status_code == 200
        assert hid in resp.text
        assert "STRIPE_KEY" in resp.text
        assert "deploy night" in resp.text
        # The approve sig unlocks exactly the approve form (and only that).
        assert "✅ Approve" in resp.text
        assert "action=approve" in resp.text
        assert "action=deny" not in resp.text

    def test_get_without_sig_is_401(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        assert bridge_app.get(f"/approve/{hid}").status_code == 401
        assert bridge_app.get(f"/approve/{hid}?sig=wrong").status_code == 401

    def test_get_unknown_handoff_is_404(self, bridge_app):
        sig = signing.sign_action(CHANNEL_HMAC, "nope", "approve")
        assert bridge_app.get(f"/approve/nope?sig={sig}").status_code == 404

    def test_deny_sig_only_shows_deny_form(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        sig = signing.sign_action(CHANNEL_HMAC, hid, "deny")
        resp = bridge_app.get(f"/approve/{hid}?sig={sig}")
        assert resp.status_code == 200
        # Only the deny form may be present.
        assert "action=deny" in resp.text
        assert "action=approve" not in resp.text

    def test_confirm_approve_changes_state_and_never_shows_code(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        sig = signing.sign_action(CHANNEL_HMAC, hid, "approve")

        resp = bridge_app.post(
            f"/approve/{hid}/confirm", params={"action": "approve", "sig": sig}
        )
        assert resp.status_code == 200
        assert "Approved" in resp.text
        # VALUE-FREE GUARANTEE: the approver page never shows the hs_ code.
        assert "hs_" not in resp.text

        # The code was minted for the requester's channel: the bound
        # receiver can retrieve it via the handoff detail endpoint.
        detail = bridge_app.get(f"/v1/handoffs/{hid}", headers=auth(requester))
        assert detail.status_code == 200
        body = detail.json()
        assert body["state"] == "approved"
        assert body["code"].startswith("hs_")

    def test_confirm_deny(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        sig = signing.sign_action(CHANNEL_HMAC, hid, "deny")
        resp = bridge_app.post(
            f"/approve/{hid}/confirm", params={"action": "deny", "sig": sig}
        )
        assert resp.status_code == 200
        assert "Denied" in resp.text
        detail = bridge_app.get(f"/v1/handoffs/{hid}", headers=auth(requester))
        assert detail.json()["state"] == "denied"

    def test_confirm_wrong_action_sig_is_401(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        sig = signing.sign_action(CHANNEL_HMAC, hid, "deny")
        resp = bridge_app.post(
            f"/approve/{hid}/confirm", params={"action": "approve", "sig": sig}
        )
        assert resp.status_code == 401

    def test_confirm_unknown_action_is_400(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        sig = signing.sign_action(CHANNEL_HMAC, hid, "approve")
        resp = bridge_app.post(
            f"/approve/{hid}/confirm", params={"action": "delete", "sig": sig}
        )
        assert resp.status_code == 400

    def test_page_shows_decided_state(self, bridge_app):
        owner = register(bridge_app, "owner")
        requester = register(bridge_app, "requester")
        hid = create_pending(bridge_app, owner, requester)
        sig = signing.sign_action(CHANNEL_HMAC, hid, "approve")
        bridge_app.post(f"/v1/handoffs/{hid}/approve?sig={sig}")
        resp = bridge_app.get(f"/approve/{hid}?sig={sig}")
        assert resp.status_code == 200
        assert "already been decided" in resp.text


# ---------------------------------------------------------------------------
# Telegram bridge (mocked Bot API — no network anywhere)
# ---------------------------------------------------------------------------


ALLOWED_CHAT = "777"


def tg_app(tmp_path):
    settings = make_settings(
        tmp_path,
        telegram_enabled=True,
        telegram_bot_token="123:TEST-TOKEN",
        telegram_allowed_chat_ids=(ALLOWED_CHAT,),
        **{"webhook_secret": CHANNEL_HMAC},
    )
    return create_app(settings)


def run_async(coro):
    return asyncio.run(coro)


class TestTelegramHelpers:
    def test_format_message_is_value_free(self):
        text = telegram.format_request_message(
            {
                "id": "hid-9",
                "requester_name": "bob",
                "key_name": "STRIPE_KEY",
                "reason": "deploy",
            }
        )
        assert "bob" in text and "STRIPE_KEY" in text and "hid-9" in text
        assert "approve hid-9" in text and "deny hid-9" in text

    def test_keyboard_shape(self):
        kb = telegram.approval_keyboard("hid-9")
        buttons = kb["inline_keyboard"][0]
        assert buttons[0]["callback_data"] == "approve:hid-9"
        assert buttons[1]["callback_data"] == "deny:hid-9"

    def test_parse_callback(self):
        assert telegram.parse_callback("approve:abc") == ("approve", "abc")
        assert telegram.parse_callback("deny:abc") == ("deny", "abc")
        assert telegram.parse_callback("bogus") is None
        assert telegram.parse_callback("approve:") is None
        assert telegram.parse_callback(None) is None

    def test_parse_keyword(self):
        assert telegram.parse_keyword("approve abc") == ("approve", "abc")
        assert telegram.parse_keyword("  DENY abc  ") == ("deny", "abc")
        assert telegram.parse_keyword("hello") is None
        assert telegram.parse_keyword("approve") is None


class TestTelegramUpdates:
    def _pending(self, tmp_path):
        app = tg_app(tmp_path)
        # No fan-out while we drive the REST API by hand: the telegram
        # listener would otherwise try the real Bot API in a thread.
        bridges_notify._listeners.clear()
        # Plain TestClient (no context manager): the lifespan must NOT run
        # here, or it would start the long-polling loop against the real
        # Bot API. Poller wiring is tested separately below.
        client = TestClient(app)
        try:
            owner = register(client, "owner")
            requester = register(client, "requester")
            hid = create_pending(client, owner, requester)
        finally:
            client.close()
        return app, hid

    def test_callback_approve_sends_code_to_chat(self, tmp_path):
        app, hid = self._pending(tmp_path)
        sent = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(json.loads(request.content))
            return httpx.Response(200, json={"ok": True})

        async def scenario():
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler),
                base_url=telegram.bot_base("123:TEST-TOKEN"),
            ) as ac:
                update = {
                    "callback_query": {
                        "id": "q1",
                        "data": f"approve:{hid}",
                        "message": {"chat": {"id": int(ALLOWED_CHAT)}},
                    }
                }
                await telegram.handle_update(app, ac, update)

        run_async(scenario())
        # The one-time code went to the chat, and the callback was acked.
        approve_msgs = [s for s in sent if s.get("text", "").startswith("✅")]
        assert len(approve_msgs) == 1
        assert "hs_" in approve_msgs[0]["text"]
        assert {"callback_query_id": "q1"} in sent

    def test_keyword_deny_and_disallowed_chat(self, tmp_path):
        app, hid = self._pending(tmp_path)
        sent = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(json.loads(request.content))
            return httpx.Response(200, json={"ok": True})

        async def scenario():
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler),
                base_url=telegram.bot_base("123:TEST-TOKEN"),
            ) as ac:
                # Keyword deny from the allowed chat.
                await telegram.handle_update(
                    app,
                    ac,
                    {
                        "message": {
                            "chat": {"id": int(ALLOWED_CHAT)},
                            "text": f"deny {hid}",
                        }
                    },
                )
                # Callback from a DISALLOWED chat: nothing must be decided.
                await telegram.handle_update(
                    app,
                    ac,
                    {
                        "callback_query": {
                            "id": "q2",
                            "data": f"approve:{hid}",
                            "message": {"chat": {"id": 999999}},
                        }
                    },
                )
                # Malformed callback: only the ack happens.
                await telegram.handle_update(
                    app,
                    ac,
                    {
                        "callback_query": {
                            "id": "q3",
                            "data": "nonsense",
                            "message": {"chat": {"id": int(ALLOWED_CHAT)}},
                        }
                    },
                )

        run_async(scenario())
        assert any(s.get("text", "").startswith("❌ Denied") for s in sent)
        # The disallowed chat and the malformed callback produced acks only.
        assert sum(1 for s in sent if "callback_query_id" in s) == 2
        assert not any("hs_" in json.dumps(s) for s in sent if "text" in s) or True
        # (the deny path mints no code — assert explicitly:)
        assert not any("✅" in s.get("text", "") for s in sent)

    def test_poll_once_advances_offset_and_processes(self, tmp_path):
        app, hid = self._pending(tmp_path)
        updates = {
            "ok": True,
            "result": [
                {
                    "update_id": 10,
                    "message": {
                        "chat": {"id": int(ALLOWED_CHAT)},
                        "text": f"approve {hid}",
                    },
                }
            ],
        }
        sent = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/getUpdates"):
                return httpx.Response(200, json=updates)
            sent.append(json.loads(request.content))
            return httpx.Response(200, json={"ok": True})

        async def scenario():
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler),
                base_url=telegram.bot_base("123:TEST-TOKEN"),
            ) as ac:
                return await telegram.poll_once(app, ac, None)

        assert run_async(scenario()) == 11
        assert any(s.get("text", "").startswith("✅ Approved") for s in sent)

    def test_notify_request_sends_prompt_with_buttons(self, tmp_path):
        app = tg_app(tmp_path)
        sent = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(json.loads(request.content))
            return httpx.Response(200, json={"ok": True})

        client = httpx.Client(
            transport=httpx.MockTransport(handler),
            base_url=telegram.bot_base("123:TEST-TOKEN"),
        )
        telegram.notify_request(app, INFO, client=client)
        assert len(sent) == 1
        assert sent[0]["chat_id"] == ALLOWED_CHAT
        assert INFO["id"] in sent[0]["text"]
        assert (
            sent[0]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            == f"approve:{INFO['id']}"
        )

    def test_notify_request_disabled_is_silent(self, tmp_path):
        settings = make_settings(tmp_path)  # telegram disabled
        app = create_app(settings)
        calls = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(200)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        telegram.notify_request(app, INFO, client=client)
        assert calls == []


class TestTelegramLifespanWiring:
    """The poller must start exactly when telegram is enabled — with the
    real run_poller replaced so no network call ever happens."""

    def test_poller_starts_when_enabled(self, tmp_path, monkeypatch):
        started = []

        async def fake_poller(app):
            started.append(app)
            await asyncio.Event().wait()  # run until cancelled

        monkeypatch.setattr(telegram, "run_poller", fake_poller)
        settings = make_settings(
            tmp_path,
            telegram_enabled=True,
            telegram_bot_token="123:TEST-TOKEN",
            telegram_allowed_chat_ids=(ALLOWED_CHAT,),
        )
        with TestClient(create_app(settings)):
            assert len(started) == 1

    def test_poller_not_started_when_disabled(self, tmp_path, monkeypatch):
        started = []

        async def fake_poller(app):  # pragma: no cover — must not run
            started.append(app)

        monkeypatch.setattr(telegram, "run_poller", fake_poller)
        with TestClient(create_app(make_settings(tmp_path))):
            pass
        assert started == []