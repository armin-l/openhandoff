"""Generic signed webhook bridge.

Outbound: on every new pending handoff request the server POSTs a
value-free JSON event to ``OH_WEBHOOK_URL`` (when set)::

    {"event": "handoff.request", "handoff_id": ..., "key_name": ...,
     "reason": ..., "requester_name": ..., "approve_url": ..., "deny_url": ...}

with header ``X-OH-Signature: sha256=<hmac_sha256(OH_WEBHOOK_SECRET, body)>``
and 3 attempts with exponential backoff. Failures are logged (and audited
value-free), never raised into the request path.

Inbound: ``approve_url``/``deny_url`` carry ``?sig=<hmac(secret,
"<handoff_id>:<action>")>``. The REST endpoints
``POST /v1/handoffs/{id}/approve|deny`` accept that signature instead of a
bearer token (see :mod:`openhandoff.service`), so ANY channel — Signal,
email, Slack, a pager — can drive approvals by simply fetching the URL.
"""

from __future__ import annotations

import json
import logging
import time
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI

from ..audit import AuditLog
from . import signing

_logger = logging.getLogger("openhandoff.bridges.webhook")

MAX_ATTEMPTS = 3


def make_client() -> httpx.Client:
    """HTTP client factory; tests monkeypatch this to inject MockTransport."""
    return httpx.Client(timeout=10.0)


def build_payload(app: FastAPI, info: dict) -> dict:
    """Build the outbound event payload (value-free, with signed URLs)."""
    settings = app.state.settings
    base = settings.public_url.rstrip("/")
    handoff_id = info["id"]
    payload: dict = {
        "event": "handoff.request",
        "handoff_id": handoff_id,
        "key_name": info.get("key_name"),
        "reason": info.get("reason", ""),
        "requester_name": info.get("requester_name"),
    }
    if settings.webhook_secret:
        payload["approve_url"] = (
            f"{base}/v1/handoffs/{handoff_id}/approve"
            f"?sig={signing.sign_action(settings.webhook_secret, handoff_id, 'approve')}"
        )
        payload["deny_url"] = (
            f"{base}/v1/handoffs/{handoff_id}/deny"
            f"?sig={signing.sign_action(settings.webhook_secret, handoff_id, 'deny')}"
        )
    return payload


def dispatch_request_event(
    app: FastAPI,
    info: dict,
    client: httpx.Client | None = None,
    sleeper=time.sleep,
    attempts: int = MAX_ATTEMPTS,
) -> bool:
    """POST the handoff.request event; return True on first success.

    Retries up to ``attempts`` times with exponential backoff
    (``sleeper`` is injectable for tests). On total failure the error is
    logged and audited value-free (URL host only — never query, never
    secret material).
    """
    settings = app.state.settings
    if not settings.webhook_url:
        return False

    payload = build_payload(app, info)
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if settings.webhook_secret:
        headers["X-OH-Signature"] = signing.sign_payload(
            settings.webhook_secret, body
        )

    own_client = client is None
    client = client or make_client()
    last_error = "unknown"
    try:
        for attempt in range(attempts):
            try:
                resp = client.post(settings.webhook_url, content=body, headers=headers)
                if resp.status_code < 300:
                    return True
                last_error = f"HTTP {resp.status_code}"
            except Exception as exc:  # noqa: BLE001 — network errors are data
                last_error = type(exc).__name__
            if attempt < attempts - 1:
                sleeper(2**attempt)
    finally:
        if own_client:
            client.close()

    _logger.warning("webhook dispatch failed: %s", last_error)
    _audit_failure(app, info, last_error)
    return False


def _audit_failure(app: FastAPI, info: dict, error: str) -> None:
    """Audit the delivery failure value-free (host only, no query/secret)."""
    try:
        host = urlsplit(app.state.settings.webhook_url).hostname or "unknown"
        session = app.state.db.session()
        try:
            AuditLog().log(
                session,
                None,
                "bridge.webhook",
                "handoff_request",
                info.get("id"),
                "error",
                {"url_host": host, "error": error},
            )
        finally:
            session.close()
    except Exception:  # noqa: BLE001 — auditing must never mask the failure
        _logger.exception("could not audit webhook failure")