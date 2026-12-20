"""Telegram approval bridge — long-polling bot over the raw Bot API.

DECISION: raw Bot API via httpx, no framework. A long-polling loop only
needs ``getUpdates`` / ``sendMessage`` / ``answerCallbackQuery``; pulling
in python-telegram-bot would add a heavy dependency tree for three calls.

Behaviour (task card U3 / PLAN §5):

* On a new pending handoff request (hook from the service layer, NOT
  DB polling) every allowed chat gets the request details plus inline
  buttons **[✅ Approve] [❌ Deny]** (callback_data ``approve:<id>`` /
  ``deny:<id>``).
* Keyword fallback: ``approve <id>`` / ``deny <id>`` text messages from
  allowed chats do the same thing.
* Decisions run through the shared service layer (same semantics and
  audit as REST). On approve the one-time ``hs_`` code is sent to the
  chat once — the code is single-use with a TTL and is not a credential
  itself, so this is the handoff by design (PLAN §4).
* The bot runs as an asyncio task in the FastAPI lifespan when
  ``OH_TELEGRAM_ENABLED`` is set; nothing starts otherwise.

Actor handling: approvals execute as ``OH_APPROVER_PRINCIPAL_ID`` when
configured, else as the synthetic ``telegram`` service principal (see
:func:`openhandoff.service.ensure_channel_approver`).

VALUE-FREE: only request metadata (requester name, key name, reason,
handoff id) and the minted one-time code travel over the wire — never
secret values.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException

from .. import service
from ..models import Principal  # noqa: F401  (re-exported for convenience)

_logger = logging.getLogger("openhandoff.bridges.telegram")

BOT_API = "https://api.telegram.org"

_CALLBACK_RE = re.compile(r"^(approve|deny):(\S+)$")
_KEYWORD_RE = re.compile(r"^\s*(approve|deny)\s+(\S+)\s*$")


def bot_base(token: str) -> str:
    return f"{BOT_API}/bot{token}"


# --------------------------------------------------------------------------
# Pure helpers (unit-testable without any I/O)
# --------------------------------------------------------------------------


def format_request_message(info: dict) -> str:
    """Approval prompt for a new request — metadata only, never values."""
    return (
        "🔐 OpenHandoff request\n"
        f"Requester: {info.get('requester_name') or '?'}\n"
        f"Key: {info.get('key_name') or '?'}\n"
        f"Reason: {info.get('reason') or '(none)'}\n"
        f"Handoff ID: {info['id']}\n"
        "\nApprove from this chat, or reply with:\n"
        f"approve {info['id']}   |   deny {info['id']}"
    )


def approval_keyboard(handoff_id: str) -> dict:
    """Inline keyboard with the two decision buttons."""
    return {
        "inline_keyboard": [
            [
                {"text": "✅ Approve", "callback_data": f"approve:{handoff_id}"},
                {"text": "❌ Deny", "callback_data": f"deny:{handoff_id}"},
            ]
        ]
    }


def parse_callback(data: str | None) -> tuple[str, str] | None:
    """Parse callback_data ``approve:<id>`` / ``deny:<id>``."""
    match = _CALLBACK_RE.match((data or "").strip())
    return (match.group(1), match.group(2)) if match else None


def parse_keyword(text: str | None) -> tuple[str, str] | None:
    """Parse a keyword decision message ``approve <id>`` / ``deny <id>``."""
    match = _KEYWORD_RE.match((text or "").lower())
    return (match.group(1), match.group(2)) if match else None


def _is_allowed(settings, chat_id: Any) -> bool:
    return str(chat_id) in settings.telegram_allowed_chat_ids


# --------------------------------------------------------------------------
# Decision handling (shared service layer)
# --------------------------------------------------------------------------


def _decide_sync(app: FastAPI, action: str, handoff_id: str) -> str:
    """Run approve/deny through the service layer; return the chat reply.

    Never raises: HTTP-level failures become a user-facing ⚠️ message.
    """
    session = app.state.db.session()
    try:
        settings = app.state.settings
        actor: Principal = service.ensure_channel_approver(session, settings)
        if action == "approve":
            out = service.approve_request(
                session, app.state.crypto, handoff_id, actor, settings.code_ttl
            )
            return (
                f"✅ Approved handoff {handoff_id}.\n"
                f"One-time code (single use): {out['code']}\n"
                f"Expires: {out['expires_at']}"
            )
        service.deny_request(session, handoff_id, actor)
        return f"❌ Denied handoff {handoff_id}."
    except HTTPException as exc:
        return f"⚠️ Handoff {handoff_id}: {exc.detail}"
    except Exception:  # noqa: BLE001 — never leak internals to the chat
        _logger.exception("telegram decision failed")
        return f"⚠️ Handoff {handoff_id}: internal error"
    finally:
        session.close()


async def _decide(
    app: FastAPI, client: httpx.AsyncClient, chat_id: Any, action: str, handoff_id: str
) -> None:
    text = _decide_sync(app, action, handoff_id)
    await send_message(client, chat_id, text)


# --------------------------------------------------------------------------
# Bot API plumbing
# --------------------------------------------------------------------------


async def send_message(
    client: httpx.AsyncClient, chat_id: Any, text: str, reply_markup: dict | None = None
) -> None:
    payload: dict = {"chat_id": str(chat_id), "text": text}
    if reply_markup is not None:
        payload["reply_markup"] = reply_markup
    resp = await client.post("/sendMessage", json=payload)
    resp.raise_for_status()


async def handle_update(app: FastAPI, client: httpx.AsyncClient, update: dict) -> None:
    """Process one Telegram update (callback button or keyword message)."""
    settings = app.state.settings

    callback = update.get("callback_query")
    if callback is not None:
        parsed = parse_callback(callback.get("data"))
        chat_id = (callback.get("message") or {}).get("chat", {}).get("id")
        if parsed and chat_id is not None and _is_allowed(settings, chat_id):
            await _decide(app, client, chat_id, parsed[0], parsed[1])
        # Always acknowledge so the button spinner stops.
        try:
            await client.post(
                "/answerCallbackQuery",
                json={"callback_query_id": callback.get("id", "")},
            )
        except Exception:  # noqa: BLE001 — ack failure is cosmetic
            _logger.debug("answerCallbackQuery failed", exc_info=True)
        return

    message = update.get("message")
    if message is not None:
        chat_id = (message.get("chat") or {}).get("id")
        parsed = parse_keyword(message.get("text"))
        if parsed and chat_id is not None and _is_allowed(settings, chat_id):
            await _decide(app, client, chat_id, parsed[0], parsed[1])


async def poll_once(app: FastAPI, client: httpx.AsyncClient, offset: int | None) -> int | None:
    """One getUpdates round; returns the next offset. Testable unit."""
    params: dict = {"timeout": 25, "allowed_updates": ["message", "callback_query"]}
    if offset is not None:
        params["offset"] = offset
    resp = await client.get("/getUpdates", params=params)
    resp.raise_for_status()
    updates = resp.json().get("result", [])
    next_offset = offset
    for update in updates:
        if isinstance(update, dict) and "update_id" in update:
            next_offset = update["update_id"] + 1
        await handle_update(app, client, update)
    return next_offset


async def run_poller(app: FastAPI) -> None:
    """Long-polling loop; runs as an asyncio task in the app lifespan."""
    settings = app.state.settings
    if not settings.telegram_enabled or not settings.telegram_bot_token:
        return
    client = httpx.AsyncClient(
        base_url=bot_base(settings.telegram_bot_token),
        timeout=httpx.Timeout(35.0, connect=10.0),
    )
    offset: int | None = None
    _logger.info("telegram bridge started (long polling)")
    try:
        while True:
            try:
                offset = await poll_once(app, client, offset)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 — keep polling through outages
                _logger.warning("telegram poll error", exc_info=True)
                await asyncio.sleep(5)
    finally:
        await client.aclose()
        _logger.info("telegram bridge stopped")


# --------------------------------------------------------------------------
# Outbound notification (new request) — sync, runs in a notify thread
# --------------------------------------------------------------------------


def notify_request(app: FastAPI, info: dict, client: httpx.Client | None = None) -> None:
    """Send the approval prompt to every allowed chat. Called from the
    service-layer hook via :mod:`openhandoff.bridges.notify`."""
    settings = app.state.settings
    if not settings.telegram_enabled or not settings.telegram_bot_token:
        return
    if not settings.telegram_allowed_chat_ids:
        _logger.warning("telegram bridge enabled but no allowed chat ids configured")
        return

    text = format_request_message(info)
    markup = approval_keyboard(info["id"])
    own_client = client is None
    client = client or httpx.Client(
        base_url=bot_base(settings.telegram_bot_token), timeout=10.0
    )
    try:
        for chat_id in settings.telegram_allowed_chat_ids:
            try:
                resp = client.post(
                    "/sendMessage",
                    json={
                        "chat_id": chat_id,
                        "text": text,
                        "reply_markup": markup,
                    },
                )
                resp.raise_for_status()
            except Exception:  # noqa: BLE001 — one bad chat must not stop others
                _logger.warning("telegram notify to chat %s failed", chat_id, exc_info=True)
    finally:
        if own_client:
            client.close()