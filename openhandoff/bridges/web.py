"""Minimal token-gated web approval page (fallback channel).

``GET /approve/{handoff_id}?sig=*** renders the request details
with Approve/Deny forms; both POST to ``/approve/{handoff_id}/confirm``
with the matching action signature. The page is gated by possession of a
valid ``sig`` (the "handoff link" of PLAN §5) — no login, no dashboard.

VALUE-FREE GUARANTEE: the page never shows the ``hs_`` code. On approve
the code is minted for the requester's own channel (the code binds to the
requester as receiver); the approver's browser only learns the outcome.
"""

from __future__ import annotations

from html import escape

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from .. import service
from ..bridges import signing
from ..models import HandoffRequest, Principal, SecretRef

router = APIRouter(tags=["web-approval"])

_STYLE = (
    "body{font-family:system-ui,sans-serif;background:#fff;color:#000;"
    "display:flex;justify-content:center;padding:3rem 1rem}"
    ".card{background:#fff;border:1px solid #ddd;border-radius:8px;padding:2rem;"
    "max-width:32rem;width:100%}h1{font-size:1.3rem;margin-top:0}dl{margin:1rem 0}"
    "dt{color:#666;font-size:.85rem}dd{margin:0 0 .6rem;font-weight:600;"
    "word-break:break-all}button{border:1px solid #000;border-radius:6px;"
    "padding:.7rem 1.4rem;font-size:1rem;cursor:pointer;margin-right:.6rem;"
    "background:#fff;color:#000}"
    ".approve{background:#000;color:#fff}"
    ".deny{background:#fff;color:#000;border-color:#999}"
    ".muted{color:#666;font-size:.85rem}"
)


def _page(title: str, body_html: str) -> str:
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body><div class='card'>{body_html}</div></body></html>"
    )


def _unauthorized_page() -> HTMLResponse:
    return HTMLResponse(
        _page(
            "OpenHandoff — invalid link",
            "<h1>⛔ Invalid or missing approval link</h1>"
            "<p class='muted'>This approval link is missing its signature or "
            "the signature is not valid. Open the link from the approval "
            "message you received.</p>",
        ),
        status_code=401,
    )


def _not_found_page() -> HTMLResponse:
    return HTMLResponse(
        _page(
            "OpenHandoff — unknown request",
            "<h1>🔍 Unknown handoff request</h1>"
            "<p class='muted'>No pending (or any) handoff request with this "
            "id exists.</p>",
        ),
        status_code=404,
    )


def _sig_ok(request: Request, handoff_id: str, action: str, sig: str) -> bool:
    secret = request.app.state.settings.webhook_secret
    return bool(sig) and signing.verify_action(
        secret, handoff_id, action, sig
    )


@router.get("/approve/{handoff_id}", response_class=HTMLResponse)
def approval_page(
    handoff_id: str, request: Request, sig: str = ""
) -> HTMLResponse:
    # Token-gated: at least one valid action signature is required.
    if not (
        _sig_ok(request, handoff_id, "approve", sig)
        or _sig_ok(request, handoff_id, "deny", sig)
    ):
        return _unauthorized_page()

    session = request.app.state.db.session()
    try:
        req = session.get(HandoffRequest, handoff_id)
        if req is None:
            return _not_found_page()
        secret = session.get(SecretRef, req.secret_ref_id)
        requester = session.get(Principal, req.requester_id)
        details = (
            "<h1>🔐 Handoff request</h1><dl>"
            f"<dt>Handoff ID</dt><dd>{escape(handoff_id)}</dd>"
            f"<dt>Requester</dt><dd>{escape(requester.name if requester else '?')}</dd>"
            f"<dt>Key</dt><dd>{escape(secret.key_name if secret else '?')}</dd>"
            f"<dt>Reason</dt><dd>{escape(req.reason or '(none)')}</dd>"
            f"<dt>State</dt><dd>{escape(req.state)}</dd>"
            "</dl>"
        )
        if req.state != "pending":
            return HTMLResponse(
                _page(
                    "OpenHandoff — already decided",
                    details
                    + "<p class='muted'>This request has already been decided; "
                    "no further action is possible.</p>",
                )
            )

        forms = ""
        if _sig_ok(request, handoff_id, "approve", sig):
            forms += (
                f"<form method='post' action='/approve/{handoff_id}/confirm"
                f"?action=approve&sig={escape(sig)}'>"
                "<button class='approve' type='submit'>✅ Approve</button></form>"
            )
        if _sig_ok(request, handoff_id, "deny", sig):
            forms += (
                f"<form method='post' action='/approve/{handoff_id}/confirm"
                f"?action=deny&sig={escape(sig)}' style='display:inline'>"
                "<button class='deny' type='submit'>❌ Deny</button></form>"
            )
        return HTMLResponse(
            _page(
                "OpenHandoff — approval",
                details
                + forms
                + "<p class='muted'>On approve, the one-time code is delivered "
                "to the requester's channel — never to this page.</p>",
            )
        )
    finally:
        session.close()


@router.post("/approve/{handoff_id}/confirm", response_class=HTMLResponse)
def approval_confirm(
    handoff_id: str, request: Request, action: str = "", sig: str = ""
) -> HTMLResponse:
    if action not in ("approve", "deny"):
        return HTMLResponse(
            _page(
                "OpenHandoff — bad action",
                "<h1>⚠️ Unknown action</h1>",
            ),
            status_code=400,
        )
    if not _sig_ok(request, handoff_id, action, sig):
        return _unauthorized_page()

    session = request.app.state.db.session()
    try:
        settings = request.app.state.settings
        try:
            actor = service.ensure_channel_approver(session, settings)
            if action == "approve":
                service.approve_request(
                    session,
                    request.app.state.crypto,
                    handoff_id,
                    actor,
                    settings.code_ttl,
                )
                message = (
                    "<h1>✅ Approved</h1><p>The handoff request was approved. "
                    "The one-time code has been delivered to the requester's "
                    "channel.</p>"
                )
            else:
                service.deny_request(session, handoff_id, actor)
                message = "<h1>❌ Denied</h1><p>The handoff request was denied.</p>"
        except HTTPException as exc:
            return HTMLResponse(
                _page(
                    "OpenHandoff — not decided",
                    f"<h1>⚠️ Not decided</h1><p class='muted'>{escape(str(exc.detail))} "
                    f"(HTTP {exc.status_code})</p>",
                ),
                status_code=exc.status_code,
            )
        except Exception:  # noqa: BLE001 — never leak internals
            return HTMLResponse(
                _page(
                    "OpenHandoff — not decided",
                    "<h1>⚠️ Not decided</h1><p class='muted'>internal error</p>",
                ),
                status_code=500,
            )
        return HTMLResponse(_page("OpenHandoff — done", message))
    finally:
        session.close()