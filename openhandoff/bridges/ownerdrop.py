"""Minimal link-gated owner secret drop page.

Companion to the approval page (``bridges/web.py``): that page is where an
approver *decides* on an existing request; this page is where the owner
*provides* a secret to a pre-configured requester agent — one link, no
CLI, no bearer token to manage.

``GET /owner/drop?t=<token>``   renders the drop form (key name + value).
``POST /owner/drop``            stores the secret envelope-encrypted (same
                                at-rest path as ``POST /v1/secrets``),
                                creates a pending handoff request for the
                                configured requester principal, and renders
                                the signature-gated approve/deny links to
                                the standard approval page.

The ``t`` token is the only gate (bearer of the link, like the approval
sig). The stored value is never echoed back, never logged, and never part
of an audit entry.

Mounted only when ``OH_OWNER_DROP_TOKEN`` is set (see ``app.create_app``).
"""

from __future__ import annotations

import hmac
import secrets as pysecrets
from html import escape

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from sqlalchemy.exc import IntegrityError

from .. import service
from ..audit import AuditLog
from ..bridges import signing
from ..bridges.web import _page
from ..models import Principal, SecretRef
from ..tokens import hash_token, new_secret_ref

router = APIRouter(tags=["owner-drop"])
_audit = AuditLog()

_MAX_VALUE = 65536


class _PrincipalNameCollision(Exception):
    """K-02/M-01: a principal name exists more than once (legacy data).

    The drop flow refuses to act on an ambiguous identity instead of
    crashing (``one_or_none()`` → 500 DoS) or silently picking a side.
    """

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


_FIELD_STYLE = (
    "width:100%;padding:.5rem;border-radius:6px;border:0;"
    "background:#0f172a;color:#e2e8f0;box-sizing:border-box"
)

_LINK_STYLE = (
    "<style>a.btn{text-decoration:none;display:inline-block;margin-right:.6rem}"
    "a.btn button{margin:0}</style>"
)


def _token_ok(request: Request, token: str) -> bool:
    expected = request.app.state.settings.owner_drop_token
    return bool(token) and bool(expected) and hmac.compare_digest(token, expected)


def _invalid_link_page() -> HTMLResponse:
    return HTMLResponse(
        _page(
            "OpenHandoff — invalid link",
            "<h1>⛔ Invalid or missing drop link</h1>"
            "<p class='muted'>This link is missing its token or the token is "
            "not valid.</p>",
        ),
        status_code=401,
    )


def _requester_missing_page(name: str) -> HTMLResponse:
    return HTMLResponse(
        _page(
            "OpenHandoff — requester not registered",
            "<h1>⚠️ Requester not registered</h1>"
            "<p class='muted'>No principal named <code>"
            f"{escape(name)}</code> exists yet. Register the agent principal "
            "first, then reopen this link.</p>",
        ),
        status_code=409,
    )


def _name_collision_page(name: str) -> HTMLResponse:
    """K-02/M-01: ambiguous principal name → refuse instead of guessing."""
    return HTMLResponse(
        _page(
            "OpenHandoff — name collision",
            "<h1>⚠️ Principal name collision</h1>"
            "<p class='muted'>The principal name <code>"
            f"{escape(name)}</code> exists more than once in this database. "
            "The drop flow refuses to act on an ambiguous identity — clean "
            "up the duplicate principal rows first.</p>",
        ),
        status_code=409,
    )


def _lookup_principal(session, name: str) -> Principal | None:
    """Resolve a principal by name; duplicate names are a hard refusal.

    M-01: ``one_or_none()`` on duplicated legacy rows raised
    ``MultipleResultsFound`` (an unhandled 500 — a permanent drop-flow
    DoS). Two rows with the same name now surface as a collision the
    handlers turn into a clean 409.
    """
    rows = session.query(Principal).filter(Principal.name == name).limit(2).all()
    if not rows:
        return None
    if len(rows) > 1:
        raise _PrincipalNameCollision(name)
    return rows[0]


def _find_or_create_owner(session, name: str) -> Principal:
    """Owner identity the drop link acts as; token random, never disclosed."""
    row = _lookup_principal(session, name)
    if row is not None:
        return row
    row = Principal(
        name=name,
        kind="human",
        token_hash=hash_token(pysecrets.token_urlsafe(32)),
    )
    session.add(row)
    try:
        session.commit()
    except IntegrityError:
        # Lost a race against a concurrent drop creating the same owner;
        # the unique constraint on principals.name is the arbiter.
        session.rollback()
        row = _lookup_principal(session, name)
        if row is None:
            raise
    return row


@router.get("/owner/drop", response_class=HTMLResponse)
def drop_form(request: Request, t: str = "") -> HTMLResponse:
    if not _token_ok(request, t):
        return _invalid_link_page()
    settings = request.app.state.settings
    session = request.app.state.db.session()
    try:
        requester = _lookup_principal(session, settings.drop_requester_name)
    except _PrincipalNameCollision as exc:
        session.rollback()
        return _name_collision_page(exc.name)
    finally:
        session.close()
    if requester is None:
        return _requester_missing_page(settings.drop_requester_name)
    body = (
        "<h1>🔐 Provide a secret</h1>"
        "<p class='muted'>The value is stored envelope-encrypted and a handoff "
        "request for <strong>"
        f"{escape(requester.name)}</strong> is created. You will then get an "
        "approve/deny link.</p>"
        "<form method='post' action='/owner/drop'>"
        f"<input type='hidden' name='t' value='{escape(t)}'>"
        "<p><label>Key name<br><input name='key_name' required maxlength='200' "
        f"style='{_FIELD_STYLE}'></label></p>"
        "<p><label>Secret value<br><textarea name='value' required rows='4' "
        f"style='{_FIELD_STYLE}'></textarea></label></p>"
        "<p><label>Reason (optional)<br><input name='reason' maxlength='2000' "
        f"style='{_FIELD_STYLE}'></label></p>"
        "<button class='approve' type='submit'>Store + request handoff</button>"
        "</form>"
    )
    return HTMLResponse(_page("OpenHandoff — secret drop", body))


@router.post("/owner/drop", response_class=HTMLResponse)
async def drop_submit(request: Request) -> HTMLResponse:
    form = await request.form()
    token = str(form.get("t") or "")
    key_name = str(form.get("key_name") or "").strip()
    value = str(form.get("value") or "")
    reason = str(form.get("reason") or "").strip() or "via owner drop link"
    if not _token_ok(request, token):
        return _invalid_link_page()
    if not key_name or "\n" in key_name or len(key_name) > 200:
        return HTMLResponse(
            _page(
                "OpenHandoff — bad input",
                "<h1>⚠️ Bad key name</h1><p class='muted'>1–200 characters, "
                "no newlines.</p>",
            ),
            status_code=400,
        )
    if not value or len(value) > _MAX_VALUE:
        return HTMLResponse(
            _page(
                "OpenHandoff — bad input",
                "<h1>⚠️ Bad value</h1><p class='muted'>Value must be 1–"
                f"{_MAX_VALUE} characters.</p>",
            ),
            status_code=400,
        )
    settings = request.app.state.settings
    if not settings.webhook_secret:
        return HTMLResponse(
            _page(
                "OpenHandoff — not configured",
                "<h1>⚠️ Not configured</h1><p class='muted'>OH_WEBHOOK_SECRET "
                "is not set; approval links cannot be signed.</p>",
            ),
            status_code=500,
        )

    session = request.app.state.db.session()
    try:
        owner = _find_or_create_owner(session, settings.drop_owner_name)
        requester = _lookup_principal(session, settings.drop_requester_name)
        if requester is None:
            return _requester_missing_page(settings.drop_requester_name)
        env = request.app.state.crypto.encrypt_value(value.encode("utf-8"))
        row = SecretRef(
            owner_id=owner.id,
            key_name=key_name,
            ref=new_secret_ref(),
            dek_wrapped=env.dek_wrapped,
            nonce_wrap=env.nonce_wrap,
            ciphertext=env.ciphertext,
            nonce_ct=env.nonce_ct,
        )
        session.add(row)
        session.commit()
        _audit.log(
            session,
            owner.id,
            "secret.store",
            "secret_ref",
            row.id,
            "ok",
            {"key_name": key_name, "ref": row.ref, "via": "owner_drop"},
        )
        info = service.create_request(session, requester, row.ref, reason)
        # Plain values only — the session is closed below.
        result = {
            "key_name": key_name,
            "secret_ref": row.ref,
            "requester_name": requester.name,
            "handoff_id": info["id"],
        }
    except _PrincipalNameCollision as exc:
        # K-02/M-01: ambiguous identity — refuse cleanly (409) instead of
        # the broad-except 500 below.
        session.rollback()
        return _name_collision_page(exc.name)
    except Exception:  # noqa: BLE001 — never leak internals
        session.rollback()
        return HTMLResponse(
            _page(
                "OpenHandoff — error",
                "<h1>⚠️ Something went wrong</h1><p class='muted'>internal "
                "error</p>",
            ),
            status_code=500,
        )
    finally:
        session.close()

    sig_approve = signing.sign_action(
        settings.webhook_secret, result["handoff_id"], "approve"
    )
    sig_deny = signing.sign_action(
        settings.webhook_secret, result["handoff_id"], "deny"
    )
    hid = escape(result["handoff_id"])
    body = (
        _LINK_STYLE
        + "<h1>✅ Secret stored</h1><dl>"
        + f"<dt>Key</dt><dd>{escape(result['key_name'])}</dd>"
        + f"<dt>Secret ref</dt><dd>{escape(result['secret_ref'])}</dd>"
        + f"<dt>Requester</dt><dd>{escape(result['requester_name'])}</dd>"
        + "</dl>"
        + "<p>"
        + f"<a class='btn' href='/approve/{hid}?sig={sig_approve}'>"
        + "<button class='approve' type='button'>✅ Approve handoff</button></a>"
        + f"<a class='btn' href='/approve/{hid}?sig={sig_deny}'>"
        + "<button class='deny' type='button'>❌ Deny</button></a>"
        + "</p>"
        + "<p class='muted'>Approving delivers the one-time code to the "
        "requester's channel — never to this page. The value is not shown "
        "here.</p>"
    )
    return HTMLResponse(_page("OpenHandoff — secret stored", body))
