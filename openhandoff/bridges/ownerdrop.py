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
import json
import secrets as pysecrets
from html import escape
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from .. import service
from ..audit import AuditLog
from ..bridges import signing
from ..bridges.web import _page
from ..models import Principal, SecretRef
from ..tokens import hash_token, new_secret_ref

router = APIRouter(tags=["owner-drop"])
_audit = AuditLog()

_MAX_VALUE = 65536

_FIELD_STYLE = (
    "width:100%;padding:.5rem;border-radius:6px;border:1px solid #ccc;"
    "background:#fff;color:#000;box-sizing:border-box"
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


def _find_or_create_owner(session, name: str) -> Principal:
    """Owner identity the drop link acts as; token random, never disclosed."""
    row = session.query(Principal).filter(Principal.name == name).one_or_none()
    if row is not None:
        return row
    row = Principal(
        name=name,
        kind="human",
        token_hash=hash_token(pysecrets.token_urlsafe(32)),
    )
    session.add(row)
    session.commit()
    return row


def _lookup_principal(session, name: str) -> Principal | None:
    return session.query(Principal).filter(Principal.name == name).one_or_none()


def _load_client_jwk(settings) -> str | None:
    """Return the client-side RSA public key as a compact JWK JSON string, or
    ``None`` when client-side encryption is not configured. Raises
    ``ValueError`` when it *is* configured but unreadable/invalid, so the page
    fails closed instead of silently falling back to plaintext."""
    path = settings.client_pubkey_jwk_file
    if not path:
        return None
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"OH_CLIENT_PUBKEY_JWK_FILE points to a missing file: {path}")
    try:
        jwk = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"client public key JWK unreadable: {exc}") from exc
    if (
        not isinstance(jwk, dict)
        or jwk.get("kty") != "RSA"
        or "n" not in jwk
        or "e" not in jwk
    ):
        raise ValueError("client public key JWK is not a valid RSA public JWK")
    return json.dumps(jwk, separators=(",", ":"))


def _client_key_error_page(detail: str) -> HTMLResponse:
    return HTMLResponse(
        _page(
            "OpenHandoff — client key misconfigured",
            "<h1>⚠️ Client-Encryption-Key falsch konfiguriert</h1>"
            "<p class='muted'>Diese Drop-Seite ist für clientseitige "
            "Verschlüsselung konfiguriert, aber der Public-Key konnte nicht "
            "geladen werden. Bitte <code>OH_CLIENT_PUBKEY_JWK_FILE</code> "
            "prüfen und die Seite neu laden. Plaintext-Eingabe ist "
            "absichtlich deaktiviert, damit keine unverschlüsselten Secrets "
            "übertragen werden.</p>"
            f"<p class='muted'><code>{escape(detail)}</code></p>",
        ),
        status_code=500,
    )


# Client-side RSA-OAEP encryption (WebCrypto). The public key (JWK) is embedded
# by the server; only the matching private key — which never reaches the
# browser — can decrypt. Tries an explicit SHA-1 hash first (newer WebCrypto /
# Node require it) and falls back to the algorithm default (classic browsers
# use SHA-1), so the same code works across browsers.
_ENC_SCRIPT = """
'use strict';
const JWK = __JWK__;
const secretEl = document.getElementById('secret');
const encBtn = document.getElementById('encBtn');
const submitBtn = document.getElementById('submitBtn');
const statusEl = document.getElementById('status');
let encrypted = false;

function toBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function setStatus(msg, isError) {
  statusEl.textContent = msg;
  statusEl.style.color = isError ? '#000' : '#666';
}

async function importKey() {
  const candidates = [{ name: 'RSA-OAEP', hash: 'SHA-1' }, { name: 'RSA-OAEP' }];
  let lastErr = null;
  for (const alg of candidates) {
    try {
      const k = await crypto.subtle.importKey('jwk', JWK, alg, false, ['encrypt']);
      return { key: k, alg: alg };
    } catch (e) { lastErr = e; }
  }
  throw lastErr || new Error('importKey failed');
}

async function doEncrypt() {
  const plaintext = secretEl.value;
  if (!plaintext) { setStatus('Bitte zuerst ein Secret eingeben.', true); return; }
  if (!window.crypto || !window.crypto.subtle) {
    setStatus('WebCrypto nicht verfügbar — Seite muss über HTTPS (oder localhost) laufen.', true);
    return;
  }
  encBtn.disabled = true;
  setStatus('Verschlüssele…', false);
  try {
    const imported = await importKey();
    const data = new TextEncoder().encode(plaintext);
    const encAlg = imported.alg.hash
      ? { name: 'RSA-OAEP', hash: imported.alg.hash }
      : { name: 'RSA-OAEP' };
    const ct = await crypto.subtle.encrypt(encAlg, imported.key, data);
    secretEl.value = toBase64(new Uint8Array(ct));
    encrypted = true;
    submitBtn.disabled = false;
    encBtn.textContent = '✓ Verschlüsselt';
    setStatus('Verschlüsselt (' + ct.byteLength + ' Bytes Chiffretext). Jetzt speichern.', false);
  } catch (e) {
    setStatus('Verschlüsselung fehlgeschlagen: ' + (e && e.message ? e.message : String(e)), true);
    encBtn.disabled = false;
  }
}

encBtn.addEventListener('click', doEncrypt);
secretEl.addEventListener('input', function () {
  if (encrypted) {
    encrypted = false;
    submitBtn.disabled = true;
    encBtn.textContent = '🔒 Verschlüsseln';
    encBtn.disabled = false;
    setStatus('Text geändert — bitte erneut verschlüsseln.', true);
  }
});
"""


def _encrypted_drop_form(t: str, jwk_json: str, requester) -> HTMLResponse:
    body = (
        "<h1>🔐 Secret übergeben</h1>"
        "<p class='muted'>Das Secret wird <strong>in deinem Browser</strong> "
        "verschlüsselt (RSA-OAEP), bevor es abgeschickt wird — nur "
        "Chiffretext verlässt dieses Gerät. Danach wird ein Handoff-Request "
        "für <strong>"
        f"{escape(requester.name)}</strong> angelegt.</p>"
        "<form method='post' action='/owner/drop' id='dropForm'>"
        f"<input type='hidden' name='t' value='{escape(t)}'>"
        "<p><label>Key name<br><input name='key_name' required maxlength='200' "
        f"style='{_FIELD_STYLE}' placeholder='z.B. API_TOKEN'></label></p>"
        "<p><label>Secret value<br><textarea name='value' id='secret' required "
        "rows='5' "
        f"style='{_FIELD_STYLE}' placeholder='Secret hier eingeben…'></textarea>"
        "</label></p>"
        "<p><label>Reason (optional)<br><input name='reason' maxlength='2000' "
        f"style='{_FIELD_STYLE}'></label></p>"
        "<p>"
        "<button class='approve' type='button' id='encBtn'>🔒 Verschlüsseln</button> "
        "<button class='approve' type='submit' id='submitBtn' disabled>"
        "Speichern + Handoff anfordern</button></p>"
        "<p id='status' class='muted'></p>"
        "</form>"
        "<noscript><p class='muted'>⚠️ Für die clientseitige Verschlüsselung "
        "wird JavaScript benötigt. Bitte JavaScript aktivieren.</p></noscript>"
        "<script>" + _ENC_SCRIPT.replace("__JWK__", jwk_json) + "</script>"
    )
    return HTMLResponse(
        _page("OpenHandoff — secret drop (client-side encryption)", body)
    )


@router.get("/owner/drop", response_class=HTMLResponse)
def drop_form(request: Request, t: str = "") -> HTMLResponse:
    if not _token_ok(request, t):
        return _invalid_link_page()
    settings = request.app.state.settings
    session = request.app.state.db.session()
    try:
        requester = _lookup_principal(session, settings.drop_requester_name)
    finally:
        session.close()
    if requester is None:
        return _requester_missing_page(settings.drop_requester_name)
    # Client-side encryption: when a public JWK is configured, the secret is
    # encrypted in the browser (RSA-OAEP) before submit, so only ciphertext
    # travels. Fails closed (error page) if the key is configured but broken.
    try:
        jwk_json = _load_client_jwk(settings)
    except ValueError as exc:
        return _client_key_error_page(str(exc))
    if jwk_json is not None:
        return _encrypted_drop_form(t, jwk_json, requester)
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
