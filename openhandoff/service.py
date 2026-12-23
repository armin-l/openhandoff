"""Shared service layer for the handoff protocol.

The REST handlers in :mod:`openhandoff.api.handoffs` and the approval
bridges (Telegram, signed-webhook inbound, web approval page) all execute
approvals/denials through the functions here, so every channel gets
identical semantics, auditing and error codes.

Value handling: these functions move references, states and one-time
handoff codes — never secret values.
"""

from __future__ import annotations

import secrets as _secrets
from datetime import timedelta

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from .audit import AuditLog
from .bridges import signing
from .crypto import CryptoEngine, Envelope
from .models import HandoffCode, HandoffRequest, Principal, SecretRef, utcnow
from .tokens import hash_token, new_handoff_code

_audit = AuditLog()

_UNAUTH = {"WWW-Authenticate": "Bearer"}

# Name of the synthetic service principal used as actor for channel
# approvals when no OH_APPROVER_PRINCIPAL_ID is configured. Its bearer
# token is random and never disclosed, so it authenticates nothing — it
# only gives the audit log a stable actor identity.
SYNTHETIC_APPROVER_NAME = "telegram"


def create_request(
    session: Session, principal: Principal, secret_ref: str, reason: str
) -> dict:
    """Create a pending handoff request. Returns value-free metadata.

    Raises HTTPException 404 (unknown ref) / 410 (revoked secret).
    """
    row = (
        session.query(SecretRef).filter(SecretRef.ref == secret_ref).one_or_none()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Unknown secret ref")
    if row.revoked_at is not None:
        raise HTTPException(status_code=410, detail="Secret revoked")

    req = HandoffRequest(
        requester_id=principal.id,
        secret_ref_id=row.id,
        reason=reason,
        state="pending",
    )
    session.add(req)
    session.commit()
    _audit.log(
        session,
        principal.id,
        "handoff.request",
        "handoff_request",
        req.id,
        "ok",
        {"secret_ref": row.ref, "reason": reason},
    )
    return {
        "id": req.id,
        "state": "pending",
        # Value-free metadata the channel bridges need for notifications:
        "key_name": row.key_name,
        "requester_name": principal.name,
        "reason": reason,
        "created_at": req.created_at.isoformat() + "Z" if req.created_at else None,
    }


def approve_request(
    session: Session,
    crypto: CryptoEngine,
    handoff_id: str,
    actor: Principal,
    code_ttl: int,
) -> dict:
    """Approve a pending request and mint its one-time handoff code.

    Returns ``{"code": <hs_...>, "expires_at": ...}`` — the plaintext code
    is delivered once over the approval channel; at rest it stays
    envelope-encrypted. Raises 404/403/409 like the REST layer always did.
    """
    req = session.get(HandoffRequest, handoff_id)
    if req is None:
        raise HTTPException(status_code=404, detail="Unknown handoff request")
    if actor.id == req.requester_id:
        raise HTTPException(
            status_code=403,
            detail="Requester cannot approve their own request",
        )
    if req.state != "pending":
        raise HTTPException(
            status_code=409, detail=f"Request is {req.state}, not pending"
        )
    secret = session.get(SecretRef, req.secret_ref_id)
    if secret is None:
        raise HTTPException(status_code=404, detail="Secret ref missing")

    plain = new_handoff_code()
    env = crypto.encrypt_value(plain.encode("utf-8"))
    code_row = HandoffCode(
        request_id=req.id,
        receiver_id=req.requester_id,
        code_hash=hash_token(plain),
        dek_wrapped=env.dek_wrapped,
        nonce_wrap=env.nonce_wrap,
        ciphertext=env.ciphertext,
        nonce_ct=env.nonce_ct,
        state="valid",
        expires_at=utcnow() + timedelta(seconds=code_ttl),
    )
    req.state = "approved"
    req.decided_at = utcnow()
    req.approver_id = actor.id
    session.add(code_row)
    session.commit()
    _audit.log(
        session,
        actor.id,
        "handoff.approve",
        "handoff_request",
        req.id,
        "ok",
        {"secret_ref": secret.ref, "key_name": secret.key_name},
    )
    expires = code_row.expires_at.isoformat() + "Z"
    return {"code": plain, "expires_at": expires}


def deny_request(
    session: Session, handoff_id: str, actor: Principal, reason: str = ""
) -> dict:
    """Deny a pending request. Raises 404/403/409 like the REST layer."""
    req = session.get(HandoffRequest, handoff_id)
    if req is None:
        raise HTTPException(status_code=404, detail="Unknown handoff request")
    if actor.id == req.requester_id:
        raise HTTPException(
            status_code=403,
            detail="Requester cannot deny their own request",
        )
    if req.state != "pending":
        raise HTTPException(
            status_code=409, detail=f"Request is {req.state}, not pending"
        )
    req.state = "denied"
    req.decided_at = utcnow()
    req.approver_id = actor.id
    session.commit()
    _audit.log(
        session,
        actor.id,
        "handoff.deny",
        "handoff_request",
        req.id,
        "ok",
        {"reason": reason},
    )
    return {"id": req.id, "state": "denied"}


def ensure_channel_approver(session: Session, settings) -> Principal:
    """The principal channel approvals act as.

    ``OH_APPROVER_PRINCIPAL_ID`` wins; otherwise a synthetic service
    principal named ``telegram`` is created once (its token is random and
    never disclosed — it exists purely as an audit identity).
    """
    if settings.approver_principal_id:
        principal = session.get(Principal, settings.approver_principal_id)
        if principal is None:
            raise HTTPException(
                status_code=500,
                detail="OH_APPROVER_PRINCIPAL_ID points to an unknown principal",
            )
        return principal

    principal = (
        session.query(Principal)
        .filter(
            Principal.name == SYNTHETIC_APPROVER_NAME,
            Principal.kind == "service",
        )
        .one_or_none()
    )
    if principal is None:
        principal = Principal(
            name=SYNTHETIC_APPROVER_NAME,
            kind="service",
            # Random, discarded: this principal can never authenticate,
            # it only gives audit entries a stable actor.
            token_hash=hash_token(_secrets.token_urlsafe(32)),
        )
        session.add(principal)
        session.commit()
    return principal


def _require_decision_authority(
    session: Session, settings, handoff_id: str, actor: Principal
) -> None:
    """K-01 AuthZ: only authorized principals may decide a handoff.

    A bearer principal may approve/deny when it is the owner of the
    secret behind the request, the explicitly configured approver
    (``OH_APPROVER_PRINCIPAL_ID``), or the server's own channel-approver
    identity. Identifying is not authorizing: a valid token for an
    unrelated principal is a 403 here. Unknown handoff ids are left to
    approve/deny_request, which answer 404 with the usual shape.
    """
    if settings.approver_principal_id and actor.id == settings.approver_principal_id:
        return
    if actor.name == SYNTHETIC_APPROVER_NAME and actor.kind == "service":
        return  # server-provisioned channel identity (token never disclosed)
    req = session.get(HandoffRequest, handoff_id)
    if req is None:
        return  # 404 comes from approve/deny_request
    secret = session.get(SecretRef, req.secret_ref_id)
    if secret is not None and secret.owner_id == actor.id:
        return
    raise HTTPException(
        status_code=403,
        detail="Not authorized to decide this handoff request",
    )


def resolve_approver(
    request: Request,
    session: Session,
    handoff_id: str,
    action: str,
    sig: str | None,
    principal: Principal | None,
) -> Principal:
    """Resolve who may decide a handoff, for approve/deny endpoints.

    A valid bearer token identifies the actor. Without a bearer token, a
    valid ``?sig=`` (HMAC over ``"<handoff_id>:<action>"`` with the
    configured webhook secret) is accepted as an alternative credential —
    that is the generic signed-webhook promise. Anything else is a 401.

    K-01: identification is not authorization. A bearer principal is
    only allowed to decide when authorized for this specific handoff
    (secret owner, configured approver, or the server's channel-approver
    identity — see :func:`_require_decision_authority`). Channel
    approvals act as the channel-approver principal itself, which is
    authorized by the server's own configuration.
    """
    settings = request.app.state.settings
    if principal is not None:
        _require_decision_authority(session, settings, handoff_id, principal)
        return principal
    if not sig or not settings.webhook_secret or not signing.verify_action(
        settings.webhook_secret, handoff_id, action, sig
    ):
        raise HTTPException(
            status_code=401,
            detail="Missing bearer token or invalid approval signature",
            headers=_UNAUTH,
        )
    return ensure_channel_approver(session, settings)