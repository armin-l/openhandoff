"""Handoff request / approve / deny / redeem flow."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import AuditLog
from ..crypto import CryptoEngine, Envelope
from ..models import Grant, HandoffCode, HandoffRequest, SecretRef, utcnow
from ..tokens import hash_token, new_handoff_code, new_scoped_token
from .auth import PrincipalDep, SessionDep, get_crypto

router = APIRouter(tags=["handoffs"])
_audit = AuditLog()


class HandoffIn(BaseModel):
    secret_ref: str
    reason: str = Field(default="", max_length=2000)


class DenyIn(BaseModel):
    reason: str = Field(default="", max_length=2000)


class RedeemIn(BaseModel):
    code: str


def _iso(dt) -> str | None:
    return None if dt is None else dt.isoformat() + "Z"


def _latest_code(session: Session, request_id: str) -> HandoffCode | None:
    return (
        session.query(HandoffCode)
        .filter(HandoffCode.request_id == request_id)
        .order_by(HandoffCode.id.desc())
        .first()
    )


def _lazy_expire_code(session: Session, code_row: HandoffCode) -> None:
    if code_row.state == "valid" and code_row.expires_at <= utcnow():
        code_row.state = "expired"
        session.commit()


def _envelope_of(code_row: HandoffCode) -> Envelope:
    return Envelope(
        dek_wrapped=code_row.dek_wrapped,
        nonce_wrap=code_row.nonce_wrap,
        ciphertext=code_row.ciphertext,
        nonce_ct=code_row.nonce_ct,
    )


@router.post("/handoffs")
def create_handoff(
    body: HandoffIn,
    principal=PrincipalDep,
    session: Session = SessionDep,
) -> dict:
    row = (
        session.query(SecretRef)
        .filter(SecretRef.ref == body.secret_ref)
        .one_or_none()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Unknown secret ref")
    if row.revoked_at is not None:
        raise HTTPException(status_code=410, detail="Secret revoked")

    req = HandoffRequest(
        requester_id=principal.id,
        secret_ref_id=row.id,
        reason=body.reason,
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
        {"secret_ref": body.secret_ref, "reason": body.reason},
    )
    return {"id": req.id, "state": "pending"}


@router.get("/handoffs")
def list_handoffs(
    principal=PrincipalDep, session: Session = SessionDep
) -> list[dict]:
    received_ids = select(HandoffCode.request_id).where(
        HandoffCode.receiver_id == principal.id
    )
    rows = (
        session.query(HandoffRequest)
        .filter(
            (HandoffRequest.requester_id == principal.id)
            | (HandoffRequest.id.in_(received_ids))
        )
        .order_by(HandoffRequest.created_at)
        .all()
    )
    # key_name/secret_ref are ADDITIVE metadata fields (U2): the MCP
    # list_requests tool needs to show which key a request is about without
    # ever exposing the secret value. One batched lookup, no N+1 queries.
    ref_ids = {r.secret_ref_id for r in rows}
    secrets_by_id: dict[str, SecretRef] = {}
    if ref_ids:
        for sec in session.query(SecretRef).filter(SecretRef.id.in_(ref_ids)).all():
            secrets_by_id[sec.id] = sec
    return [
        {
            "id": r.id,
            "state": r.state,
            "reason": r.reason,
            "requester_id": r.requester_id,
            "secret_ref": secrets_by_id[r.secret_ref_id].ref
            if r.secret_ref_id in secrets_by_id
            else None,
            "key_name": secrets_by_id[r.secret_ref_id].key_name
            if r.secret_ref_id in secrets_by_id
            else None,
            "created_at": _iso(r.created_at),
            "decided_at": _iso(r.decided_at),
        }
        for r in rows
    ]


@router.get("/handoffs/{handoff_id}")
def handoff_detail(
    handoff_id: str,
    principal=PrincipalDep,
    session: Session = SessionDep,
    crypto: CryptoEngine = Depends(get_crypto),
) -> dict:
    req = session.get(HandoffRequest, handoff_id)
    if req is None:
        raise HTTPException(status_code=404, detail="Unknown handoff request")
    code_row = _latest_code(session, req.id)
    is_requester = principal.id == req.requester_id
    is_receiver = code_row is not None and principal.id == code_row.receiver_id
    if not (is_requester or is_receiver):
        raise HTTPException(
            status_code=403,
            detail="Only the requester or the bound receiver may view this",
        )
    if code_row is not None:
        _lazy_expire_code(session, code_row)

    code_out: str | None = None
    if code_row is not None and is_receiver and code_row.state == "valid":
        code_out = crypto.decrypt_value(_envelope_of(code_row)).decode("utf-8")

    secret = session.get(SecretRef, req.secret_ref_id)
    return {
        "id": req.id,
        "state": req.state,
        "reason": req.reason,
        "requester_id": req.requester_id,
        "approver_id": req.approver_id,
        "secret_ref": secret.ref if secret else None,
        "key_name": secret.key_name if secret else None,
        "created_at": _iso(req.created_at),
        "decided_at": _iso(req.decided_at),
        "code": code_out,
        "expires_at": _iso(code_row.expires_at) if code_row else None,
    }


@router.post("/handoffs/{handoff_id}/approve")
def approve_handoff(
    handoff_id: str,
    request: Request,
    principal=PrincipalDep,
    session: Session = SessionDep,
    crypto: CryptoEngine = Depends(get_crypto),
) -> dict:
    req = session.get(HandoffRequest, handoff_id)
    if req is None:
        raise HTTPException(status_code=404, detail="Unknown handoff request")
    if principal.id == req.requester_id:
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
    ttl = request.app.state.settings.code_ttl
    code_row = HandoffCode(
        request_id=req.id,
        receiver_id=req.requester_id,
        code_hash=hash_token(plain),
        dek_wrapped=env.dek_wrapped,
        nonce_wrap=env.nonce_wrap,
        ciphertext=env.ciphertext,
        nonce_ct=env.nonce_ct,
        state="valid",
        expires_at=utcnow() + timedelta(seconds=ttl),
    )
    req.state = "approved"
    req.decided_at = utcnow()
    req.approver_id = principal.id
    session.add(code_row)
    session.commit()
    _audit.log(
        session,
        principal.id,
        "handoff.approve",
        "handoff_request",
        req.id,
        "ok",
        {"secret_ref": secret.ref, "key_name": secret.key_name},
    )
    # The plaintext code is returned once, for delivery over the approval
    # channel; at rest it is envelope-encrypted.
    return {"code": plain, "expires_at": _iso(code_row.expires_at)}


@router.post("/handoffs/{handoff_id}/deny")
def deny_handoff(
    handoff_id: str,
    body: DenyIn,
    principal=PrincipalDep,
    session: Session = SessionDep,
) -> dict:
    req = session.get(HandoffRequest, handoff_id)
    if req is None:
        raise HTTPException(status_code=404, detail="Unknown handoff request")
    if principal.id == req.requester_id:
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
    req.approver_id = principal.id
    session.commit()
    _audit.log(
        session,
        principal.id,
        "handoff.deny",
        "handoff_request",
        req.id,
        "ok",
        {"reason": body.reason},
    )
    return {"id": req.id, "state": "denied"}


@router.post("/handoffs/redeem")
def redeem_handoff(
    body: RedeemIn,
    request: Request,
    principal=PrincipalDep,
    session: Session = SessionDep,
) -> dict:
    code_row = (
        session.query(HandoffCode)
        .filter(HandoffCode.code_hash == hash_token(body.code))
        .one_or_none()
    )
    if code_row is None:
        _audit.log(
            session,
            principal.id,
            "handoff.redeem",
            "handoff_code",
            None,
            "denied",
            {"reason": "unknown_code"},
        )
        raise HTTPException(status_code=404, detail="Unknown handoff code")
    if principal.id != code_row.receiver_id:
        _audit.log(
            session,
            principal.id,
            "handoff.redeem",
            "handoff_code",
            code_row.id,
            "denied",
            {"reason": "not_receiver"},
        )
        raise HTTPException(
            status_code=403, detail="Caller is not the bound receiver"
        )

    _lazy_expire_code(session, code_row)
    if code_row.state in ("expired", "revoked"):
        raise HTTPException(status_code=410, detail="Handoff code no longer valid")
    if code_row.state == "redeemed":
        raise HTTPException(
            status_code=409, detail="Handoff code already redeemed"
        )

    req = session.get(HandoffRequest, code_row.request_id)
    secret = session.get(SecretRef, req.secret_ref_id)
    if secret is None:
        raise HTTPException(status_code=404, detail="Secret ref missing")

    ttl = request.app.state.settings.token_ttl
    plain_token = new_scoped_token()
    grant = Grant(
        principal_id=principal.id,
        token_hash=hash_token(plain_token),
        scopes=[f"read:{secret.key_name}"],
        source="handoff",
        source_id=req.id,
        state="active",
        expires_at=utcnow() + timedelta(seconds=ttl),
    )
    code_row.state = "redeemed"
    code_row.redeemed_at = utcnow()
    session.add(grant)
    session.commit()
    _audit.log(
        session,
        principal.id,
        "handoff.redeem",
        "handoff_request",
        req.id,
        "ok",
        {"secret_ref": secret.ref, "key_name": secret.key_name},
    )
    _audit.log(
        session,
        principal.id,
        "grant.mint",
        "grant",
        grant.id,
        "ok",
        {"scopes": list(grant.scopes), "source": "handoff"},
    )
    # The scoped token is returned once; only its hash is stored.
    return {
        "token": plain_token,
        "scopes": list(grant.scopes),
        "grant_id": grant.id,
        "expires_at": _iso(grant.expires_at),
    }