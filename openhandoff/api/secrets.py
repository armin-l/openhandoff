"""Secret storage and scoped raw fetch."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..audit import AuditLog
from ..crypto import CryptoEngine, Envelope
from ..models import SecretRef, utcnow
from ..tokens import new_secret_ref
from .auth import (
    CallerDep,
    PrincipalDep,
    SessionDep,
    caller_can_read,
    get_crypto,
)

router = APIRouter(tags=["secrets"])
_audit = AuditLog()


class SecretIn(BaseModel):
    key_name: str = Field(min_length=1, max_length=200)
    value: str


@router.post("/secrets")
def store_secret(
    body: SecretIn,
    principal=PrincipalDep,
    session: Session = SessionDep,
    crypto: CryptoEngine = Depends(get_crypto),
) -> dict:
    env = crypto.encrypt_value(body.value.encode("utf-8"))
    ref = new_secret_ref()
    row = SecretRef(
        owner_id=principal.id,
        key_name=body.key_name,
        ref=ref,
        dek_wrapped=env.dek_wrapped,
        nonce_wrap=env.nonce_wrap,
        ciphertext=env.ciphertext,
        nonce_ct=env.nonce_ct,
    )
    session.add(row)
    session.commit()
    # Value-free audit: only the reference and key name are recorded.
    _audit.log(
        session,
        principal.id,
        "secret.store",
        "secret_ref",
        row.id,
        "ok",
        {"key_name": body.key_name, "ref": ref},
    )
    return {
        "id": row.id,
        "ref": ref,
        "key_name": row.key_name,
        "created_at": row.created_at.isoformat() + "Z",
    }


@router.get("/secrets/{ref}/raw")
def fetch_raw(
    ref: str,
    caller=CallerDep,
    session: Session = SessionDep,
    crypto: CryptoEngine = Depends(get_crypto),
) -> JSONResponse:
    actor_id = caller.principal_id
    row = (
        session.query(SecretRef).filter(SecretRef.ref == ref).one_or_none()
    )
    if row is None:
        _audit.log(
            session,
            actor_id,
            "secret.fetch",
            "secret_ref",
            ref,
            "denied",
            {"reason": "unknown_ref"},
        )
        raise HTTPException(status_code=404, detail="Unknown secret ref")
    if row.revoked_at is not None:
        _audit.log(
            session,
            actor_id,
            "secret.fetch",
            "secret_ref",
            row.id,
            "denied",
            {"key_name": row.key_name, "reason": "revoked"},
        )
        raise HTTPException(status_code=410, detail="Secret revoked")

    grant = caller_can_read(session, caller, row.key_name)
    if grant is None:
        _audit.log(
            session,
            actor_id,
            "secret.fetch",
            "secret_ref",
            row.id,
            "denied",
            {"key_name": row.key_name, "reason": "no_grant"},
        )
        raise HTTPException(
            status_code=403,
            detail="No active grant with a read scope for this key",
        )

    env = Envelope(
        dek_wrapped=row.dek_wrapped,
        nonce_wrap=row.nonce_wrap,
        ciphertext=row.ciphertext,
        nonce_ct=row.nonce_ct,
    )
    # Tampering raises InvalidTag -> unhandled -> 500. Never leak plaintext.
    plain = crypto.decrypt_value(env)
    try:
        value = plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=500, detail="Stored secret is not valid UTF-8"
        ) from exc

    _audit.log(
        session,
        actor_id,
        "secret.fetch",
        "secret_ref",
        row.id,
        "ok",
        {"key_name": row.key_name, "grant_id": grant.id},
    )
    return JSONResponse(
        content={"ref": row.ref, "key_name": row.key_name, "value": value},
        headers={"Cache-Control": "no-store"},
    )


@router.post("/secrets/{ref}/revoke")
def revoke_secret(
    ref: str,
    principal=PrincipalDep,
    session: Session = SessionDep,
) -> dict:
    row = session.query(SecretRef).filter(SecretRef.ref == ref).one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Unknown secret ref")
    if row.owner_id != principal.id:
        raise HTTPException(
            status_code=403, detail="Only the owner may revoke this secret"
        )
    if row.revoked_at is not None:
        raise HTTPException(status_code=409, detail="Secret already revoked")
    row.revoked_at = utcnow()
    session.commit()
    _audit.log(
        session,
        principal.id,
        "secret.revoke",
        "secret_ref",
        row.id,
        "ok",
        {"key_name": row.key_name, "ref": ref},
    )
    return {"ref": ref, "revoked": True}