"""Principal registration and identity endpoints.

Registration is operator-gated (security audit H-01/K-02): the server
only mints principal identities when the caller presents the server's
enrollment token (``OH_REGISTRATION_TOKEN``). With no token configured
the endpoint is disabled entirely — fail closed. Names are unique, so a
squatted name can never hand out a second identity (K-02/M-01).
"""

from __future__ import annotations

import hmac
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..audit import AuditLog
from ..models import Principal
from ..service import SYNTHETIC_APPROVER_NAME
from ..tokens import hash_token, new_principal_token
from .auth import PrincipalDep, SessionDep

router = APIRouter(tags=["principals"])
_audit = AuditLog()

_UNAUTHORIZED_HEADERS = {"WWW-Authenticate": "Bearer"}


class PrincipalIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: Literal["human", "agent", "service"]


class PrincipalOut(BaseModel):
    id: str
    name: str
    kind: str


def _registration_authorized(request: Request, expected: str) -> None:
    """H-01 gate: the caller must present the server enrollment token.

    Raises HTTPException(401) when the Bearer credential is missing or
    does not match (constant-time comparison). Assumes ``expected`` is
    non-empty — callers check the disabled case (403) first.
    """
    header = request.headers.get("authorization", "")
    scheme, _, provided = header.partition(" ")
    if scheme.lower() == "bearer" and provided.strip():
        try:
            if hmac.compare_digest(provided.strip().encode(), expected.encode()):
                return
        except (TypeError, ValueError):
            pass  # non-ASCII or otherwise incomparable — treat as failure
    raise HTTPException(
        status_code=401,
        detail="Registration requires the server registration token",
        headers=_UNAUTHORIZED_HEADERS,
    )


@router.post("/principals")
def register_principal(
    body: PrincipalIn, request: Request, session: Session = SessionDep
) -> dict:
    settings = request.app.state.settings
    # H-01: fail closed — without a configured enrollment token, no
    # identities are minted at all (the audit's identity-factory PoC).
    if not settings.registration_token:
        raise HTTPException(
            status_code=403,
            detail="Registration is disabled on this server "
                   "(set OH_REGISTRATION_TOKEN to enable it)",
        )
    _registration_authorized(request, settings.registration_token)

    # K-02: the synthetic channel-approver name is reserved so nobody can
    # squat it and hijack channel-approval attribution.
    if body.name == SYNTHETIC_APPROVER_NAME:
        raise HTTPException(status_code=409, detail="Name is reserved by the server")

    # K-02/M-01: names are unique — a second identity under an existing
    # name is refused with 409 instead of being handed out silently.
    clash = (
        session.query(Principal)
        .filter(Principal.name == body.name)
        .limit(1)
        .first()
    )
    if clash is not None:
        raise HTTPException(status_code=409, detail="Name already registered")

    plain = new_principal_token()
    principal = Principal(
        name=body.name, kind=body.kind, token_hash=hash_token(plain)
    )
    session.add(principal)
    try:
        session.commit()
    except IntegrityError:
        # Race-safe backstop: the unique constraint on principals.name
        # caught a concurrent registration of the same name.
        session.rollback()
        raise HTTPException(status_code=409, detail="Name already registered")
    _audit.log(
        session,
        principal.id,
        "principal.register",
        "principal",
        principal.id,
        "ok",
        {"kind": body.kind},
    )
    # The plaintext token is returned exactly once and never stored.
    return {
        "id": principal.id,
        "name": principal.name,
        "kind": principal.kind,
        "token": plain,
    }


@router.get("/me")
def get_me(principal: Principal = PrincipalDep) -> dict:
    return {
        "id": principal.id,
        "name": principal.name,
        "kind": principal.kind,
        "created_at": principal.created_at.isoformat() + "Z",
    }