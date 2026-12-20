"""Principal registration and identity endpoints."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..audit import AuditLog
from ..models import Principal
from ..tokens import hash_token, new_principal_token
from .auth import PrincipalDep, SessionDep

router = APIRouter(tags=["principals"])
_audit = AuditLog()


class PrincipalIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: Literal["human", "agent", "service"]


class PrincipalOut(BaseModel):
    id: str
    name: str
    kind: str


@router.post("/principals")
def register_principal(
    body: PrincipalIn, session: Session = SessionDep
) -> dict:
    plain = new_principal_token()
    principal = Principal(
        name=body.name, kind=body.kind, token_hash=hash_token(plain)
    )
    session.add(principal)
    session.commit()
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