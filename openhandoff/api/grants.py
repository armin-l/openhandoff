"""Grant management: direct mint (agent/service), list, revoke."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..audit import AuditLog
from ..models import Grant, Principal, utcnow
from ..tokens import hash_token, new_scoped_token
from .auth import PrincipalDep, SessionDep, refresh_grant

router = APIRouter(tags=["grants"])
_audit = AuditLog()


class MintIn(BaseModel):
    principal_id: str
    scopes: list[str] = Field(min_length=1)
    ttl: int | None = None


def _iso(dt) -> str:
    return dt.isoformat() + "Z"


def _grant_out(grant: Grant) -> dict:
    return {
        "id": grant.id,
        "principal_id": grant.principal_id,
        "scopes": list(grant.scopes),
        "source": grant.source,
        "source_id": grant.source_id,
        "state": grant.state,
        "expires_at": _iso(grant.expires_at),
        "revoked_at": _iso(grant.revoked_at) if grant.revoked_at else None,
        "created_at": _iso(grant.created_at),
    }


@router.post("/grants/mint")
def mint_grant(
    body: MintIn,
    request: Request,
    principal=PrincipalDep,
    session: Session = SessionDep,
) -> dict:
    if principal.kind not in ("agent", "service"):
        raise HTTPException(
            status_code=403,
            detail="Only agent/service principals may mint grants directly",
        )
    target = session.get(Principal, body.principal_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Unknown principal")
    for scope in body.scopes:
        if not scope.startswith("read:"):
            raise HTTPException(
                status_code=422,
                detail="Only read:* scopes are supported in v0.1",
            )
    ttl = body.ttl if body.ttl is not None else request.app.state.settings.token_ttl
    if ttl < 0:
        raise HTTPException(status_code=422, detail="ttl must be >= 0")

    plain = new_scoped_token()
    grant = Grant(
        principal_id=target.id,
        token_hash=hash_token(plain),
        scopes=list(body.scopes),
        source="mint",
        source_id=None,
        state="active",
        expires_at=utcnow() + timedelta(seconds=ttl),
    )
    session.add(grant)
    session.commit()
    _audit.log(
        session,
        principal.id,
        "grant.mint",
        "grant",
        grant.id,
        "ok",
        {"principal_id": target.id, "scopes": list(body.scopes), "source": "mint"},
    )
    return {"id": grant.id, "token": plain, **_grant_out(grant)}


@router.get("/grants")
def list_grants(
    principal=PrincipalDep, session: Session = SessionDep
) -> list[dict]:
    grants = (
        session.query(Grant)
        .filter(Grant.principal_id == principal.id)
        .order_by(Grant.created_at)
        .all()
    )
    out = []
    for grant in grants:
        refresh_grant(session, grant)
        out.append(_grant_out(grant))
    return out


@router.post("/grants/{grant_id}/revoke")
def revoke_grant(
    grant_id: str,
    principal=PrincipalDep,
    session: Session = SessionDep,
) -> dict:
    grant = session.get(Grant, grant_id)
    if grant is None:
        raise HTTPException(status_code=404, detail="Unknown grant")
    if grant.principal_id != principal.id:
        raise HTTPException(
            status_code=403, detail="Only the grant owner may revoke it"
        )
    if grant.state == "revoked":
        raise HTTPException(status_code=409, detail="Grant already revoked")
    grant.state = "revoked"
    grant.revoked_at = utcnow()
    session.commit()
    _audit.log(
        session,
        principal.id,
        "grant.revoke",
        "grant",
        grant.id,
        "ok",
        {"scopes": list(grant.scopes)},
    )
    return {"id": grant.id, "state": "revoked"}