"""Authentication and authorization dependencies."""

from __future__ import annotations

import fnmatch
from typing import Iterator

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from ..crypto import CryptoEngine
from ..db import Database
from ..models import Grant, Principal, utcnow
from ..tokens import hash_token

bearer_scheme = HTTPBearer(auto_error=False)

_UNAUTH = {"WWW-Authenticate": "Bearer"}


def get_db(request: Request) -> Database:
    return request.app.state.db


def get_crypto(request: Request) -> CryptoEngine:
    return request.app.state.crypto


def session_dep(database: Database = Depends(get_db)) -> Iterator[Session]:
    session = database.session()
    try:
        yield session
    finally:
        session.close()


def principal_dep(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    session: Session = Depends(session_dep),
) -> Principal:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=401, detail="Missing bearer token", headers=_UNAUTH
        )
    principal = (
        session.query(Principal)
        .filter(Principal.token_hash == hash_token(credentials.credentials))
        .one_or_none()
    )
    if principal is None:
        raise HTTPException(
            status_code=401, detail="Unknown principal token", headers=_UNAUTH
        )
    return principal


SessionDep = Depends(session_dep)
PrincipalDep = Depends(principal_dep)


def refresh_grant(session: Session, grant: Grant) -> Grant:
    """Lazy expiry: flip an active grant to expired once past expires_at.

    v0.1 has no cron; state is reconciled on every read.
    """
    if grant.state == "active" and grant.expires_at <= utcnow():
        grant.state = "expired"
        session.commit()
    return grant


def grant_covers_key(grant: Grant, key_name: str) -> bool:
    """True if the grant's scopes allow reading ``key_name``.

    Supports exact scopes (``read:STRIPE_KEY``), prefix wildcards
    (``read:STRIPE_*``) and the global ``read:*``.
    """
    candidate = f"read:{key_name}"
    return any(
        fnmatch.fnmatchcase(candidate, str(scope)) for scope in (grant.scopes or [])
    )


def require_key_access(
    session: Session, principal: Principal, key_name: str
) -> Grant | None:
    """Return the first active grant covering ``key_name``, else None."""
    grants = session.query(Grant).filter(Grant.principal_id == principal.id).all()
    for grant in grants:
        refresh_grant(session, grant)
        if grant.state == "active" and grant_covers_key(grant, key_name):
            return grant
    return None