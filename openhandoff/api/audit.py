"""Audit export endpoint."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from sqlalchemy.orm import Session

from ..audit import AuditLog
from .auth import PrincipalDep, SessionDep

router = APIRouter(tags=["audit"])
_audit = AuditLog()


@router.get("/audit")
def export_audit(
    since: str | None = None,
    action: str | None = None,
    limit: int = 200,
    principal=PrincipalDep,
    session: Session = SessionDep,
) -> dict:
    if limit < 1 or limit > 1000:
        raise HTTPException(
            status_code=422, detail="limit must be between 1 and 1000"
        )
    since_dt: datetime | None = None
    if since:
        try:
            since_dt = datetime.fromisoformat(since.replace("Z", "+00:00"))
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail="since must be an ISO-8601 timestamp"
            ) from exc
        if since_dt.tzinfo is not None:
            since_dt = since_dt.astimezone(timezone.utc).replace(tzinfo=None)

    # service principals may export the full log; everyone else sees their
    # own actions only. Entries never contain values (enforced in audit.log).
    actor_filter = None if principal.kind == "service" else principal.id
    events = _audit.export(
        session, since=since_dt, action=action, actor_id=actor_filter, limit=limit
    )
    return {"events": events, "count": len(events)}