"""Audit export endpoint.

The query logic lives in :func:`query_audit` so the REST export and the MCP
``audit_query`` tool (U2) share one implementation — no parallel logic.
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from sqlalchemy.orm import Session

from ..audit import AuditLog
from .auth import PrincipalDep, SessionDep

router = APIRouter(tags=["audit"])
_audit = AuditLog()


def parse_since(since: str | None) -> datetime | None:
    """Parse an ISO-8601 'since' filter into a naive-UTC datetime."""
    if not since:
        return None
    try:
        since_dt = datetime.fromisoformat(since.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("since must be an ISO-8601 timestamp") from exc
    if since_dt.tzinfo is not None:
        since_dt = since_dt.astimezone(timezone.utc).replace(tzinfo=None)
    return since_dt


def query_audit(
    session: Session,
    *,
    since: str | None = None,
    action: str | None = None,
    actor_id: str | None = None,
    limit: int = 200,
) -> list[dict]:
    """Shared audit query (REST export + MCP audit_query tool).

    Raises ``ValueError`` for invalid ``limit``/``since`` input; callers
    map that to their own error protocol (HTTP 422 / JSON-RPC tool error).
    """
    if limit < 1 or limit > 1000:
        raise ValueError("limit must be between 1 and 1000")
    return _audit.export(
        session,
        since=parse_since(since),
        action=action,
        actor_id=actor_id,
        limit=limit,
    )


@router.get("/audit")
def export_audit(
    since: str | None = None,
    action: str | None = None,
    limit: int = 200,
    principal=PrincipalDep,
    session: Session = SessionDep,
) -> dict:
    # service principals may export the full log; everyone else sees their
    # own actions only. Entries never contain values (enforced in audit.log).
    actor_filter = None if principal.kind == "service" else principal.id
    try:
        events = query_audit(
            session, since=since, action=action, actor_id=actor_filter, limit=limit
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"events": events, "count": len(events)}