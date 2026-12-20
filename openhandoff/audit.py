"""Append-only audit log.

The protocol moves references and grants, never values. Audit entries must
never contain secret material: ``log()`` raises ValueError if the detail dict
contains a forbidden key (at any nesting level).
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditEvent

FORBIDDEN_DETAIL_KEYS = frozenset(
    {
        "value",
        "values",
        "secret",
        "secrets",
        "password",
        "token",
        "code",
        "plaintext",
    }
)


class AuditValueError(ValueError):
    """Raised when audit detail would carry forbidden secret material."""


def _check_detail(detail: object, path: str = "detail") -> None:
    if isinstance(detail, dict):
        for key, val in detail.items():
            if str(key).lower() in FORBIDDEN_DETAIL_KEYS:
                raise AuditValueError(
                    f"Audit detail must never contain secret material; "
                    f"forbidden key {key!r} at {path}"
                )
            _check_detail(val, f"{path}.{key}")
    elif isinstance(detail, (list, tuple)):
        for idx, item in enumerate(detail):
            _check_detail(item, f"{path}[{idx}]")


class AuditLog:
    """Append-only audit writer/reader. There is no update or delete path."""

    def log(
        self,
        session: Session,
        actor_id: str | None,
        action: str,
        target_type: str,
        target_id: str | None,
        result: str,
        detail: dict | None = None,
    ) -> int:
        detail = detail or {}
        _check_detail(detail)
        event = AuditEvent(
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            result=result,
            detail=detail,
        )
        session.add(event)
        session.commit()
        return event.id

    def export(
        self,
        session: Session,
        since: datetime | None = None,
        action: str | None = None,
        actor_id: str | None = None,
        limit: int = 200,
    ) -> list[dict]:
        stmt = select(AuditEvent).order_by(AuditEvent.id)
        if since is not None:
            stmt = stmt.where(AuditEvent.ts >= since)
        if action:
            stmt = stmt.where(AuditEvent.action == action)
        if actor_id:
            stmt = stmt.where(AuditEvent.actor_id == actor_id)
        stmt = stmt.limit(limit)
        rows = session.execute(stmt).scalars().all()
        return [
            {
                "id": ev.id,
                "ts": ev.ts.isoformat() + "Z",
                "actor_id": ev.actor_id,
                "action": ev.action,
                "target_type": ev.target_type,
                "target_id": ev.target_id,
                "result": ev.result,
                "detail": ev.detail,
            }
            for ev in rows
        ]