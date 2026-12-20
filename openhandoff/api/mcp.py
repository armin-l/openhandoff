"""MCP endpoint: value-free tools over minimal JSON-RPC 2.0 (POST /mcp).

DECISION — SDK attempt made, fallback chosen (task t_237190c9, U2):
The official ``mcp`` Python SDK (2.4.0) installs cleanly on Python 3.13 and
offers a stateless Streamable-HTTP mode. Mounting it, however, requires

  * a lifespan-wrapped ``StreamableHTTPSessionManager`` around the FastAPI
    app (run() context must outlive every request),
  * bridging the bearer token through the SDK's request context so each tool
    invocation can authenticate — parallel machinery next to our REST auth,
  * the brand-new 2.x API surface (``FastMCP`` was renamed to ``MCPServer``),

which is disproportionate machinery for five stateless, value-free tools.
We therefore implement the fallback the task card explicitly allows: the
smallest useful subset of JSON-RPC 2.0 over HTTP POST /mcp —

    initialize, ping, tools/list, tools/call (+ notifications/* → 202).

The endpoint is stateless (no Mcp-Session-Id tracking in v0.1). Auth is the
same Bearer principal token as REST (``PrincipalDep`` → HTTP 401 on failure).

VALUE-FREE GUARANTEE: every tool wraps the *same route handler functions*
the REST layer uses (no parallel logic) and projects metadata fields only
(ids, key names, states, timestamps, scopes). No tool returns secret values,
and there is deliberately NO raw-fetch tool — raw fetch stays the explicit,
audited REST endpoint ``GET /v1/secrets/{ref}/raw`` from Unit 1.
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from .. import __version__
from ..models import Principal
from . import audit as audit_api
from . import grants as grants_api
from . import handoffs as handoffs_api
from .auth import PrincipalDep, SessionDep

router = APIRouter()

JSONRPC_VERSION = "2.0"
# Latest MCP protocol revision we negotiate; older client versions are
# echoed back when supported (spec: server answers with the version it uses).
PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = frozenset(
    {"2024-11-05", "2025-03-26", "2025-06-18"}
)

SERVER_INFO = {"name": "openhandoff", "version": __version__}

# JSON-RPC 2.0 standard error codes used by this endpoint.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


def _tool_definitions() -> list[dict]:
    """The five value-free MCP tools (exact set required by the task card).

    Deliberately absent: any tool that returns secret values or performs a
    raw fetch. Raw fetch remains an explicit REST endpoint by design.
    """
    return [
        {
            "name": "list_requests",
            "description": (
                "List the caller's own handoff requests: id, key_name, state, "
                "created_at. Value-free: never returns secret values."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
        {
            "name": "create_request",
            "description": (
                "Create a handoff request for a secret reference ('I need "
                "<secret> for <reason>'). A human owner must approve it; the "
                "approval code is delivered out-of-band. Returns {id, state}."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "secret_ref": {
                        "type": "string",
                        "description": "Opaque secret reference (sref_...)",
                    },
                    "reason": {
                        "type": "string",
                        "description": "Why the secret is needed (max 2000 chars)",
                        "maxLength": 2000,
                    },
                },
                "required": ["secret_ref"],
                "additionalProperties": False,
            },
        },
        {
            "name": "get_my_grants",
            "description": (
                "List the caller's own grants: id, scopes, expires_at, state. "
                "Value-free."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
        {
            "name": "revoke",
            "description": "Revoke one of the caller's own grants by id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "grant_id": {"type": "string", "description": "Grant id"},
                },
                "required": ["grant_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "audit_query",
            "description": (
                "Query the caller's own audit entries (append-only, value-free). "
                "Optional filters: since (ISO-8601), action, limit (1-1000)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "since": {
                        "type": "string",
                        "description": "ISO-8601 timestamp filter",
                    },
                    "action": {"type": "string", "description": "Action filter"},
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Max entries to return (default 200)",
                    },
                },
                "additionalProperties": False,
            },
        },
    ]


# --------------------------------------------------------------------------
# Tool implementations — each one calls the SAME route handler function the
# REST layer uses, then projects metadata-only fields (value-free).
# --------------------------------------------------------------------------


def _tool_list_requests(
    principal: Principal, session: Session, arguments: dict
) -> dict:
    rows = handoffs_api.list_handoffs(principal=principal, session=session)
    return {
        "requests": [
            {
                "id": r["id"],
                "key_name": r.get("key_name"),
                "state": r["state"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
    }


def _tool_create_request(
    principal: Principal, session: Session, arguments: dict
) -> dict:
    secret_ref = arguments.get("secret_ref")
    if not isinstance(secret_ref, str) or not secret_ref:
        raise ValueError("secret_ref is required and must be a string")
    reason = arguments.get("reason", "")
    if not isinstance(reason, str):
        raise ValueError("reason must be a string")
    body = handoffs_api.HandoffIn(secret_ref=secret_ref, reason=reason)
    out = handoffs_api.create_handoff(body=body, principal=principal, session=session)
    return {"id": out["id"], "state": out["state"]}


def _tool_get_my_grants(
    principal: Principal, session: Session, arguments: dict
) -> dict:
    rows = grants_api.list_grants(principal=principal, session=session)
    return {
        "grants": [
            {
                "id": g["id"],
                "scopes": g["scopes"],
                "expires_at": g["expires_at"],
                "state": g["state"],
            }
            for g in rows
        ]
    }


def _tool_revoke(
    principal: Principal, session: Session, arguments: dict
) -> dict:
    grant_id = arguments.get("grant_id")
    if not isinstance(grant_id, str) or not grant_id:
        raise ValueError("grant_id is required and must be a string")
    out = grants_api.revoke_grant(
        grant_id, principal=principal, session=session
    )
    return {"ok": True, "id": out["id"], "state": out["state"]}


def _tool_audit_query(
    principal: Principal, session: Session, arguments: dict
) -> dict:
    since = arguments.get("since")
    action = arguments.get("action")
    limit = arguments.get("limit", 200)
    if since is not None and not isinstance(since, str):
        raise ValueError("since must be an ISO-8601 string")
    if action is not None and not isinstance(action, str):
        raise ValueError("action must be a string")
    if not isinstance(limit, int) or isinstance(limit, bool):
        raise ValueError("limit must be an integer")
    # Own entries only (the tool contract says 'eigene Audit-Entries');
    # the shared query_audit() is the exact function behind REST /v1/audit.
    events = audit_api.query_audit(
        session, since=since, action=action, actor_id=principal.id, limit=limit
    )
    return {"events": events, "count": len(events)}


_TOOL_FUNCS = {
    "list_requests": _tool_list_requests,
    "create_request": _tool_create_request,
    "get_my_grants": _tool_get_my_grants,
    "revoke": _tool_revoke,
    "audit_query": _tool_audit_query,
}


# --------------------------------------------------------------------------
# JSON-RPC plumbing
# --------------------------------------------------------------------------


def _result(request_id: Any, result: Any) -> dict:
    return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str) -> dict:
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _tool_error(message: str) -> dict:
    """MCP tool-execution error: a RESULT with isError, not a protocol error."""
    return {
        "content": [{"type": "text", "text": message}],
        "isError": True,
    }


def _call_tool(
    name: Any,
    arguments: Any,
    principal: Principal,
    session: Session,
) -> dict:
    """Execute one tool; map failures to the MCP isError convention."""
    if not isinstance(name, str) or name not in _TOOL_FUNCS:
        raise _UnknownTool(name)
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ValueError("arguments must be an object")
    try:
        result = _TOOL_FUNCS[name](principal, session, arguments)
    except HTTPException as exc:
        # Reuse the REST layer's own error semantics (404/403/409/410/422).
        return _tool_error(f"HTTP {exc.status_code}: {exc.detail}")
    except ValueError as exc:
        return _tool_error(str(exc))
    except Exception:  # noqa: BLE001 — never leak internals to the caller
        return _tool_error("Internal error")
    return {
        "content": [{"type": "text", "text": json.dumps(result)}],
        "isError": False,
    }


class _UnknownTool(Exception):
    def __init__(self, name: Any) -> None:
        self.name = name
        super().__init__(f"Unknown tool: {name!r}")


@router.post("/mcp", include_in_schema=False)
async def mcp_post(
    request: Request,
    session: Session = SessionDep,
    principal: Principal = PrincipalDep,
):
    """Minimal stateless MCP endpoint (JSON-RPC 2.0 subset).

    Auth: same Bearer principal token as REST — ``PrincipalDep`` answers
    HTTP 401 before any JSON-RPC dispatch happens.
    """
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 — malformed JSON is a parse error
        return _error(None, PARSE_ERROR, "Parse error")

    if not isinstance(body, dict):
        # Batching is not supported in v0.1; anything non-object is invalid.
        return _error(None, INVALID_REQUEST, "Invalid Request: batching is not supported")
    if body.get("jsonrpc") != JSONRPC_VERSION or not isinstance(
        body.get("method"), str
    ):
        return _error(body.get("id"), INVALID_REQUEST, "Invalid Request")

    request_id = body.get("id")
    method = body["method"]
    params = body.get("params") or {}

    # Notifications (e.g. notifications/initialized) get 202, no body.
    if request_id is None and method.startswith("notifications/"):
        return Response(status_code=202)

    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        negotiated = (
            requested
            if requested in SUPPORTED_PROTOCOL_VERSIONS
            else PROTOCOL_VERSION
        )
        return _result(
            request_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            },
        )

    if method == "ping":
        return _result(request_id, {})

    if method == "tools/list":
        return _result(request_id, {"tools": _tool_definitions()})

    if method == "tools/call":
        if not isinstance(params, dict):
            return _error(request_id, INVALID_PARAMS, "params must be an object")
        try:
            result = _call_tool(
                params.get("name"), params.get("arguments"), principal, session
            )
        except _UnknownTool as exc:
            return _error(request_id, INVALID_PARAMS, str(exc))
        return _result(request_id, result)

    return _error(request_id, METHOD_NOT_FOUND, f"Method not found: {method}")