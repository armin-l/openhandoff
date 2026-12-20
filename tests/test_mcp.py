"""MCP endpoint (/mcp): value-free tools over minimal JSON-RPC 2.0.

Covers the task-card acceptance criteria for U2:
  * tools/list exposes exactly the five required tools — and NO raw-fetch
    tool,
  * a full JSON-RPC flow: create_request -> list_requests -> get_my_grants
    -> revoke -> audit_query,
  * no tool response ever contains a secret value.
"""

from __future__ import annotations

import json

from conftest import auth, register, store_secret

SECRET_VALUE = "***"

EXPECTED_TOOLS = {
    "list_requests",
    "create_request",
    "get_my_grants",
    "revoke",
    "audit_query",
}


def rpc(client, token: str, method: str, params: dict | None = None,
        req_id: int = 1):
    """One JSON-RPC call against /mcp; returns the HTTP response."""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    body: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return client.post("/mcp", json=body, headers=headers)


def tool_result(client, token: str, name: str, arguments: dict | None = None):
    """Call a tool; return (parsed_result, is_error, raw_response_text).

    Successful tools return JSON text; isError results carry a plain
    message — both are handled here.
    """
    params = {"name": name}
    if arguments is not None:
        params["arguments"] = arguments
    resp = rpc(client, token, "tools/call", params)
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    text = result["content"][0]["text"]
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = text  # isError results carry a plain message
    return parsed, result["isError"], resp.text


# ---------------------------------------------------------------------------
# protocol basics
# ---------------------------------------------------------------------------


def test_initialize_requires_auth_and_negotiates_protocol(client):
    resp = rpc(
        client, None, "initialize",
        {"protocolVersion": "2025-06-18", "capabilities": {},
         "clientInfo": {"name": "test", "version": "0"}},
    )
    # No token -> auth is enforced at the transport level (like REST).
    assert resp.status_code == 401

    human = register(client, "alice", "human")
    resp = rpc(
        client, human["token"], "initialize",
        {"protocolVersion": "2025-06-18", "capabilities": {},
         "clientInfo": {"name": "test", "version": "0"}},
    )
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert result["serverInfo"]["name"] == "openhandoff"
    assert "tools" in result["capabilities"]


def test_initialize_falls_back_to_latest_protocol(client):
    human = register(client, "alice", "human")
    resp = rpc(client, human["token"], "initialize", {"protocolVersion": "1999-01-01"})
    assert resp.status_code == 200
    # Unsupported client version -> server answers with its own latest.
    assert resp.json()["result"]["protocolVersion"] == "2025-06-18"


def test_tools_list_exactly_five_value_free_tools(client):
    human = register(client, "alice", "human")
    resp = rpc(client, human["token"], "tools/list")
    assert resp.status_code == 200, resp.text
    tools = resp.json()["result"]["tools"]
    names = {tool["name"] for tool in tools}
    assert names == EXPECTED_TOOLS, f"tool set mismatch: {names}"
    # No raw-fetch capability anywhere: no tool name that could hand out
    # secret values (raw fetch stays an explicit REST endpoint by design).
    for tool in tools:
        lowered = tool["name"].lower()
        assert "raw" not in lowered
        assert "fetch" not in lowered
        schema_fields = json.dumps(tool["inputSchema"]).lower()
        assert "value" not in schema_fields


def test_ping(client):
    human = register(client, "alice", "human")
    resp = rpc(client, human["token"], "ping")
    assert resp.status_code == 200
    assert resp.json()["result"] == {}


def test_auth_required(client):
    resp = rpc(client, None, "tools/list")
    assert resp.status_code == 401
    resp = rpc(client, "ohp_bogus", "tools/list")
    assert resp.status_code == 401


def test_unknown_method_is_protocol_error(client):
    human = register(client, "alice", "human")
    resp = rpc(client, human["token"], "resources/list")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["error"]["code"] == -32601
    assert "resources/list" in payload["error"]["message"]


def test_unknown_tool_is_invalid_params(client):
    human = register(client, "alice", "human")
    resp = rpc(
        client, human["token"], "tools/call",
        {"name": "fetch_raw", "arguments": {"ref": "sref_x"}},
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["error"]["code"] == -32602
    assert "fetch_raw" in payload["error"]["message"]


def test_batching_rejected(client):
    human = register(client, "alice", "human")
    resp = client.post(
        "/mcp",
        content=json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]),
        headers={**auth(human), "Content-Type": "application/json"},
    )
    assert resp.status_code == 200
    assert resp.json()["error"]["code"] == -32600


def test_malformed_json_is_parse_error(client):
    human = register(client, "alice", "human")
    resp = client.post(
        "/mcp", content=b"{not json",
        headers={**auth(human), "Content-Type": "application/json"},
    )
    assert resp.status_code == 200
    assert resp.json()["error"]["code"] == -32700


def test_notification_gets_202_no_body(client):
    human = register(client, "alice", "human")
    resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        headers=auth(human),
    )
    assert resp.status_code == 202
    assert resp.content == b""


# ---------------------------------------------------------------------------
# tool behaviour
# ---------------------------------------------------------------------------


def test_create_request_validation_errors_are_tool_errors(client):
    agent = register(client, "worker", "agent")
    # missing secret_ref -> isError result (not a protocol error)
    result, is_error, _ = tool_result(client, agent["token"], "create_request", {})
    assert is_error is True
    assert "secret_ref" in result

    # unknown ref -> reuses the REST layer's 404 semantics
    result, is_error, _ = tool_result(
        client, agent["token"], "create_request", {"secret_ref": "sref_nope"}
    )
    assert is_error is True
    assert "404" in result


def test_full_flow_is_value_free(client):
    """create_request -> list_requests -> get_my_grants -> revoke -> audit_query."""
    human = register(client, "alice", "human")
    agent = register(client, "worker", "agent")
    ref = store_secret(client, human, "STRIPE_KEY", SECRET_VALUE)
    raws: list[str] = []

    # 1. agent requests access via MCP
    result, is_error, raw = tool_result(
        client, agent["token"], "create_request",
        {"secret_ref": ref, "reason": "nightly deploy"},
    )
    raws.append(raw)
    assert is_error is False
    assert result["state"] == "pending"
    handoff_id = result["id"]

    # 2. list_requests shows it with metadata only (key_name, no value)
    result, is_error, raw = tool_result(client, agent["token"], "list_requests")
    raws.append(raw)
    assert is_error is False
    listed = [r for r in result["requests"] if r["id"] == handoff_id]
    assert len(listed) == 1
    assert listed[0]["key_name"] == "STRIPE_KEY"
    assert listed[0]["state"] == "pending"

    # 3. no grants yet
    result, _, raw = tool_result(client, agent["token"], "get_my_grants")
    raws.append(raw)
    assert result["grants"] == []

    # 4. approve + redeem happen over REST (the approval channel is NOT an
    #    MCP tool by design — codes are delivered out-of-band)
    resp = client.post(f"/v1/handoffs/{handoff_id}/approve", headers=auth(human))
    assert resp.status_code == 200, resp.text
    code = resp.json()["code"]
    resp = client.post(
        "/v1/handoffs/redeem", json={"code": code}, headers=auth(agent)
    )
    assert resp.status_code == 200, resp.text
    grant = resp.json()

    # 5. get_my_grants shows the grant (metadata only)
    result, _, raw = tool_result(client, agent["token"], "get_my_grants")
    raws.append(raw)
    mine = [g for g in result["grants"] if g["id"] == grant["grant_id"]]
    assert len(mine) == 1
    assert mine[0]["scopes"] == ["read:STRIPE_KEY"]
    assert mine[0]["state"] == "active"

    # 6. audit_query returns the caller's own entries
    result, _, raw = tool_result(
        client, agent["token"], "audit_query", {"action": "handoff.redeem"}
    )
    raws.append(raw)
    assert result["count"] >= 1
    assert all(e["actor_id"] == agent["id"] for e in result["events"])

    # 7. revoke via MCP -> grant flips to revoked
    result, is_error, raw = tool_result(
        client, agent["token"], "revoke", {"grant_id": grant["grant_id"]}
    )
    raws.append(raw)
    assert is_error is False
    assert result["ok"] is True
    result, _, raw = tool_result(client, agent["token"], "get_my_grants")
    raws.append(raw)
    mine = [g for g in result["grants"] if g["id"] == grant["grant_id"]]
    assert mine[0]["state"] == "revoked"

    # 8. revoking again -> tool error with the REST 409 semantics
    result, is_error, raw = tool_result(
        client, agent["token"], "revoke", {"grant_id": grant["grant_id"]}
    )
    raws.append(raw)
    assert is_error is True
    assert "409" in result

    # 9. VALUE-FREE GUARANTEE: no secret value in ANY raw tool response
    for raw_text in raws:
        assert SECRET_VALUE not in raw_text


def test_audit_query_scoped_to_caller(client):
    human = register(client, "alice", "human")
    agent = register(client, "worker", "agent")
    ref = store_secret(client, human, "K1", "v1")
    # agent creates a request via MCP
    tool_result(client, agent["token"], "create_request", {"secret_ref": ref})

    # human's audit view must NOT contain the agent's handoff.request
    result, _, _ = tool_result(
        client, human["token"], "audit_query", {"action": "handoff.request"}
    )
    assert result["events"] == []
    # ...but the agent sees its own
    result, _, _ = tool_result(
        client, agent["token"], "audit_query", {"action": "handoff.request"}
    )
    assert result["count"] == 1
    assert result["events"][0]["actor_id"] == agent["id"]


def test_audit_query_validates_filters(client):
    human = register(client, "alice", "human")
    result, is_error, _ = tool_result(
        client, human["token"], "audit_query", {"limit": 5000}
    )
    assert is_error is True
    assert "limit" in result

    result, is_error, _ = tool_result(
        client, human["token"], "audit_query", {"since": "not-a-date"}
    )
    assert is_error is True
    assert "ISO-8601" in result


def test_tool_responses_never_contain_secret_values(client):
    """Belt-and-braces: every string in every tool result stays value-free.

    Key NAMES may appear (metadata); the secret VALUE never does.
    """
    human = register(client, "alice", "human")
    agent = register(client, "worker", "agent")
    ref = store_secret(client, human, "DB_PASSWORD", SECRET_VALUE)

    tool_result(client, agent["token"], "create_request", {"secret_ref": ref})
    resp = client.post(  # a second request via REST, for coverage
        "/v1/handoffs", json={"secret_ref": ref, "reason": "rest path"},
        headers=auth(agent),
    )
    assert resp.status_code == 200

    all_texts: list[str] = []
    for token in (human["token"], agent["token"]):
        calls = [("list_requests", None), ("get_my_grants", None),
                 ("audit_query", {"limit": 1000})]
        for name, arguments in calls:
            params = {"name": name}
            if arguments is not None:
                params["arguments"] = arguments
            resp = rpc(client, token, "tools/call", params)
            assert resp.status_code == 200, resp.text
            assert SECRET_VALUE not in resp.text
            all_texts.append(resp.text)
    # Key names are metadata and may appear somewhere (the agent's
    # list_requests, the owner's audit entries); values never do.
    assert any("DB_PASSWORD" in text for text in all_texts)