---
name: openhandoff
description: One-time credential handoff via human approval.
tags: [secrets, handoff, credentials, security, mcp]
---

# OpenHandoff — one-time credential handoff

OpenHandoff is an open, self-hosted protocol for handing a credential from a human to an AI agent: the human approves in chat (Telegram / webhook / web page), the agent redeems a one-time code for a short-lived, scoped token, and the actual secret value is piped into the target process — **never into your context**. It is not a vault: the server holds opaque references and grants; the value source stays with the operator. Setup: see `INSTALL.md` in the repo root (literal commands + expected outputs).

## When to use this

- You need a credential (API key, token, password) that a human possesses.
- You must NOT ask for it in chat, must NOT receive a shared `.env`, and must NOT ask anyone to paste it anywhere.
- The right move: store the secret server-side once, then run the handoff flow below.

**Do not use it for:** secret storage/inventory (that's a vault), proxying egress traffic, or IAM policy. OpenHandoff is the handoff step only — see "What this product is NOT" in README.md.

## Setup (once per agent)

```bash
export SERVER=http://localhost:8000        # your OpenHandoff server
# install the CLI (see INSTALL.md for the full bootstrap):
#   docker mode: docker compose up -d --build
#   venv mode:   ./bootstrap.sh --venv
# register yourself (human/interactive: token printed once — prefer the
# transcript-safe curl path in INSTALL.md Step 4 for agents):
oh register --name my-agent --kind agent
```

`oh register` saves the principal token (`ohp_...`) to `~/.config/openhandoff/credentials` (mode 0600) and prints it once. **Token rule:** principal tokens, handoff codes (`hs_...`) and scoped tokens (`oh_...`) are credentials — keep them in 0600 files or your framework's secret store; never in transcripts, chat, logs, or committed files. Only hashes are stored server-side; a leaked plaintext token is valid until expiry or revocation.

If your agent framework supports MCP, point it at `POST $SERVER/mcp` with `Authorization: Bearer <OH_PRINCIPAL_TOKEN>` (snippets for Claude Code, OpenClaw, Hermes in INSTALL.md Step 5). The MCP tools are all value-free: `create_request`, `list_requests`, `get_my_grants`, `revoke`, `audit_query`. There is deliberately no raw-fetch MCP tool.

## Flow A — human → agent (the main flow)

A human holds the credential. They store it once and give you the opaque ref `sref_...`.

```bash
# 1. Request access (state: pending). A human approves over their channel.
oh request --ref sref_XYZ --reason "deploy job for task T"
# -> {"id":"<handoff-id>","state":"pending"}

# 2. Wait for approval. You receive the one-time code hs_... over the approval
#    channel, or poll (the code field is only visible to you, the bound
#    receiver, while valid):
curl -s -H "Authorization: Bearer $OH_TOKEN" "$SERVER/v1/handoffs/<handoff-id>"
# -> {"id":"...","state":"approved",...,"code":"hs_...","expires_at":"...Z"}

# 3. Redeem the code ONCE for a scoped token (scope: read:KEY, TTL, revocable):
oh redeem hs_ABC...
# -> {"token":"oh_...","scopes":["read:KEY_NAME"],"grant_id":"...","expires_at":"...Z"}
#    Store the token in a 0600 file — not in your context transcript.

# 4. USE THE VALUE BY PIPING, NEVER BY READING. Raw fetch must flow into the
#    target process (stdin or env) — never into model context, chat, or logs:
oh raw sref_XYZ | my-target-command
# or:
curl -s -H "Authorization: Bearer $OH_SCOPED_TOKEN" "$SERVER/v1/secrets/sref_XYZ/raw" | my-target-command
# or inject as env var into a child process without printing:
OH_TOKEN="$OH_SCOPED_TOKEN" my-target-command

# 5. Finished? Revoke the grant.
oh revoke <grant-id>
```

**HARD RULE — repeated on purpose:** the raw value (`GET /v1/secrets/{ref}/raw`) must never enter your model context, your chat output, your logs, or any file you did not deliberately create with mode 0600. Pipe it or inject it. If you catch yourself seeing the value, treat it as compromised and ask the human to revoke and re-issue.

## Flow B — agent → agent (supervisor mints directly)

A supervisor agent/service grants another principal without a human round-trip (only `read:*` scopes exist in v0.1):

```bash
oh mint --to-principal <principal-id> --scope read:KEY_NAME --ttl 3600
# -> {"id":"<grant-id>","token":"oh_...", ...}   token shown once; hand it to the
#    receiver out-of-band (secret store), not through chat
```

Or route it through a request + approval if a human should sign off.

## Flow C — agent → human

You hold a secret a human needs (e.g. a report credential). Mint a scoped grant and deliver the token to the human through a channel they control (their vault, a secret store, an approved webhook) — same piping rule applies on their side: the value goes into their target process, not into a chat.

## Hard rules

1. **Codes are single-use with TTL.** `hs_...` handoff codes: one redemption, ~10 min TTL, bound to one request + one receiver. Redeeming twice returns 409.
2. **Keep scopes minimal.** Request exactly `read:KEY_NAME`, never `read:*` and never a scope you don't need. Set the shortest `--ttl` that works.
3. **Raw fetches never enter your context.** Piping or env injection only. The MCP endpoint cannot leak values by design — keep using it that way.
4. **Revoke grants when done.** `oh revoke <grant-id>`; also `oh`-side: the human can revoke secrets and grants at any time, and revocation is immediate (410 afterwards).
5. **Approvals are human-only.** Never try to approve your own request (403 by design), never try to drive an approval channel you don't own.

## Limits — "not a vault"

The protocol moves **references and grants, never values**. The server can decrypt at rest (master key held by the operator; end-to-end encryption is v0.3), TLS in transit is the operator's responsibility, and there is no vault product here — the operator's own secret source remains the source of truth. Full boundary list: "What this product is NOT" in README.md / PLAN.md.

## Troubleshooting

| HTTP | Meaning | What to do |
|---|---|---|
| 401 | Missing/unknown bearer token | Check `--server`/`OH_SERVER`, re-check credentials file; re-register if the token is lost. |
| 403 | Not allowed | No active `read:` grant for that key; not the bound code receiver; tried to approve own request; tried to revoke someone else's grant. |
| 404 | Unknown id/ref/code | Typo, or wrong server. |
| 409 | Conflict | Code already redeemed, request not pending, or already revoked. |
| 410 | Expired/revoked | Code TTL passed or secret revoked — request again. |
| 422 | Invalid input | Only `read:*` scopes in v0.1; ttl ≥ 0. |

Install problems: `openhandoff doctor` (exit 0 = healthy) prints each check with a fix hint. Full literal install: `INSTALL.md`.