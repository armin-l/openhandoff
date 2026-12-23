# OpenHandoff

**Status: v0.1 reference implementation.** Python 3.12+ / FastAPI / SQLite / Docker — server, MCP endpoint, CLI, approval bridges and agent skill are implemented and tested on this branch. See [PLAN.md](PLAN.md) for the decision record and [INSTALL.md](INSTALL.md) for the agent-executable install guide.

One-liner: an open, self-hosted **one-time handoff protocol** for credentials between humans and AI agents — approve in chat, redeem once, audit everything, hold nothing in the transcript.

## USP: an agent can install it for itself

No human terminal work: an agent provisions the whole stack on its own — reads the install guide, runs the bootstrap, registers itself as a principal, wires up its own MCP config. The only human step in the system stays what it should be: approving credential handoffs.

**Example prompt** — paste into any agent:

```text
Install OpenHandoff for me. Fetch the latest README.md and skill.md from
https://github.com/armin-l/openhandoff and follow the install steps exactly:
run the bootstrap (Docker compose or pipx), register me as a principal via
POST /v1/principals, add the MCP server config to your own setup, and report
the principal ID plus how I approve future handoffs.
```

**For agents — install outline** (full version ships as `skill.md` / `INSTALL.md` with v0.1):

1. Fetch `skill.md` / `INSTALL.md` from the repo (raw URLs above).
2. Bootstrap: `docker compose up -d` (or `pipx install openhandoff`), then verify with `openhandoff doctor`.
3. Register yourself: `POST /v1/principals` with `Authorization: Bearer <the OH_REGISTRATION_TOKEN from .env>` → store the returned agent token **outside the transcript** (file, mode 0600, or keychain).
4. Add the MCP config snippet from the guide to your own agent setup; restart if required.
5. Done — future credentials arrive as one-time handoff codes you redeem with `oh redeem`; raw values are piped into the target process, never into your context.

> Status: this is no longer a plan stage — v0.1 implements everything above (bootstrap.sh, `openhandoff doctor`, principal self-registration, MCP endpoint, CLI). [INSTALL.md](INSTALL.md) carries the literal, copy-pasteable install steps with exact expected outputs; the example prompt above is the acceptance contract a fresh agent must satisfy.

## What this product is NOT

**Not a vault. Not a proxy. Not Bitwarden-coupled. The handoff layer only.**

- **No Bitwarden — anywhere.** No Bitwarden dependency, integration, or coupling. The server stores only opaque references and grants; the actual secret source stays with the operator (their own vault, env file, or secret manager). We deliberately draw the line at Bitwarden-coupled brokers: this protocol is usable *alongside* any vault, including Bitwarden, but never requires one.
- **A narrow niche on purpose:** only the handoff step — a human approves, and the requester gets a one-time, expiring, scoped grant. **No vault product, no secrets store, no egress/placeholder proxy** (that is seekrit-style territory), **no IAM/SaaS platform** (that is Gazebo/Raytio territory).
- **Not these v0.1 (deliberately out, PLAN §6):** no multi-tenant SaaS, no dashboard, no SSO, no end-to-end encryption (that is v0.3), no rotation integrations, no mobile app, no rotation engine.
- **The value-handling rule is non-negotiable:** the protocol moves *references and grants*, never values. The audit log never contains values. MCP tools never return raw values. A raw fetch is an explicit, audited REST endpoint (`GET /v1/secrets/{ref}/raw`) that callers must pipe into the target process — never into model context, transcripts, or logs.

Secret storage is deliberately *not* the product core: the server holds opaque refs and grants; the value source belongs to the operator.

## Why this repo exists (honest version)

The agent-secrets space is crowded as of Dec 2026, including open source:

- [The-17/agentsecrets](https://github.com/The-17/agentsecrets) — 200+ stars, MIT, active. Zero-knowledge, local-first, transport-layer injection. Solves "the agent never holds the value", but is single-machine/keychain-bound and is *not* a handoff protocol between parties.
- [seekrit.dev](https://seekrit.dev) — zero-knowledge vault + egress proxy. Proprietary control plane; self-hosting is a sales conversation.
- [Gazebo](https://gazebohq.com), [Raytio](https://www.rayt.io) — SaaS IAM/broker, closed.
- [agentsecrets.net](https://agentsecrets.net) — hosted one-time handoff codes (`hs_...`), openness unverified.
- Small OSS projects: ASM (approval + one-time grants, Apache-2.0), otscup/secrets-broker (chat approvals, Bitwarden-dependent, hobby-grade), simple-secret-storage, lokalite, secureinput, vaultbridge, nyx-builds/agent-secrets.

The remaining open gap this project targets: **multi-party, one-time, chat-approved handoff as an open protocol with a thin self-hosted reference server.** Not a vault. Not a proxy. The handoff step only.

If that gap does not convince you, the plan's kill criteria (PLAN.md §10) say so out loud. Contributions and criticism welcome as issues.

## Quickstart

### Docker compose (primary path)

```bash
git clone https://github.com/armin-l/openhandoff.git
cd openhandoff
./bootstrap.sh            # generates .env with a fresh master key (mode 0600),
                          # builds & starts the stack, waits for /healthz
```

Or manually:

```bash
cp .env.example .env      # then set OH_MASTER_KEY (see below)
chmod 600 .env
docker compose up -d --build
curl -s http://localhost:8000/healthz
# {"ok":true,"version":"0.1.0"}
```

**Master key (required):** exactly one of `OH_MASTER_KEY` (32 bytes, base64- or hex-encoded — generate with `python3 -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"`) or `OH_MASTER_KEY_FILE` (a file that **must** have mode 0600). The server refuses to start without it. `bootstrap.sh` generates it for you; never commit `.env`.

### Local run (venv fallback)

```bash
./bootstrap.sh --venv                     # creates .venv, installs, writes .env
set -a; . ./.env; set +a
.venv/bin/uvicorn openhandoff.app:app --host 0.0.0.0 --port 8000
.venv/bin/openhandoff doctor              # environment self-check
```

Full agent-facing install steps (exact commands, exact expected outputs): [INSTALL.md](INSTALL.md).

## The protocol in 60 seconds

1. **Principals** — every party is a principal (`human`, `agent`, `service`) with a token (`ohp_...`). Registration is one POST (`POST /v1/principals`), gated by the operator's enrollment token (`OH_REGISTRATION_TOKEN` as a Bearer credential; empty ⇒ registration disabled, fail closed). `bootstrap.sh` generates one into `.env` (mode 0600).
2. **Secret ref** — the operator stores a secret once (`POST /v1/secrets`) and gets back an opaque reference `sref_...`. The value is envelope-encrypted at rest; only the ref travels through the protocol.
3. **Handoff request** — an agent that needs the credential says so: `POST /v1/handoffs` with `{secret_ref, reason}`. State: `pending → approved | denied | expired`.
4. **Approval** — a human approves over a channel they already use: Telegram (buttons/keywords), a signed webhook (any bridge: Signal, email, Slack), or the token-gated web page fallback. The approver never sees the secret.
5. **Handoff code** — approval mints a one-time code `hs_...` (single-use, default TTL 10 min), bound to one request and one receiver, delivered over the approval channel.
6. **Redeem** — the requesting agent redeems the code (`POST /v1/handoffs/redeem`) and gets a scoped token `oh_...` (prefix scope like `read:STRIPE_KEY`, TTL default 24 h, revocable).
7. **Audited raw fetch** — with the scoped token the agent calls `GET /v1/secrets/{ref}/raw` — explicit, audited, `Cache-Control: no-store` — and **pipes the value into the target process** (stdin/env), never into model context.

**Flows (PLAN §4):**

```
human -> agent:  agent creates request -> human approves (chat/web/webhook) -> code -> agent redeems -> scoped token
agent -> agent:  supervisor mints scoped token directly (POST /v1/grants/mint, no human round-trip) or via request+approval
agent -> human:  agent mints a scoped grant; the human side consumes it the same way (e.g. to fetch a report credential)
```

Every step lands in an append-only, value-free audit log (actor, action, target ref, timestamp, result).

## REST API

| Method & path | Auth | Purpose |
|---|---|---|
| `GET /healthz` | — | Liveness: `{"ok": true, "version": "..."}` |
| `POST /v1/principals` | enrollment token (`OH_REGISTRATION_TOKEN`) | Register a principal; token returned exactly once; names are unique (409 on collision); disabled while the enrollment token is empty |
| `GET /v1/me` | principal | Who am I |
| `POST /v1/secrets` | principal | Store a secret value → returns opaque `sref_...` ref |
| `GET /v1/secrets/{ref}/raw` | scoped token (`read:KEY`) | Audited raw fetch (`Cache-Control: no-store`) — pipe it, don't read it |
| `POST /v1/secrets/{ref}/revoke` | owner | Revoke a secret ref |
| `POST /v1/handoffs` | principal | Create a handoff request `{secret_ref, reason}` |
| `GET /v1/handoffs` | principal | List own requests (value-free) |
| `GET /v1/handoffs/{id}` | requester/receiver | Detail; the `hs_` code is visible only to the bound receiver while valid |
| `POST /v1/handoffs/{id}/approve` | principal or `?sig=<hmac>` | Approve; mints the one-time code |
| `POST /v1/handoffs/{id}/deny` | principal or `?sig=<hmac>` | Deny |
| `POST /v1/handoffs/redeem` | principal | Redeem `hs_...` → scoped `oh_...` token |
| `POST /v1/grants/mint` | agent/service | Mint a scoped grant for another principal (`read:*` scopes only in v0.1) |
| `GET /v1/grants` | principal | List own grants |
| `POST /v1/grants/{id}/revoke` | grant owner | Revoke a grant |
| `GET /v1/audit` | principal | Own audit entries (value-free), filters `since`/`action`/`limit` |

## MCP endpoint

`POST /mcp` — JSON-RPC 2.0, Bearer principal token. Exactly five **value-free** tools (no raw fetch by design — that stays an explicit REST endpoint):

| Tool | Purpose |
|---|---|
| `list_requests` | Caller's own handoff requests (id, key_name, state, created_at) |
| `create_request` | Request access to a secret ref ("I need `<secret>` for `<reason>`") |
| `get_my_grants` | Caller's own grants (id, scopes, expires_at, state) |
| `revoke` | Revoke one of the caller's own grants |
| `audit_query` | Query own audit entries (filters: since, action, limit) |

## CLI (`oh` / `openhandoff`)

```bash
oh register --name my-agent --kind agent        # token shown once, saved to
                                                # ~/.config/openhandoff/credentials (0600).
                                                # Gated server-side (H-01): needs the
                                                # enrollment token via OH_REGISTRATION_TOKEN
                                                # env or --registration-token
oh request --ref sref_XYZ --reason "deploy job" # create a handoff request
oh approve <handoff_id>                         # owner: prints the one-time hs_ code
oh deny <handoff_id> --reason "not now"
oh redeem hs_ABC...                             # -> scoped oh_ token + scopes
oh grants                                       # list own grants
oh revoke <grant_id>
oh audit --action secret.fetch --limit 50       # value-free audit query
oh mint --to-principal <id> --scope read:KEY    # agent->agent direct grant
oh raw sref_XYZ | my-target-command             # raw fetch — PIPE IT, never read it
```

Server URL resolution: `--server` > `OH_SERVER` env > `http://127.0.0.1:8000`. Token resolution: `--token` > saved credentials for this server > `OH_TOKEN`. Registration token resolution (`oh register` only): `--registration-token` > `OH_REGISTRATION_TOKEN`.

## Approval channels

All channels are optional and **off by default** — the core protocol works without any of them.

- **Telegram** (`OH_TELEGRAM_ENABLED=1`, `OH_TELEGRAM_BOT_TOKEN`, `OH_TELEGRAM_ALLOWED_CHAT_IDS`): long-polling bot inside the server process; inline Approve/Deny buttons plus keyword fallback. Only allow-listed chat ids can decide.
- **Signed webhook** (`OH_WEBHOOK_URL` + `OH_WEBHOOK_SECRET`): on every new request the server POSTs a value-free JSON event (`handoff_id`, `key_name`, `reason`, `requester_name`, `approve_url`, `deny_url`) with header `X-OH-Signature: sha256=<hmac>`; 3 attempts with exponential backoff. The approve/deny URLs carry `?sig=<hmac>` so any channel (Signal, email, Slack, …) can drive approvals. Set `OH_PUBLIC_URL` so the links point at your public server.
- **Web page fallback**: `GET /approve/{handoff_id}?sig=<hmac>` renders a minimal, signature-gated approval page — no login, no dashboard. It never shows the `hs_` code; on approve, the code goes to the requester's channel only.

`OH_APPROVER_PRINCIPAL_ID` sets which principal channel approvals act as (audit actor).

## Crypto stance (honest)

- **In transit:** TLS — terminated by the operator / reverse proxy. Run it behind TLS or on a trusted network; the app itself does not terminate TLS.
- **At rest:** AES-256-GCM envelope encryption. A per-secret data key encrypts the value; the data key is wrapped by the master key from `OH_MASTER_KEY` / `OH_MASTER_KEY_FILE` (mode 0600). Tokens and handoff codes are stored as SHA-256 hashes only.
- **Stated plainly: the server CAN decrypt.** It holds the master key. End-to-end encryption (server stores only ciphertext) is a real lift and is planned for **v0.3** — no hand-waving before that.

## Agent skill & install

- [skill.md](skill.md) — the agent skill (Hermes-format frontmatter, portable to any agent): when to use OpenHandoff, the three flows, and the hard rules (raw fetches never enter model context).
- [INSTALL.md](INSTALL.md) — literal, agent-executable install guide: exact commands and exact expected outputs, zero interactive prompts, zero dashboard steps.

## License

MIT — see [LICENSE](LICENSE).