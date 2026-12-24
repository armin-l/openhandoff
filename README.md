# OpenHandoff

Open, self-hosted **one-time handoff protocol** for credentials between humans and AI agents: a human approves in chat, the agent redeems a one-time code for a short-lived scoped token, and the secret value is piped into the target process — never into model context or transcripts.

v0.1 reference implementation: Python 3.12+ / FastAPI / SQLite, Docker or venv. An agent can install it for itself — see the example prompt below, plus [INSTALL.md](INSTALL.md) (literal install steps) and [skill.md](skill.md) (agent skill).

```text
Install OpenHandoff for me. Fetch the latest README.md and skill.md from
https://github.com/armin-l/openhandoff and follow the install steps exactly:
run the bootstrap (Docker compose or pipx), register me as a principal via
POST /v1/principals, add the MCP server config to your own setup, and report
the principal ID plus how I approve future handoffs.
```

## What it is (and isn't)

**The handoff layer only:** a human approves, the requester gets a one-time, expiring, scoped grant. The server stores opaque references and grants — the actual secret source (your vault, env file, secret manager) stays with the operator. No Bitwarden coupling, no vault product, no proxy, no IAM platform. The value-handling rule is non-negotiable: the protocol moves references and grants, never values; the audit log never contains values.

## Quickstart

```bash
git clone https://github.com/armin-l/openhandoff.git
cd openhandoff
./bootstrap.sh            # generates .env (fresh master key, 0600), starts the stack
curl -s http://localhost:8000/healthz
# {"ok":true,"version":"0.1.0"}
```

Venv fallback: `./bootstrap.sh --venv`, then run `.venv/bin/uvicorn openhandoff.app:app --host 0.0.0.0 --port 8000` and check with `.venv/bin/openhandoff doctor`. Full steps with expected outputs: [INSTALL.md](INSTALL.md).

**Master key (required):** exactly one of `OH_MASTER_KEY` (32 bytes, base64 or hex) or `OH_MASTER_KEY_FILE` (mode 0600). The server refuses to start without it; `bootstrap.sh` generates it. Never commit `.env`.

## The protocol in 60 seconds

1. **Principals** — every party (`human`, `agent`, `service`) registers with one POST and gets a token (`ohp_...`); agents can self-register.
2. **Secret ref** — the operator stores a secret once and gets an opaque ref `sref_...`; the value is envelope-encrypted at rest, only the ref travels through the protocol.
3. **Handoff request** — the agent asks: `POST /v1/handoffs` `{secret_ref, reason}`. State: `pending → approved | denied | expired`.
4. **Approval** — a human approves via Telegram, signed webhook, or the signature-gated web page. The approver never sees the secret.
5. **Handoff code** — approval mints a one-time code `hs_...` (single-use, default TTL 10 min) bound to one request and receiver.
6. **Redeem** — the agent redeems the code and gets a scoped token `oh_...` (e.g. `read:STRIPE_KEY`, default TTL 24 h, revocable).
7. **Raw fetch** — `GET /v1/secrets/{ref}/raw` with the scoped token, audited — pipe the value into the target process, never into model context.

Every step lands in an append-only, value-free audit log.

## REST API

| Method & path | Auth | Purpose |
|---|---|---|
| `GET /healthz` | — | Liveness |
| `POST /v1/principals` | — | Register; token returned exactly once |
| `GET /v1/me` | principal | Who am I |
| `POST /v1/secrets` | principal | Store a secret → opaque `sref_...` |
| `GET /v1/secrets/{ref}/raw` | scoped token | Audited raw fetch — pipe it, don't read it |
| `POST /v1/secrets/{ref}/revoke` | owner | Revoke a secret ref |
| `POST /v1/handoffs` | principal | Create request `{secret_ref, reason}` |
| `GET /v1/handoffs` | principal | List own requests |
| `GET /v1/handoffs/{id}` | requester/receiver | Detail; `hs_` code visible only to the bound receiver |
| `POST /v1/handoffs/{id}/approve` | principal or `?sig=<hmac>` | Approve; mints the one-time code |
| `POST /v1/handoffs/{id}/deny` | principal or `?sig=<hmac>` | Deny |
| `POST /v1/handoffs/redeem` | principal | Redeem `hs_...` → scoped `oh_...` |
| `POST /v1/grants/mint` | agent/service | Mint a scoped grant (`read:*` only in v0.1) |
| `GET /v1/grants` / `POST /v1/grants/{id}/revoke` | principal | List / revoke own grants |
| `GET /v1/audit` | principal | Own audit entries (value-free) |

## MCP endpoint

`POST /mcp` — JSON-RPC 2.0, Bearer principal token. Five **value-free** tools: `list_requests`, `create_request`, `get_my_grants`, `revoke`, `audit_query`. Raw fetch stays an explicit REST endpoint by design.

## CLI (`oh`)

```bash
oh register --name my-agent --kind agent    # token shown once, saved 0600
oh request --ref sref_XYZ --reason "deploy job"
oh approve <handoff_id>                     # owner: prints the one-time hs_ code
oh deny <handoff_id> --reason "not now"
oh redeem hs_ABC...                         # -> scoped oh_ token
oh grants / oh revoke <grant_id>
oh audit --action secret.fetch --limit 50
oh mint --to-principal <id> --scope read:KEY
oh raw sref_XYZ | my-target-command         # raw fetch — PIPE IT, never read it
```

Server URL: `--server` > `OH_SERVER` > `http://127.0.0.1:8000`. Token: `--token` > saved credentials > `OH_TOKEN`.

## Approval channels (all optional, off by default)

- **Telegram** (`OH_TELEGRAM_ENABLED=1` + bot token + allowed chat ids): inline Approve/Deny buttons.
- **Signed webhook** (`OH_WEBHOOK_URL` + `OH_WEBHOOK_SECRET`): value-free JSON event per request, `X-OH-Signature` header; approve/deny URLs carry `?sig=<hmac>` so any channel (Signal, email, Slack) can drive approvals. Set `OH_PUBLIC_URL` for public links.
- **Web page fallback**: `GET /approve/{handoff_id}?sig=<hmac>` — signature-gated, no login, never shows the code.

## Crypto stance

- **In transit:** TLS, terminated by your reverse proxy — run behind TLS or on a trusted network.
- **At rest:** AES-256-GCM envelope encryption (per-secret data key wrapped by `OH_MASTER_KEY`); tokens and codes stored as SHA-256 hashes only.
- **Plainly: the server CAN decrypt** — it holds the master key. End-to-end encryption is planned for v0.3.

## More

- [skill.md](skill.md) — agent skill: flows and hard rules.
- [INSTALL.md](INSTALL.md) — agent-executable install guide with exact expected outputs.
- [PLAN.md](PLAN.md) — decision record.

## License

MIT — see [LICENSE](LICENSE).