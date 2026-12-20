# OpenHandoff — Plan (v0, 2026-12-20)

> **Status:** decision record + product plan. The v0.1 reference implementation is in progress on branch `feat/v0.1` (see the open PR); README.md, INSTALL.md and skill.md ship with it.
> **One-liner:** an open, self-hosted one-time handoff protocol for credentials between humans and AI agents.

---

## What this product is NOT

**Not a vault. Not a proxy. Not Bitwarden-coupled. The handoff layer only.**

These boundaries are product decisions, stated up front because the agent-secrets space is crowded and this project deliberately stays small:

1. **No Bitwarden — anywhere.** No Bitwarden dependency, integration, or coupling of any kind. The distinction from Bitwarden-coupled brokers (e.g. otscup/secrets-broker) is explicit and intentional: secret storage is deliberately *not* the product core. The server holds only opaque references and grants; the actual value source stays with the operator (their own vault, env file, or secret manager). OpenHandoff works *alongside* any vault — including Bitwarden — but never requires one.
2. **A narrow niche on purpose.** Only the handoff step: a human approves, and the requester receives a one-time, expiring, scoped grant. **No vault product, no secrets-store product, no egress/placeholder proxy** (seekrit-style territory), **no IAM/SaaS platform** (Gazebo/Raytio territory).
3. **Not these v0.1 (deliberately out — see §6):** no multi-tenant SaaS, no dashboard, no SSO, no end-to-end encryption (v0.3), no rotation integrations, no mobile app, no rotation engine.
4. **The value-handling rule is non-negotiable (PLAN §4):** the protocol moves *references and grants*, never values. The audit log never contains values. MCP tools never return raw values. A raw fetch is an explicit, audited REST endpoint whose output must be piped into the target process — never into model context, transcripts, or logs.

---

## 1. Problem

Agents need credentials; humans hold them. The current handoff is broken in one of three ways:

1. **Paste into chat** — the secret enters the model context, the provider, the transcript, every log downstream. Unrecoverable.
2. **Shared `.env` / config files** — the secret sits on disk, readable by any process (including a prompt-injected agent with file tools), never expires, never audited.
3. **Vault handoff** — better, but usually means dashboard logins, long-lived tokens, or a vendor cloud in the trust path.

What is missing is a small, boring, self-hosted primitive: *a human approves a credential request once, over a channel they already use, and the receiving agent gets a single-use, scoped, expiring grant — with an audit trail and no plaintext in any transcript.*

## 2. Market check (verified 2026-12-20 via GitHub API + vendor sites)

The generic "secrets for agents" space is **crowded**. This plan does not pretend otherwise.

### Hosted / commercial

| Product | Approach | Pricing | Open / self-host |
|---|---|---|---|
| seekrit.dev | ZK vault + egress proxy (`{{seekrit:NAME}}` placeholders), value-free MCP | free now (~$1/$50 later) | control plane proprietary; SDK+proxy MIT mirrors; self-host via sales only |
| Gazebo | agent IAM: profiles, consent flow, audit | free beta, $9, $39/mo | no (SaaS) |
| Raytio Agents | agent identity + human approval flow, E2E, cost attribution | enterprise, no public pricing | no |
| agentsecrets.net | hosted one-time handoff codes (`hs_`), `burn_after_read`, scoped tokens | free/donations | claims "OPEN MIT", code unverified |
| Infisical / Doppler / Bitwarden / Akeyless | established vaults adding MCP / agent vaults | per identity/request | Infisical OSS core; rest SaaS |

### Open source (the relevant comparison)

| Project | Stars | License | What it is |
|---|---|---|---|
| The-17/agentsecrets (agentsecrets.tech) | 207 | MIT | ZK credential infra: OS-keychain storage, transport-layer injection (agent never holds value), MCP, SHA-256 audit chain. Local-first, single-machine; backend only for coordination |
| eltomato89/asm | 1 | Apache-2.0 | agent requests with reason → human approves → one-time grant (15 min, single use) → value only in process. Docker+SQLite |
| otscup/secrets-broker | 0 | AGPL | self-hosted broker, Telegram/ntfy approvals, OAuth 2.1 — Bitwarden-dependent, hobby-grade |
| megamen32/simple-secret-storage | 1 | ? | age-encrypted one-time URLs, human form input |
| RubenGlez/lokalite | 9 | MIT | macOS-only, local-first, one-time handoff into shell |
| wundervault/wundervault-mcp | 2 | AGPL (open core) | helper app stamps secrets into requests |
| r69shabh/secureinput, Code-for-100k/vaultbridge, nyx-builds/agent-secrets | 0–1 | MIT | local / niche variants (read-once secrets, Vaultwarden backend) |

## 3. The gap this plan targets

Nobody in OSS does **multi-party one-time handoff with chat-native approval, self-hosted, protocol-first**:

- The-17 solves "agent never holds the value" by *reference + proxy* — architecturally strong, but local-machine-bound and not a handoff between parties.
- ASM has approval + one-time grants but is single-user, 1 star, and not a protocol.
- secrets-broker has chat approvals but is Bitwarden-coupled and hobby-grade.
- agentsecrets.net has the exact handoff primitive but hosted, with unverified openness.

**Positioning: not a vault, not a proxy. The handoff layer.** The thin, auditable step that turns "I have a secret, an agent needs it once" into a protocol step — usable alongside any vault or agent framework.

Differentiators, in order of importance:

1. **Agent-self-installable (owner's headline USP)** — an agent can provision the entire stack for itself, end to end, with no human terminal work: read the install guide (`skill.md`/`INSTALL.md`), run the bootstrap, self-register as a principal (`POST /v1/principals`), write its own MCP config. The README ships a copy-paste example prompt that triggers exactly this. Human involvement stays limited to what it should be: approving handoffs.
2. **Protocol-first** — a small open spec + reference implementation; vaults and agent frameworks can implement it instead of each inventing `hs_`/grant/code formats.
3. **Chat-native approval** — approve from Telegram/Signal/email reply; no dashboard login at the moment of need.
4. **Multi-party** — human→agent, agent→agent, agent→human through one primitive.
5. **Self-hosted, one container, EU-deployable** — the compliance angle none of the US SaaS players serve.
6. **Value-free by default** — MCP tools never return raw values; raw fetch is explicit, scoped, audited.

## 4. Protocol sketch (v0)

**Principals:** `human`, `agent`, `service`. Every principal has an ID and credentials (token).

**Entities:**

- **Handoff request** — `POST /v1/handoffs` by an agent: *"I need `STRIPE_KEY` for task X"*. State: `pending → approved | denied | expired`.
- **Handoff code** — `hs_...`, single-use, default TTL 10 min, bound to one request and one receiver. Minted on approval. Not a credential itself; redeeming it yields a scoped token.
- **Scoped token** — `oh_...`, prefix-scoped (`read:STRIPE_*`), TTL-bound (default 24 h), revocable. What the receiving agent actually holds.
- **Audit entry** — append-only: actor, action, target ref, timestamp, result. **No value field, ever.**

**Flows:**

```
human -> agent:  agent creates request -> human approves (chat/web) -> code -> agent redeems -> scoped token
agent -> agent:  supervisor mints scoped token directly (no human round-trip) or via request+approval
agent -> human:  agent mints one-time code; human redeems in browser (e.g. to fetch a report credential)
```

**Primitives:** `create_request`, `approve`, `deny`, `mint_code`, `redeem`, `mint_scoped_token`, `revoke`, `audit_query`.

**Value handling rule:** the protocol moves *references and grants*, never values. A value fetch is a separate, explicit, audited operation (`GET /v1/secrets/{ref}/raw` with a scoped token, `Cache-Control: no-store`). Reference implementations MUST document that callers should pipe raw fetches into the target process (stdin/env) and never into model context.

## 5. Reference implementation (architecture)

- **Stack:** Python 3.12 + FastAPI + SQLite (SQLAlchemy; Postgres optional) + official MCP SDK (Streamable HTTP) + CLI. Chosen for iteration speed; a Go port is a possible v0.4 if single-binary deployment wins traction. Trade-off documented, reversible.
- **Deployment:** one Docker container, env-file config, `docker compose up`. No external services required.
- **Self-install path (USP #1):** one-command bootstrap (`bootstrap.sh`: docker compose or pipx), `openhandoff doctor` self-check, agent-self-serve principal registration (`POST /v1/principals`), MCP config snippets for Claude Code / OpenClaw / Hermes in the repo, and an `INSTALL.md` + `skill.md` written **for agents to execute literally** — exact commands, exact expected outputs, zero interactive prompts, zero dashboard steps.
- **Chat bridges (v0.1):** Telegram (long-polling or webhook) + generic signed webhook (lets anyone wire Signal/email/Slack). Approval = reply with a button/keyword; the bridge mints the code.
- **Crypto stance (honest):**
  - v0.1: TLS in transit + AES-256-GCM envelope encryption at rest (master key from env/file, mode 0600). Server *can* decrypt — stated plainly, like every other small project.
  - v0.3: optional client-side encryption (X25519 hybrid, like simple-secret-storage/seekrit pattern) so the server stores ciphertext. This is a real lift; The-17 and seekrit set the bar and we should not hand-wave it.
- **Interfaces:** REST `/v1/...`, MCP `/mcp` (value-free tools: `list_requests`, `create_request`, `get_my_grants`, `revoke`; raw fetch is a REST endpoint, not an MCP tool), CLI (`oh request`, `oh approve`, `oh redeem`).
- **Web approval page:** minimal, token-gated by the handoff link; the chat bridge is the primary UX, the page is the fallback.

## 6. MVP (v0.1) — in / out

**In:** agent-self-install path (bootstrap script, agent-facing `INSTALL.md`/`skill.md`, MCP config snippets, principal self-registration, `doctor`); principal registration (one POST, agent-self-serve); opaque secret refs; handoff requests; approval via Telegram + web; single-use codes; redeem → scoped token; scoped audited fetch; revoke; audit log (JSON export); Docker compose; MCP server; CLI.

**Out (deliberately):** E2E crypto, multi-tenant SaaS, rotation integrations, egress proxy/placeholder substitution, dashboards, mobile, SSO. Each is a v0.3+ conversation, and several are better left to The-17/seekrit/Infisical.

## 7. Roadmap

| Version | Scope | Rough effort |
|---|---|---|
| v0.1 | MVP above | 4–6 weekends |
| v0.2 | Signal/email bridges, prefix scopes, audit webhooks, Hermes/OpenClaw plugin | +2–3 weekends |
| v0.3 | optional client-side encryption, rotation hints, multi-container HA | research-heavy |
| v0.4 | protocol spec 1.0 freeze, reference impls (Go/TS), registry listing (Smithery etc.) | adoption-dependent |

## 8. Distribution

- MCP registry listings (Smithery, Glama, MCP Registry) — agents find it where they look.
- Skill files (`skill.md`) for Hermes/OpenClaw/Claude Code — the pattern agentsecrets.net and seekrit both use successfully. The install guide doubles as the agent-onboarding surface (USP #1).
- Write-up: "the one-time handoff problem" — the pain threads (Hermes issue #410, VPS-key Reddit threads) are the marketing.

## 9. Risks (honest)

1. **The-17 ships handoff.** They are active (v3.4.0 in Dec 2026) and one release away from any feature here. Their architectural lead (ZK, keychain) is real.
2. **Protocol chicken-and-egg.** A spec without adoption is a README. Mitigation: the reference server must be useful standalone; adoption follows utility, not the reverse.
3. **agentsecrets.net may open-source.** Their site claims OPEN MIT; if the server code appears, the hosted-OSS gap narrows further.
4. **Niche economics.** This is realistically a side-project with a compliance niche, not a venture. Say so before building, not after.
5. **Security-product maintenance burden.** A small auth-adjacent service invites scrutiny and CVEs; budget for it or don't ship it.

## 10. Kill criteria

- After 3 months: < 5 external users AND The-17 has shipped a handoff feature → archive the repo.
- If the only usage is the maintainer's own agents → treat as a personal tool, stop productizing.
- If the Telegram bridge is the whole product → pivot to "a plugin for existing brokers", not a standalone service.

## 11. Decision log

- **2026-12-20** — Deep dive completed (GitHub API + vendor sites). Original gate condition "no open-source self-hosted variant exists" evaluated **false**: The-17/agentsecrets (207★, MIT, active) and ~8 smaller projects exist. Narrowed gap: multi-party one-time handoff + chat-native approval, self-hosted, protocol-first. Decision: create repo as plan carrier for the wedge; alternatives considered and rejected for now: (a) contribute to The-17/ASM, (b) consolidation play, (c) no-build. Revisit at v0.1 tag.
- **2026-12-20 (2)** — Owner added the headline USP: **an agent must be able to install OpenHandoff for itself, autonomously** — no human terminal work. Required: example prompt in README + install guide for agents. Reflected in §3 (differentiator #1), §5 (self-install path), §6 (MVP scope), §8 (skill.md doubles as onboarding). Kanban card `t_b956793c` informed. The install artifacts (`skill.md`, `INSTALL.md`, `bootstrap.sh`, `doctor`, MCP snippets, `POST /v1/principals`) are v0.1 deliverables the team must satisfy **literally** — acceptance test: a fresh agent follows the README example prompt and completes the install without asking a human anything except the final approval-channel setup.