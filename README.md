# OpenHandoff

**Status: PLAN ONLY — no code yet.** This repo exists to carry the plan and the decision record. See [PLAN.md](PLAN.md).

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
3. Register yourself: `POST /v1/principals` → store the returned agent token **outside the transcript** (file, mode 0600, or keychain).
4. Add the MCP config snippet from the guide to your own agent setup; restart if required.
5. Done — future credentials arrive as one-time handoff codes you redeem with `oh redeem`; raw values are piped into the target process, never into your context.

> Status: plan stage. The example prompt and the install artifacts (`skill.md`, `INSTALL.md`, `bootstrap.sh`, `doctor`) are defined as v0.1 deliverables on Kanban card `t_b956793c`; the steps above are the contract they must satisfy.

## Why this repo exists (honest version)

The agent-secrets space is crowded as of Dec 2026, including open source:

- [The-17/agentsecrets](https://github.com/The-17/agentsecrets) — 200+ stars, MIT, active. Zero-knowledge, local-first, transport-layer injection. Solves "the agent never holds the value", but is single-machine/keychain-bound and is *not* a handoff protocol between parties.
- [seekrit.dev](https://seekrit.dev) — zero-knowledge vault + egress proxy. Proprietary control plane; self-hosting is a sales conversation.
- [Gazebo](https://gazebohq.com), [Raytio](https://www.rayt.io) — SaaS IAM/broker, closed.
- [agentsecrets.net](https://agentsecrets.net) — hosted one-time handoff codes (`hs_...`), openness unverified.
- Small OSS projects: ASM (approval + one-time grants, Apache-2.0), otscup/secrets-broker (chat approvals, hobby-grade), simple-secret-storage, lokalite, secureinput, vaultbridge, nyx-builds/agent-secrets.

The remaining open gap this plan targets: **multi-party, one-time, chat-approved handoff as an open protocol with a thin self-hosted reference server.** Not a vault. Not a proxy. The handoff step only.

If that gap does not convince you, the plan's kill criteria (PLAN.md §10) say so out loud. Contributions and criticism welcome as issues.