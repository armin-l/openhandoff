# OpenHandoff

**Status: PLAN ONLY — no code yet.** This repo exists to carry the plan and the decision record. See [PLAN.md](PLAN.md).

One-liner: an open, self-hosted **one-time handoff protocol** for credentials between humans and AI agents — approve in chat, redeem once, audit everything, hold nothing in the transcript.

## Why this repo exists (honest version)

The agent-secrets space is crowded as of Dec 2026, including open source:

- [The-17/agentsecrets](https://github.com/The-17/agentsecrets) — 200+ stars, MIT, active. Zero-knowledge, local-first, transport-layer injection. Solves "the agent never holds the value", but is single-machine/keychain-bound and is *not* a handoff protocol between parties.
- [seekrit.dev](https://seekrit.dev) — zero-knowledge vault + egress proxy. Proprietary control plane; self-hosting is a sales conversation.
- [Gazebo](https://gazebohq.com), [Raytio](https://www.rayt.io) — SaaS IAM/broker, closed.
- [agentsecrets.net](https://agentsecrets.net) — hosted one-time handoff codes (`hs_...`), openness unverified.
- Small OSS projects: ASM (approval + one-time grants, Apache-2.0), otscup/secrets-broker (chat approvals, hobby-grade), simple-secret-storage, lokalite, secureinput, vaultbridge, nyx-builds/agent-secrets.

The remaining open gap this plan targets: **multi-party, one-time, chat-approved handoff as an open protocol with a thin self-hosted reference server.** Not a vault. Not a proxy. The handoff step only.

If that gap does not convince you, the plan's kill criteria (PLAN.md §10) say so out loud. Contributions and criticism welcome as issues.