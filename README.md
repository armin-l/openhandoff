# OpenHandoff

A tiny self-hosted page for handing a secret to an AI agent: you drop the secret once, approve, and the agent fetches it with a one-time code. Not a vault — the server holds opaque references and grants only, and raw values never enter the chat transcript.

## Run it

```bash
git clone https://github.com/armin-l/openhandoff.git
cd openhandoff
./bootstrap.sh            # docker (or --venv); generates .env, starts on :8000
curl -s http://localhost:8000/healthz
# {"ok":true,"version":"0.1.0"}
```

`.env` needs (bootstrap generates the master key; the other three you add yourself; `chmod 600 .env`):

| Var | Purpose |
|---|---|
| `OH_MASTER_KEY` | 32-byte key for envelope encryption — required to start |
| `OH_OWNER_DROP_TOKEN` | gates the drop page (`?t=<token>`) |
| `OH_WEBHOOK_SECRET` | HMAC for the approve/deny links |
| `OH_DROP_REQUESTER_NAME` | principal the drop page acts as (default `hermes-agent`; must exist before the first drop) |

Remote hosting = the same server behind any reverse proxy: set `OH_PUBLIC_URL` so approve links point at your public address. Dockerfile + `docker-compose.yml` are deploy-ready; `/docs` is off by default. Full install guide: [INSTALL.md](INSTALL.md).

## Use it

1. **Drop** — open `GET /owner/drop?t=<OH_OWNER_DROP_TOKEN>`, enter key name + value, submit. The page answers with the approve link and the `sref_...` reference.
2. **Approve** — open the approve link (`/approve/<id>?sig=<hmac>`) and confirm.
3. **Fetch** — the agent (Bearer agent token) calls `GET /v1/handoffs/<id>` → one-time code `hs_...`, then `POST /v1/handoffs/redeem` → scoped token `oh_...` (`read:<key_name>`, code single-use, token default TTL 24 h).
4. **Use** — `GET /v1/secrets/<sref>/raw` with the scoped token; pipe the value into the target process, never into model context. Every step lands in a value-free audit log.

## License

MIT — see [LICENSE](LICENSE).
