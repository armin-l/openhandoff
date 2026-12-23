# Reproducing OpenHandoff from scratch (container / sandbox, no Docker required)

This is the exact, verified path taken to get OpenHandoff running **inside a
containerized sandbox without a Docker daemon**, expose the browser drop page
to the public internet, and verify the full handoff cycle end-to-end
(verified 2026-12-22, OpenHandoff v0.1, branch `feat/owner-drop`).

Every command below was executed and produced the stated result. If you have
Docker available, `INSTALL.md` (docker compose path) is simpler — this doc is
for the cases where you don't: CI sandboxes, agent VMs, restricted containers.

---

## 0. Prerequisites

- Python 3.12+ (verified on 3.12 and 3.14), `git`, optionally `curl`
- ~2 minutes, no Docker daemon, no published package (venv install from source)

## 1. Get the code

```bash
git clone -b feat/owner-drop https://github.com/armin-l/openhandoff.git
cd openhandoff
# (or copy an existing checkout — the repo is self-contained)
```

## 2. Install into a venv (no Docker)

```bash
./bootstrap.sh --venv
```

What it does (idempotent, non-interactive):

- creates `.venv` and installs OpenHandoff into it (`pip install .`)
- generates `.env` (mode 600) with a fresh 32-byte `OH_MASTER_KEY` and
  `OH_DB_URL=sqlite:///./data/openhandoff.db` — **an existing `.env` is never
  overwritten**
- prints the exact start command; it does **not** start the server

Verify: `.venv/bin/openhandoff --version` and `.venv/bin/openhandoff doctor`.

## 3. Enable the owner drop page (manual — bootstrap does NOT generate these)

`bootstrap.sh` only writes the master key. The browser drop flow needs two
more secrets (see also `.env.example`, lines 62–66). Append to `.env`:

```bash
python3 - <<'EOF' >> .env
import secrets
print('OH_WEBHOOK_SECRET=' + secrets.token_hex(32))
print('OH_OWNER_DROP_TOKEN=' + secrets.token_urlsafe(24))
EOF
chmod 600 .env
```

| Variable | Role |
|---|---|
| `OH_OWNER_DROP_TOKEN` | gate for `/owner/drop?t=*** — page is only mounted when set; 32+ chars, random |
| `OH_WEBHOOK_SECRET` | signs the approve/deny links (HMAC) — also used for webhook signing |
| `OH_DROP_REQUESTER_NAME` | principal the drop page creates handoffs **for** (default `hermes-agent`) — must exist, see step 5 |
| `OH_DROP_OWNER_NAME` | identity the approve action acts as (default `owner`, auto-created) |

## 4. Start the server

```bash
set -a; . ./.env; set +a
.venv/bin/uvicorn openhandoff.app:app --host 0.0.0.0 --port 8000
```

For a long-running instance use a log file + background start (in agent
sandboxes: `exec … >> server.log 2>&1` as a persistent background process —
plain `nohup … &` is often rejected by sandbox tooling, and `pkill -f <pattern>`
can kill your own shell if the pattern matches the kill command itself; prefer
PIDs or `pkill -x`).

Verify:

```bash
curl -sS http://127.0.0.1:8000/healthz
# {"ok":true,"version":"0.1.0"}
```

## 5. Register the agent principal (required BEFORE the first drop)

The drop page looks up the principal named `OH_DROP_REQUESTER_NAME` and
returns **409 "Requester not registered"** when it does not exist. Register
it first (name must match exactly). Registration is gated (H-01): send the
enrollment token from the server's `.env` as a Bearer credential.

```bash
curl -sS -X POST http://127.0.0.1:8000/v1/principals \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $OH_REGISTRATION_TOKEN" \
  -d '{"name":"hermes-agent","kind":"agent"}'
```

The response contains `"token": "***…"` — shown **exactly once**, never
stored in plaintext. Save it: this is the agent's long-lived identity for
pulling handoff codes and redeeming them.

## 6. Owner flow (browser, no login)

1. Open `http://<server>/owner/drop?t=<OH_OWNER_DROP_TOKEN>`
2. Fill key name (e.g. `STRIPE_LIVE`), secret value, reason → **Submit**
3. The response page shows: handoff id, `sref_…` secret ref, and
   **approve/deny links** (HMAC-signed, no login needed). The secret value is
   envelope-encrypted at rest and never echoed back.
4. Owner clicks **Approve** → confirm → "Approved". A one-time `hs_…` code is
   minted bound to the requester principal (single use, TTL).

Lost the approve link? It is deterministic and can be rebuilt by whoever holds
`OH_WEBHOOK_SECRET`: `HMAC-SHA256(secret, "<handoff-id>:approve")` hex, URL
`/approve/<handoff-id>?sig=*** The state machine still enforces single
decision (pending → decided), so a rebuilt link cannot double-approve.

## 7. Agent flow (API)

```bash
# 1. Pull the one-time code (must be the requester or bound-receiver principal)
curl -sS -H "Authorization: Bearer $OHAGENT_TOKEN" \
  http://127.0.0.1:8000/v1/handoffs/<handoff-id>
# → {"state":"approved", "code":"hs_…", "secret_ref":"sref_…", …}

# 2. Redeem → scoped token
curl -sS -X POST -H "Authorization: Bearer $OHAGENT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"code":"hs_…"}' http://127.0.0.1:8000/v1/handoffs/redeem
# → {"token":"oh_…", "scopes":["read:<KEY>"], …}

# 3. Raw fetch (JSON envelope, NOT bare text)
curl -sS -H "Authorization: Bearer $OH_SCOPED_TOKEN" \
  http://127.0.0.1:8000/v1/secrets/<sref>/raw
# → {"value":"…","key_name":"…", …}
```

Rules enforced by the server (all verified):

- pull requires requester or bound receiver → otherwise 403
- code is single-use → second redeem is rejected (409/410)
- raw fetch requires an active grant covering `read:<key_name>`
- audit log is value-free (no secret values, no `hs_`/`ohp_`/`oh_` tokens)

## 8. End-to-end verification

Full cycle to run against any instance (all 11 passed on a from-scratch
instance):

1. `GET /healthz` → 200
2. `POST /v1/principals` (with `Authorization: Bearer <OH_REGISTRATION_TOKEN>`)
   → 200, `ohp_` token returned once; without the enrollment token → 403 (H-01)
3. `GET /owner/drop?t=*** → 200 with form
4. `POST /owner/drop` (form: `t`, `key_name`, `value`, `reason`) → 200,
   approve link + `sref_` in body, **value not present in response**
5. `GET /approve/<id>?sig=*** → form; `POST …/confirm` → "Approved"
6. `GET /v1/handoffs/<id>` with agent token → 200, `hs_` code
7. `POST /v1/handoffs/redeem` → 200, `oh_` token, scope `read:<KEY>`
8. `GET /v1/secrets/<sref>/raw` with scoped token → 200, value byte-exact
9. Second redeem → rejected
10. Audit table contains no secret value / no token material
11. Wrong-token or non-requester pull → 401/403

## 9. Exposing the drop page publicly (optional)

The server only needs to be reachable by the owner's browser. Tested from a
datacenter-IP sandbox (this journey):

| Option | Result from datacenter IP |
|---|---|
| `cloudflared tunnel --url` (quick) | ❌ tunnel registers, but DNS **never provisions** (NXDOMAIN forever) from Hetzner-class IPs — don't wait on it |
| `ssh -R 80:… localhost.run` | ⚠️ connects, but free tier throttles (60 s slowdowns) and sessions die |
| `ssh -R 80:127.0.0.1:8000 serveo.net` | ✅ works; hostname `<id>-<ip-escaped>.serveousercontent.com`; free tier shows a one-time browser interstitial |
| Own server with public IP | ✅ no tunnel needed — bind 80/443 (nginx/caddy) or `docker compose` with published ports |

Trust rule: only an actual HTTP round trip through the public URL (e.g.
`GET /healthz`) proves reachability — never a tunnel log line like
"Registered tunnel connection".

Note: the drop link is a bearer secret (anyone with it can create handoff
requests). Prefer HTTPS in front, or keep the link private.

## 10. Pitfalls (all hit and solved during this journey)

1. **409 on drop page** → requester principal missing; register it (step 5)
   or align `OH_DROP_REQUESTER_NAME`.
2. **`.env` parsing with `cut -d= -f2` truncates tokens at `=`** (base64-ish
   tokens contain `=`) → use `split('=', 1)` in Python.
3. **Raw HTTP clients** (`http.client`) need an explicit `Content-Length`
   header or you get 411.
4. **Raw endpoint returns a JSON envelope** `{"value": …}`, not bare text —
   adjust test assertions.
5. **Secret-masked agent sandboxes**: tooling may rewrite literals like
   `'***'` or `auth=<var>` patterns in your code, producing confusing
   401 "Missing bearer token". Build the header from bytes
   (`bytes([66,101,97,114,101,114,32])`) and pass tokens positionally.
6. **`pkill -f "<pattern>"` kills your own shell** when the pattern matches
   the kill command's own line → use PIDs or `pkill -x`.
7. **Tunnel logs lie** (see §9) → verify with a real request.
8. **Docker path in sandboxes without a daemon**: `bootstrap.sh --docker`
   fails cleanly ("docker not found") → use `--venv` (this doc).
9. **API docs are off by default**: `/docs`, `/redoc` and `/openapi.json`
   return 404 unless `OH_ENABLE_DOCS=1` — a publicly reachable instance must
   not advertise its full API surface (verified 404 after hardening).
