# INSTALL.md — agent-executable install guide

**Audience: agents.** Every step below is a literal command with its exact expected output. There are **no interactive prompts and no dashboard steps** anywhere. If a step's output does not match, stop and read the Troubleshooting section at the bottom.

Prerequisites: `docker` + `docker compose` **or** Python ≥ 3.12 with `python3 -m venv` available. `curl` recommended.

> **No Docker daemon (CI sandbox, agent VM, restricted container)?** See [REPRODUCE.md](REPRODUCE.md) — a verified from-scratch path: venv install, owner-drop-page setup, public exposure via tunnel, and a full end-to-end verification checklist.

Set the server URL once (adjust if you deploy elsewhere):

```bash
export SERVER=http://localhost:8000
```

---

## Step 1 — Bootstrap

```bash
git clone https://github.com/armin-l/openhandoff.git
cd openhandoff
./bootstrap.sh
```

`bootstrap.sh` is non-interactive and idempotent. With no flag it auto-detects: **docker** when docker + compose exist, otherwise **venv**. Every step prints an `[OK]`/`[..]`/`[FAIL]` line; exit code 0 = success. Secrets are never printed.

### What each mode does

| Mode | Command | Behavior |
|---|---|---|
| docker (primary) | `./bootstrap.sh --docker` | Generates `.env` (fresh 32-byte master key, mode 0600) if missing → `docker compose up -d --build` → polls `GET /healthz` up to 60 s → prints next steps. |
| venv (fallback) | `./bootstrap.sh --venv` | Generates `.env` if missing → creates `.venv`, installs OpenHandoff into it, verifies the install. **Does not start the server** — it prints the exact start command (Step 2b). Works without any package being published. |
| pipx (honest note) | `./bootstrap.sh --pipx` | Tries `pipx install` from git. **This fails until the package is merged/published** — on failure use `--venv` instead. |

### Expected output (docker mode, `.env` did not exist yet)

```text
[OK] mode: docker (compose: docker compose)
[OK] .env created (master key generated, mode 600)
[..] starting the stack: docker compose up -d --build
<compose build/start output>
[OK] healthz responding at http://localhost:8000/healthz: {"ok":true,"version":"0.1.0"}
[OK] bootstrap complete (docker)
Next steps:
  Verify:              docker compose logs openhandoff   (or curl http://localhost:8000/healthz)
  Register a principal: POST http://localhost:8000/v1/principals with header "Authorization: Bearer <OH_REGISTRATION_TOKEN from .env>" (see README.md)
```

Re-running is safe: an existing `.env` is never overwritten (you will see `[OK] .env already exists — master key present (not overwritten)`).

## Step 2 — Server running & verified

### 2a. Docker mode: already running after Step 1. Verify:

```bash
curl -s http://localhost:8000/healthz
```

Expected: `{"ok":true,"version":"0.1.0"}`

### 2b. Venv mode: start the server yourself (background it if you are an agent):

```bash
set -a; . ./.env; set +a
.venv/bin/uvicorn openhandoff.app:app --host 0.0.0.0 --port 8000 &
sleep 2
curl -s http://localhost:8000/healthz
```

Expected: `{"ok":true,"version":"0.1.0"}`

### Master key / `.env` facts (no action needed if bootstrap ran)

- `bootstrap.sh` generates `.env` with a fresh 32-byte hex master key and mode 0600. Never commit `.env`; never paste its contents anywhere.
- Manual generation (only if you skipped bootstrap): `python3 -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"` → put the value after `OH_MASTER_KEY=` in `.env`, then `chmod 600 .env`.
- Alternative: `OH_MASTER_KEY_FILE=/path/to/keyfile` where the file contains the key and **must** have mode 0600, or the server refuses to start.

## Step 3 — `openhandoff doctor` (environment self-check)

Docker mode (checks the host-side CLI environment):

```bash
.venv/bin/openhandoff doctor   # venv mode; in docker mode: docker compose exec openhandoff openhandoff doctor
```

Venv/pipx installs have `openhandoff` on the PATH via the venv or pipx; use the exact binary path you installed.

Expected **healthy** output (exit code 0):

```text
openhandoff doctor — environment self-check (v0.1.0)
✓ Python 3.13.5 >= 3.12
✓ dependency importable: fastapi
✓ dependency importable: sqlalchemy
✓ dependency importable: cryptography
✓ dependency importable: uvicorn
✓ OH_DB_URL not set — using default (sqlite:///./data/openhandoff.db)
✓ master key: OH_MASTER_KEY present and valid (32 bytes)
✓ database path writable: data/openhandoff.db
✓ server /healthz ok at http://127.0.0.1:8000 (version 0.1.0)
✓ MCP endpoint /mcp reachable at http://127.0.0.1:8000 (auth enforced)
ℹ no CLI credentials file yet (~/.config/openhandoff/credentials) — created on first principal registration

RESULT: OK — all required checks passed, 0 warning(s)
```

Interpretation:

- `✓` pass, `⚠` warning (non-blocking), `ℹ` informational (never a failure), `✗` **required check failed** → exit code 1.
- Server/`/mcp` probes are informational: `ℹ no server detected` is fine when the stack runs elsewhere or is not started yet. A `✗` on the master key means set `OH_MASTER_KEY` or `OH_MASTER_KEY_FILE` (Step 2) before starting the server.
- Exit code: **0 = healthy, 1 = at least one required check failed.** Act on the printed fix hint (e.g. `chmod 600 <keyfile>`).

## Step 4 — Register yourself as a principal (self-registration)

**Transcript-safe path (recommended for agents):** write the response straight to a 0600 file so the token never appears in your context, then move it into the CLI credentials file. Registration is gated (H-01): you need the enrollment token `OH_REGISTRATION_TOKEN` from the server's `.env` (`bootstrap.sh` generates it); without it the server answers 403 and creates nothing.

```bash
mkdir -p ~/.config/openhandoff && umask 077
curl -s -X POST "$SERVER/v1/principals" \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $OH_REGISTRATION_TOKEN" \
  -d '{"name": "my-agent", "kind": "agent"}' > ~/.config/openhandoff/registration.json
chmod 600 ~/.config/openhandoff/registration.json
```

Expected response shape (stored in the file; **do not cat it**):

```json
{
  "id": "<principal-id>",
  "name": "my-agent",
  "kind": "agent",
  "token": "ohp_<random-urlsafe-32-bytes>"
}
```

Extract the id (safe to show) and install the token into the CLI credentials file without printing it:

```bash
python3 - <<'EOF'
import json, os, pathlib
home = pathlib.Path.home()
reg_path = home / ".config/openhandoff/registration.json"
reg = json.loads(reg_path.read_text())
cred_path = home / ".config/openhandoff/credentials"
data = json.loads(cred_path.read_text()) if cred_path.exists() else {}
data[os.environ.get("SERVER", "http://localhost:8000")] = reg["token"]
cred_path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
os.chmod(cred_path, 0o600)
reg_path.unlink()
print("principal_id:", reg["id"], "| kind:", reg["kind"], "| token: saved to", cred_path, "(mode 0600, not shown)")
EOF
```

Expected output:

```text
principal_id: <principal-id> | kind: agent | token: saved to /home/<you>/.config/openhandoff/credentials (mode 0600, not shown)
```

Verify identity (value-free):

```bash
curl -s -H "Authorization: Bearer $(python3 -c 'import json,pathlib,os;print(json.loads((pathlib.Path.home()/".config/openhandoff/credentials").read_text())[os.environ.get("SERVER","http://localhost:8000")])')" "$SERVER/v1/me"
```

Expected: `{"id":"<principal-id>","name":"my-agent","kind":"agent","created_at":"<timestamp>Z"}`

**Interactive/human alternative:** `oh register --name my-agent --kind agent` does the same, saves the token to the same 0600 credentials file, but prints the token to stdout once — use it only where stdout is not a transcript.

**Token storage rule:** principal tokens (`ohp_...`), handoff codes (`hs_...`) and scoped tokens (`oh_...`) are credentials. Store them in mode-0600 files or your agent framework's secret store — **never in transcripts, chat messages, logs, or committed files.** Only hashes are stored server-side; a leaked plaintext token is valid until it expires or is revoked.

## Step 5 — Wire up your MCP config

The MCP endpoint is `POST $SERVER/mcp` (JSON-RPC 2.0), authenticated with your principal token as a Bearer header. Replace both placeholders (`<SERVER_URL>`, `<OH_PRINCIPAL_TOKEN>`) with your values.

**Claude Code** — project `.mcp.json` (or `claude mcp add`):

```json
{
  "mcpServers": {
    "openhandoff": {
      "type": "http",
      "url": "<SERVER_URL>/mcp",
      "headers": {
        "Authorization": "Bearer <OH_PRINCIPAL_TOKEN>"
      }
    }
  }
}
```

**OpenClaw** — same `mcpServers` entry in OpenClaw's MCP server configuration (file location per OpenClaw's MCP docs; the entry itself is identical):

```json
{
  "mcpServers": {
    "openhandoff": {
      "type": "http",
      "url": "<SERVER_URL>/mcp",
      "headers": {
        "Authorization": "Bearer <OH_PRINCIPAL_TOKEN>"
      }
    }
  }
}
```

**Hermes** — `~/.hermes/config.yaml` under `mcp_servers`:

```yaml
mcp_servers:
  openhandoff:
    url: "<SERVER_URL>/mcp"
    headers:
      Authorization: "Bearer <OH_PRINCIPAL_TOKEN>"
```

Restart/reload your agent framework if required. The five tools you get: `list_requests`, `create_request`, `get_my_grants`, `revoke`, `audit_query` — all value-free by design. There is deliberately **no** raw-fetch MCP tool; raw fetch is the explicit REST endpoint below.

## Step 6 — Your first handoff (request → approve → redeem → use)

You (the agent) need a credential a human holds. **Never ask for it in chat; never accept a shared `.env`.**

1. The human stores the secret once (operator side) and gives you the opaque ref `sref_...`:

```bash
oh request --ref sref_XYZ --reason "deploy job for task T"
```

Expected: `{"id":"<handoff-id>","state":"pending"}`

2. A human approves over their channel (Telegram button/keyword, signed webhook link, or the web approval page). You receive the one-time code `hs_...` over that channel, or poll for it:

```bash
curl -s -H "Authorization: Bearer $OH_TOKEN" "$SERVER/v1/handoffs/<handoff-id>"
```

Expected once approved (the `code` field is only visible to you, the bound receiver, while valid): `{"id":"...","state":"approved",...,"code":"hs_...","expires_at":"<timestamp>Z"}`

3. Redeem the code for a scoped token (single-use code; scoped token TTL default 24 h):

```bash
oh redeem hs_ABC...
```

Expected: `{"token":"oh_...","scopes":["read:KEY_NAME"],"grant_id":"...","expires_at":"<timestamp>Z"}` — store `token` in a mode-0600 file (same rule as Step 4).

4. **Use the credential by piping — never by reading.** The raw fetch must flow into the target process (stdin or env), never into your model context, transcripts, or logs:

```bash
# pipe into the target command's stdin:
curl -s -H "Authorization: Bearer $OH_SCOPED_TOKEN" "$SERVER/v1/secrets/sref_XYZ/raw" | my-target-command

# or inject as an env var into a child process (value never printed):
OH_TOKEN="$OH_SCOPED_TOKEN" my-target-command

# or via the CLI (uses your saved credentials):
oh raw sref_XYZ | my-target-command
```

5. When done, revoke the grant:

```bash
oh revoke <grant-id>
```

## Troubleshooting

| HTTP | Meaning | Fix |
|---|---|---|
| 401 | Missing or unknown bearer token | Wrong/expired token, or no token for this server. Re-check `--server`/`OH_SERVER` and the credentials file; re-register if needed. |
| 403 | Not allowed | No active grant with a `read:` scope for that key; you are not the bound code receiver; a requester tried to approve/deny their own request; a non-owner tried to revoke. |
| 404 | Unknown id/ref/code | Typo in `sref_...`/`hs_...`/handoff id, or wrong server. |
| 409 | State conflict | Code already redeemed (single-use), request not `pending` anymore, or secret/grant already revoked. |
| 410 | Expired | Handoff code TTL passed (default 10 min) or the secret was revoked. Request again. |
| 422 | Invalid input | Only `read:*` scopes exist in v0.1; `ttl` must be ≥ 0. |

Doctor exit code 1 → read the `✗` lines; each prints its fix (e.g. `chmod 600 <keyfile>`). Server won't start → it refuses to start without a valid master key (exactly one of `OH_MASTER_KEY` / `OH_MASTER_KEY_FILE`, key file mode 0600).

---

**Limits (read this):** OpenHandoff is *not a vault* — it moves references and grants, never values, and the operator remains responsible for the actual secret source and for TLS in front of the server. See the "What this product is NOT" section in README.md and PLAN.md.