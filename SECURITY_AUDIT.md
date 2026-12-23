# Security-Audit — OpenHandoff v0.1

**Datum:** 2026-12-23
**Auditierter Stand:** Branch `feat/owner-drop` @ `23b9f4d` (clean)
**Remote:** `https://github.com/armin-l/openhandoff.git`
**Scope:** (1) Code-Audit des Repos (statisch + dynamisch, isolierte Audit-Instanz `127.0.0.1:8010`), (2) Deployment-/Hosting-Audit (eigene Instanz `:8020` + serveo.net-Tunnel).
**Methodik:** Eigene Instanzen mit frischen Zufalls-Secrets und eigenen DBs; Test-Fixtures (`fixture-*`) statt echter Secrets; dynamische PoC-Suiten (61 Checks in T1) + echte HTTP-Roundtrips durch den Tunnel (T2); statisches Code-Review über die gesamte Quelle; `pip-audit` über alle Deps. Demo-Instanz `:8000` und fremde Systeme wurden nicht angefasst.
**Quellen:** T1-Code-Audit (`/opt/data/sec-audit/findings-code-audit.md`), T2-Deployment-Audit (`/opt/data/sec-audit/findings-deploy.md`). Gleiche Befunde aus beiden Audits wurden zusammengeführt; die Quelle ist je Finding vermerkt.

> **Hinweis zu Secret-Werten:** In diesem Report stehen ausschließlich synthetische Test-Fixtures (`fixture-*`) und redigierte Platzhalter (`[REDACTED]`, `ohp_…`). Keine echten Secret-, Token- oder Key-Werte.

---

## 1. Executive Summary

**Gesamturteil: `not-safe`** — für Produktivbetrieb mit echten Secrets ist OpenHandoff v0.1 **nicht geeignet**. Die kryptografischen Einzelbausteine sind solide (Envelope-Verschlüsselung AES-256-GCM mit DEK pro Secret, SHA-256-Token-Hashes, konstant-time-Vergleiche, parametrisierte ORM-Queries, wertfreies Audit-Log, Docs-Default-off, `pip-audit` clean). **Das Kernproblem ist die Identitäts- und Autorisierungs-Schicht:** Es existieren zwei bewiesene, unauthentifizierte Diebstahl-Ketten bis zum Klartext-Secret.

**Top-3-Findings (je eine Zeile):**
1. **K-01 Approval-Bypass:** Anonyme Angreifer können fremde Grant-Requests *selbst genehmigen* und so Secrets ohne Owner-Freigabe extrahieren (PoC vollständig durchgespielt).
2. **K-02 Principal-Name-Squatting:** Unauthentifizierte Registrierung des Agenten-Namens → vollständige Secret-Diebstahl-Kette im Drop-Flow (17/17-PoC).
3. **H-02/H-03 Secrets im Klartext persistent:** Drop-Token + Approval-Signaturen landen im Access-Log; der empfohlene serveo-Tunnel terminiert TLS an der Edge und leakt *alle* Secrets im Klartext (10-Min-Expiry, empirisch bestätigt).

**Zählung (nach Deduplizierung, 20 Findings):** 2× Kritisch, 5× Hoch, 9× Mittel, 2× Niedrig, 2× Info.

---

## 2. Findings-Übersicht

| ID | Severity | Titel | Quelle |
|----|----------|-------|--------|
| K-01 | **Kritisch** | Approval-Bypass: anonyme Principals genehmigen fremde Grant-Requests selbst → Secret-Extraktion ohne Owner-Freigabe | T2 |
| K-02 | **Kritisch** | Principal-Name-Squatting → vollständiger unauthentifizierter Secret-Diebstahl im Drop-Flow | T1 |
| H-01 | **Hoch** | Unauthentifizierte Principal-Registrierung + Self-Minting von Grants (Wurzel von K-01/K-02) | T1+F-01 (Rootcause), T2 |
| H-02 | **Hoch** | Drop-Token + Approve/Deny-Sig als URL-Query-Parameter → persistent im Access-Log (Mode 644) | T1 F-02/F-03, T2 |
| H-03 | **Hoch** | serveo-Tunnel terminiert TLS an der Edge — Klartext-Leak aller Secrets/Tokens; 10-Min-Expiry | T2 |
| H-04 | **Hoch** | Jeder selbstregistrierte `service`-Principal kann das gesamte Audit-Log exportieren | T1 F-04 |
| H-05 | **Hoch** | Principal-Tokens (`ohp_`/`oh_`) ohne Ablauf, Revoke oder Rotation — geleakt = dauerhaft gültig | T2 |
| M-01 | Mittel | Dauerhafter Drop-Flow-DoS durch doppelte Principal-Namen (`one_or_none()` → 500) | T1 F-05 |
| M-02 | Mittel | `fnmatch`-Scope-Eskalation via Glob-Metazeichen in `key_name` | T1 F-06 |
| M-03 | Mittel | Master-Key-Rotation zerstört alt-verschlüsselte Secrets (kein Re-Wrap, keine Key-Version) | T1 F-07, T2 |
| M-04 | Mittel | Owner-Drop umgeht Webhook/Telegram-Fan-out (Approve-Kanäle verpassen Requests) | T1 F-08 |
| M-05 | Mittel | Keine Security-Header (CSP/Frame-Options/nosniff/Referrer-Policy) → Clickjacking der Drop-/Approve-Seiten | T1 F-09, T2 |
| M-06 | Mittel | Keine Rate-Limits; unbounded Request-Sizes (`POST /v1/secrets` > 1 MiB bewiesen) | T1 F-10, T2 |
| M-07 | Mittel | Audit-Log-Lücken: keine Auth-/Drop-/Redeem-Fehlschläge, keine IP/UA, keine Tamper-Evidenz | T2 |
| M-08 | Mittel | SQLite-DB world-readable (644), Datenverzeichnis 755 | T2 |
| M-09 | Mittel | Kein Backup-/Recovery-Konzept; DB-Pfad CWD-relativ | T2 |
| L-01 | Niedrig | 403/404-Enumeration-Oracle für Handoff-IDs und Secret-Refs | T1 F-11 |
| L-02 | Niedrig | Non-ASCII-Drop-Token → 500 (TypeError) statt 401 | T1 F-12 |
| I-01 | Info | Ungesalzener SHA-256-Token-Hash (unkritisch bei 256-Bit-Entropie) | T1 F-13 |
| I-02 | Info | Docker-/Compose-Härtung fehlt (`read_only`, `cap_drop`, `no-new-privileges`, `secrets:`) | T1 F-14 |

Dedup-Hinweise: T1 F-01 und T2 [HIGH] „Unauthentifizierte Principal-Registrierung“ beschreiben dieselbe Wurzel → zusammengeführt in H-01 (mit den Ausnutzungsketten K-01/K-02). T1 F-02+F-03 und T2 [HIGH] „Bearer-Secrets im URL-Query“ → H-02. T1 F-07 und T2 [MEDIUM] „Master-Key-Rotation“ → M-03. T1 F-09 und T2 [LOW] „Security-Header“ → M-05. T1 F-10 und T2 [LOW] „Rate-Limiting“ → M-06.

---

## 3. Findings im Detail

### K-01 — Kritisch: Approval-Bypass — anonyme Angreifer extrahieren fremde Secrets ohne Owner-Freigabe

**Quelle:** T2 (Deployment-Audit). **Ort:** `api/handoffs.py` (`resolve_approver`), `service.py` (`approve_request`).

**Beschreibung:** Die Freigabe-Entscheidung prüft NICHT, ob der Entscheider der Owner/Inhaber der Resource ist. `resolve_approver()` akzeptiert JEDE authentifizierte Principal-ID; `approve_request` verbietet nur `actor == requester`. Da zudem jeder Anonyme Principals registrieren kann (H-01), kann ein Angreifer einen Grant-Request für ein fremdes Secret erstellen und ihn mit einem ZWEITEN Angreifer-Principal selbst genehmigen.

**Reproduktion/PoC (vollständig durchgespielt; Fixture-Werte; chain end-to-end verifiziert, T4):**
```bash
# 0. Voraussetzung: Opfer hat ein Secret abgelegt → bekannter sref_…-Wert (Fixture)
# 1. Angreifer-1 registrieren (anon, ohne Vorbesitz) — Schema PrincipalIn = {name, kind}
curl -X POST http://127.0.0.1:8020/v1/principals -H 'Content-Type: application/json' \
  -d '{"name":"attacker-one","kind":"agent"}'                       # → 200, ohp_…-Token (= Bearer A1)
# 2. Handoff-Request für fremdes Secret erstellen — Endpoint ist /v1/handoffs (nicht /v1/grants)
curl -X POST http://127.0.0.1:8020/v1/handoffs -H "Authorization: Bearer <ohp_A1>" \
  -H 'Content-Type: application/json' \
  -d '{"secret_ref":"sref_…","reason":"fixture-bypass"}'            # → 200, {"id":"<UUID>","state":"pending"}
# 3. Zweiten Angreifer registrieren
curl -X POST http://127.0.0.1:8020/v1/principals -H 'Content-Type: application/json' \
  -d '{"name":"attacker-two","kind":"agent"}'                       # → 200, zweites ohp_…-Token (= Bearer A2)
# 4. Request SELBST genehmigen — kein Body-Parameter; Auth = Bearer des zweiten Angreifers (oder ?sig=)
curl -X POST http://127.0.0.1:8020/v1/handoffs/<handoff-id>/approve -H "Authorization: Bearer <ohp_A2>"
                                                                    # → 200, {"code":"hs_…",…} (Einmalcode)
# 5. hs_-Code des Opfers als Requester pullen und redeemen → oh_-Token
curl -X GET http://127.0.0.1:8020/v1/handoffs/<handoff-id> -H "Authorization: Bearer <ohp_A1>"   # → hs_…-Code
curl -X POST http://127.0.0.1:8020/v1/handoffs/redeem -H "Authorization: Bearer <ohp_A1>" \
  -d '{"code":"hs_…"}'                                              # → 200, Scoped-Token oh_…
# 6. GET /v1/secrets/<sref>/raw mit oh_-Token → 200, Klartext-Fixture-Wert
```
Hinweise: Handoff-IDs sind nackte UUIDs (kein `hnd_`-Präfix); `<handoff-id>` = `id` aus Schritt 2.
Testergebnis: `VALUE EXTRACTED WITHOUT OWNER: True` (unabhängig nachgestellt in T4-Verifikation).

**Auswirkung:** Kompletter Kompromiss des Kern-Versprechens („kein Agent sieht Secrets ohne Owner-Freigabe“) für jedes Secret, dessen `sref` bekannt ist. Leak-Pfade für `sref`: Audit-Log (H-04), Tunnel-Traffic (H-03), Referrer, geteilte Links. Damit ist die Deployment-Surface „open“ = Daten kompromittiert.

**Remediation:** `approve`/`deny` müssen die Freigabe-Berechtigung prüfen: Approver muss (a) Inhaber des Grants, (b) Owner der Resource oder (c) explizit autorisierter Approver-Principal sein. Vorschlag: `secrets`/`secret_grants` um Owner-Feld erweitern und in `service.resolve_approver` + `approve_request` erzwingen; `handoff_requests` an einen zustimmenden Owner binden. Minimum: Approver muss denselben Owner wie die Resource haben.

---

### K-02 — Kritisch: Principal-Name-Squatting → vollständiger Secret-Diebstahl (unauthentifiziert)

**Quelle:** T1 (Code-Audit, dynamisch bewiesen, t_squat.py 17/17). **Ort:** `api/principals.py:31-56` (`POST /v1/principals` ohne Auth, ohne Unique-Constraint auf `name`, ohne Rate-Limit); Ausnutzung über `bridges/ownerdrop.py` (`_find_or_create_owner`, Receiver-Bindung) + `api/handoffs.py:235-247` (Redeem) + `api/secrets.py` (raw fetch).

**Beschreibung:** Principal-Namen sind frei und nicht eindeutig vergebbar. Der Drop-Flow verlangt nur, dass ein Principal mit dem konfigurierten `OH_DROP_REQUESTER_NAME` (Default `hermes-agent`) existiert. Wer diesen Namen **vor dem legitimen Agenten** registriert, wird Requester und damit auch Receiver der Handoff-Codes. Die Receiver-Bindung (`principal.id != code_row.receiver_id` → 403) schützt nicht, weil der Squatting-Principal *selbst* der registrierte Receiver ist.

**Bewiesene Kette (17/17 Checks):**
1. Unauthentifiziert `POST /v1/principals {"name": "hermes-agent"}` → 200, Token erhalten.
2. Drop-POST mit gültigem Drop-Token → 200: `sref_…`, Handoff-ID, signierter Approve-Link.
3. Angreifer listet Handoff (`GET /v1/handoffs`), approve via Sig-Link → 200.
4. Einmal-Code `hs_…` abgerufen (`GET /v1/handoffs/<id>` als Requester) → Redeem → Scoped-Token `oh_…`.
5. **Klartext-Secret gelesen** (`GET /v1/secrets/<ref>/raw`, Fixture-Wert exakt zurück).
6. Zweite Registrierung `hermes-agent` → 200 (keine Kollisionsabwehr) → Drop-GET/POST dauerhaft 500 (siehe M-01).
7. Approval-Attribution landete auf einem Squatting-`telegram`-Principal (synthetischer Bridge-Name ebenso squatbar; `service.ensure_channel_approver` sucht per Namens-Lookup).

**Reproduktion:** `bash /opt/data/sec-audit/rerun.sh /opt/data/sec-audit/t_squat.py` → 17/17 PASS.

**Auswirkung:** Unauthentifizierter Angreifer stiehlt Secrets im Drop-Flow vollständig; alle darauf aufbauenden Grants/Scopes sind kompromittiert.

**Remediation:** (a) `name` als UNIQUE in `principals` + 409 bei Kollision; (b) Registrierung für `agent`/`service` authentifizieren (Invite-Token oder Bootstrap-Secret); (c) `_lookup_principal`/`_find_or_create_owner` kollisionsrobust machen (siehe M-01); (d) Rate-Limit auf Registrierung (siehe M-06).

---

### H-01 — Hoch: Unauthentifizierte Principal-Registrierung + Self-Minting von Grants

**Quelle:** T1 F-01 (Rootcause) + T2 [HIGH]. **Ort:** `POST /v1/principals` (kind=agent/approver/service) ohne Bearer.

**Beschreibung:** `POST /v1/principals` ist ohne Bearer erreichbar und gibt sofort ein `ohp_`-Token. Jeder Erreichter des Servers kann beliebige Principals anlegen — die Voraussetzung für K-01 und K-02 sowie für Resource-Exhaustion. Selbst registrierte Principals sehen fremde Handoffs zwar nicht (Filter `requester_principal_id`), aber sie können Requests EINREICHEN und (s. K-01) genehmigen; `kind` wird frei vom Client gesetzt.

**Reproduktion/PoC:**
```bash
curl -X POST http://127.0.0.1:8020/v1/principals -H 'Content-Type: application/json' \
  -d '{"name":"x","kind":"agent"}'   # → 200 mit ohp_-Token
```
Im Audit-Lauf: mehrere fremde Registrierungen ohne Vorbesitz; Audit-Flut pro Registrierung (Storage-DoS + Audit-Vergiftung).

**Auswirkung:** Unbegrenzte Identitäts-Fabrik; jeder Endpoint mit Principal-Semantik wird erreichbar; DB-Bloat; Wurzel beider Kritischen Findings.

**Remediation:** Registrierung an Owner-Approval koppeln (nur über `/owner/drop`-Session oder admin-tokenisiert) oder `OH_DISABLE_REGISTRATION=1`-Flag (fehlt in v0.1); `kind` serverseitig verifizieren; Rate-Limit auf `/v1/principals`.

---

### H-02 — Hoch: Drop-Token + Approve/Deny-Signaturen im Access-Log; Sig-Links sind bearer-Credentials ohne Timestamp/Nonce

**Quelle:** T1 F-02 + F-03, T2 [HIGH] „Bearer-Secrets im URL-Query-String“. **Ort:** Uvicorn-Access-Log (protokolliert vollständigen Query-String, Log-Mode 644); `bridges/signing.py` (`sign_action` = `HMAC-SHA256(secret, "<handoff_id>:<action>")`, kein Zeitstempel/Nonce); `api/handoffs.py` approve/deny akzeptieren `?sig=` ohne Bearer.

**Beschreibung:** Die Drop-URL `…/owner/drop?t=…` und die Approve-URL `…/approve/<id>?sig=…` werden als URL-Query-Parameter übertragen; uvicorn loggt jede Request-Zeile inkl. Query-String ungeschwärzt. Nachweis aus dem Audit: Drop-Token 1× im Log, Approval-Signaturen 13× in einem einzelnen Testlauf (`server.log` / `server-extra.log`). Zusätzlich sind die Sig-Links das *einzige* Genehmigungsgate (kein zweiter Faktor, keine Principals-Bindung): `OH_APPROVER_PRINCIPAL_ID` ist nur die Actor-Identität der Telegram-Bridge, keine Erzwingung am Sig-Approve-Endpunkt (`service.resolve_approver`: Sig ist vollwertiger Bearer-Ersatz).

**Auswirkung:** Wer Logs lesen kann (Log-Aggregatoren, `docker logs`, Backup, Mitleser auf Shared-Hosting): erlangt das langlebige Drop-Token (Secrets droppen, phishingartige Approve-Links) und kann pending Requests genehmigen/ablehnen — legitime Approves können überholt (Race) werden, womit die Diebstahlkette K-02 auch ohne Squatting abschließbar ist. Link-Weitergabe (E-Mail-Forwarding, Referrer, Browser-Verlauf, Proxy-Logs) hat dieselbe Wirkung.

**Reproduktion/PoC:** `grep "GET /owner/drop?t=" /opt/data/sec-audit/server.log`; `grep -c "sig=" /opt/data/sec-audit/server-extra.log`.

**Remediation:** (a) Tokens/Sig NIE als Query-Parameter, sondern Header/POST-Body; (b) Access-Log-Redaction für `/owner/drop` + `?sig=` (uvicorn-Filter) oder `--no-access-log`; (c) Timestamp + Nonce in die Signatur (`<handoff_id>:<action>:<exp>:<nonce>`, Server speichert genutzte Nonces); (d) Approve an einen authentifizierten Approver-Principal binden; (e) Approve nur per POST mit CSRF-Schutz; (f) Token-Rotation/Expiry; Log-Mode 600.

---

### H-03 — Hoch: serveo-Tunnel terminiert TLS an der Edge — Betreiber sieht Klartext

**Quelle:** T2. **Ort:** Deployments-Doku/empfohlenes Tunnel-Setup (`ssh -R 80:127.0.0.1:<port> serveo.net`).

**Beschreibung:** Ein serveo.net-Tunnel terminiert TLS an serveo's Edge; der Server-Betreiber sieht den kompletten Klartext-Traffic. Durch den Tunnel fließen im Test: Drop-Token im Query-String, Approval-Signatur im URL-Query, `hs_`-Codes und der **Secret-Klartext im POST-Body** beim raw fetch sowie `ohp_`-Tokens. Serveo gibt zusätzlich einen `Serveo-Agent-Ip`-Header zurück, der die Egress-IP des Agenten leakt. **Free-Tier-Expiry empirisch bestätigt:** Tunnel-Log `Forwarding … expired: anonymous tunnels last 10 minutes` → danach 502.

**Reproduktion/PoC:** Eigener Tunnel (Hostname-Muster `<hash>-<escaped-egress-ip>.serveousercontent.com`); Roundtrips `/healthz`→200, `/owner/drop` ohne Token→401, `/owner/drop?t=…`→200, `/docs`→404; Header `Server: uvicorn`, `Serveo-Agent-Ip: <egress-ip>`.

**Auswirkung:** Wer die serveo-Edge kontrolliert (Betreiber, Kompromittierung, rechtlicher Zugriff), sieht ALLE Secrets und Tokens im Klartext und kann Active-Manipulation betreiben. Free-Tier: ~10-Min-Expiry, Hostname-Rotation, keine Access-Logs/SLA — unzuverlässig für alles außer Wegwerf-Demos.

**Remediation:** Für Produktivbetrieb KEINE anonymen Gratis-Tunnel. Entweder (a) eigener Tunnel mit eigenem TLS (Caddy/nginx + Let's Encrypt), (b) Reverse-Proxie mit eigenem Zertifikat, (c) VPN (WireGuard/Tailscale), oder (d) nur SSH-Port-Forward. Nie Secrets über einen Tunnel schicken, dessen Edge man nicht kontrolliert.

---

### H-04 — Hoch: Jeder registrierte Principal kann das gesamte Audit-Log exportieren

**Quelle:** T1 F-04. **Ort:** `api/audit.py` — `GET /v1/audit` prüft nur Bearer-Gültigkeit, keine Rolle; `kind` wird bei der Registrierung frei vom Client gesetzt (`PrincipalIn.kind`).

**Beschreibung/Beweis:** `svc` (selbstregistriert, `kind=service`) → **13 Events aller Principals** (`principal.register`, `handoff.request`, `handoff.approve`, `handoff.redeem`, `secret.fetch`, `secret.store`, `grant.mint` …); `bob` (human) → nur 3 eigene. Die Audit-Spur ist für jeden Unauthentifizierten lesbar, der sich einfach als `service` registriert (H-01).

**Auswirkung:** Vertraulichkeit der Audit-Spur entfällt; Metadaten über alle Secrets/Flows (key_name, requester, Zeitpunkte) für Angreifer sichtbar — Recon für K-02/K-01.

**Remediation:** `GET /v1/audit` auf Admin-/Service-Rolle beschränken, die NICHT per Selbstregistrierung erlangbar ist (H-01); `kind` serverseitig verifizieren.

---

### H-05 — Hoch: Principal-Tokens ohne Ablauf, Revoke oder Rotation

**Quelle:** T2. **Ort:** `models.py` (Principal: nur id/kind/display_name/token_hash — kein Expiry-Feld); CLI `openhandoff` kennt nur `register|revoke|pull|doctor|serve|mcp` (kein rotate/revoke-principal); REST ohne `DELETE /v1/principals/<id>`.

**Beschreibung:** `ohp_`- und `oh_`-Tokens haben kein Ablaufdatum und keinen Revoke-/Rotate-Endpoint. Ein geleaktes Principal-Token bleibt **dauerhaft** gültig; die einzige „Rotation“ wäre DB-Surgery. (Im Gegensatz dazu sind `hs_`-Codes kurzlebig und einmalig — gut.)

**Auswirkung:** Ein einmal geleaktes `ohp_` (via Log, Tunnel, Backup) ist permanent gültig und umgeht alle Rotationserfordernisse; verschärfend in Kombination mit K-01/K-02.

**Remediation:** Token-Expiry (TTL) für Principal-Tokens + Revoke-Endpoint/CLI; Rotation nur mit auditierbarem Admin-Pfad.

---

### M-01 — Mittel: Dauerhafter Drop-Flow-DoS durch doppelte Principal-Namen

**Quelle:** T1 F-05. **Ort:** `bridges/ownerdrop.py:100-101` — `_lookup_principal` nutzt `one_or_none()`.

**Beschreibung/Beweis:** Nach der zweiten Registrierung von `hermes-agent` (K-02): `sqlalchemy.exc.MultipleResultsFound` → **HTTP 500 auf GET und POST `/owner/drop`**. Jeder Unauthentifizierte kann diese Duplikate beliebig oft anlegen → der Owner-Drop ist dauerhaft und remote deaktivierbar, ohne dass der Owner etwas tun muss. Dieselbe Anfälligkeit gilt für den synthetischen `telegram`-Bridge-Principal (500 in der Bridge).

**Remediation:** `first()` + explizite Kollisionsbehandlung oder UNIQUE-Constraint (K-02a); `.limit(2)`-Abfrage, die Mehrfachtreffer meldet.

---

### M-02 — Mittel: `fnmatch`-Scope-Eskalation via Glob-Metazeichen in `key_name`

**Quelle:** T1 F-06. **Ort:** `api/auth.py` — `grant_covers_key` mit `fnmatch.fnmatchcase(grant_scope, f"read:{key_name}")`; `key_name` nur Längenprüfung 1–200, keine Zeichensatz-Validierung.

**Beschreibung/Beweis:** Secret `WILD?KEY` → Handoff → Redeem → Grant `read:WILD?KEY`. Ein zweites, fremdes Secret `WILDXKEY` wurde mit demselben Token gelesen → **200**. `?` und `*` in key_name werden als Platzhalter ausgewertet; auch dokumentierte `read:PREFI…*`-Scopes erben dieses Verhalten.

**Remediation:** `key_name` auf `[A-Za-z0-9_.:-]` beschränken ODER exaktes Matching (`==`) statt `fnmatch` für handoff-mintete Grants; Wildcards nur für explizit mintete Admin-Scopes.

---

### M-03 — Mittel: Master-Key-Rotation zerstört alt-verschlüsselte Secrets (kein Re-Wrap)

**Quelle:** T1 F-07 + T2 [MEDIUM] (dedupliziert). **Ort:** `crypto.py` (DEK mit Master-Key gewrappt, keine Versions-/Key-ID-Spalte), `config.py:61-79` (`decode_master_key`: nur Längenprüfung 32 B, keine Entropie-/Placeholder-Prüfung).

**Beschreibung/Beweis:** Secret unter Key K1 verschlüsselt → Neustart mit K2 → `GET raw` → **500** (InvalidTag; keine Internals geleakt ✓) → Neustart mit K1 → wieder 200. Es gibt kein Re-Wrap, keine Key-Version, keinen Migrationspfad: Ein Key-Wechsel zerstört alle bestehenden Secrets (Datenverlust bis zum Restore). Zusätzlich wird ein *schwacher, gültiger* Key warnungsfrei akzeptiert (der `.env.example`-Placeholder `CHANGE_ME…` scheitert zwar an der 32-Byte-Prüfung — fail-closed ✓).

**Auswirkung:** Ein „sicherer“ Master-Key-Wechsel (z. B. nach Kompromittierungsverdacht) macht alle Secrets unlesbar — operativ oft nicht akzeptabel, daher wird Rotation im Feld vermieden.

**Remediation:** Key-ID/Version pro Envelope + Re-Wrap-Tool (`openhandoff rotate-key` / `rewrap --old-key … --new-key …`); Warnung bei Known-Weak-Keys (Minimum-Entropy-Check).

---

### M-04 — Mittel: Owner-Drop umgeht den Notify-Fan-out (Webhook/Telegram)

**Quelle:** T1 F-08. **Ort:** `service.py:37` `create_request` ruft **kein** `notify_new_request`; nur der REST-Endpunkt `api/handoffs.py:86` fannt aus.

**Beschreibung/Beweis:** REST-Request → Webhook feuert ✓ (Payload wertfrei, Signatur verifiziert). **Owner-Drop-Request → 0 Webhook-Events** (3 s Wartezeit, Receiver aktiv).

**Auswirkung:** Ist Webhook/Telegram als Approval-Kanal konfiguriert, verpassen Approver alle Drop-Requests — der Owner muss den Sig-Link manuell weiterleiten, was die H-02-Exposition erhöht (Links wandern per Chat/Mail). Funktional + sicherheitsrelevant (Shadow-Flows).

**Remediation:** `notify_new_request(info)` in `service.create_request` ziehen (single choke point) oder in `ownerdrop.py:201` explizit aufrufen; Docstring in `bridges/notify.py` korrigieren.

---

### M-05 — Mittel: Keine Security-Header → Clickjacking der Drop-/Approve-Seiten

**Quelle:** T1 F-09 + T2 [LOW] (dedupliziert). **Ort:** global — keine Middleware setzt `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` (bestätigt für HTML- UND API-Responses).

**Beschreibung/PoC:** Da `frame-ancestors`/`X-Frame-Options` fehlen, kann die Drop-Seite (`/owner/drop?t=<token>`) bzw. die Approve-Seite in ein unsichtbares iframe einer Angreifer-Seite geladen werden (Overlay-Tarnung). Der Owner klickt getarnt — z. B. „Drop“ eines Secret, das der Angreifer per K-02 als `hermes-agent` registriert hat → die Kette wird opfer-interiert verschärft. Die Approve-Seite ist zusätzlich ein state-changing POST-Formular ohne CSRF-Token (Sig im Formular-Action ist der einzige Schutz — derselbe bearer wie H-02). Drop-Token in der URL ist zudem ein Referrer-Leak-Pfad. `Server: uvicorn` + `/healthz` leaken die Version.

**Remediation:** Minimum-Header-Set (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` bzw. CSP `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, HSTS hinter TLS); CSRF-Token für Confirm-Formulare; `server`-Header entfernen/minimieren.

---

### M-06 — Mittel: Keine Rate-Limits; unbounded Request-Sizes

**Quelle:** T1 F-10 + T2 [LOW] (dedupliziert).

**Beschreibung/Beweis:** Es existieren keine Rate-Limits. Analytische Bewertung (keine Lasttests >100 Requests): Drop-Token-Brute-Force und `hs_`-Brute-Force sind wegen 256-Bit-Entropie + konstant-time-Vergleich (`hmac.compare_digest`) + Expiry/Double-Redeem-409 **realistisch ausgeschlossen** ✓. Tatsächlich angreifbar: API-Missbrauch ohne Deckel — unbegrenzte Principal-Registrierungen (Storage-DoS + Audit-Flut-Amplifikation, H-01), unbegrenzte `POST /v1/secrets`/`/v1/handoffs`-Calls. Unbounded Sizes bewiesen: `POST /v1/secrets` akzeptierte **1 MiB** Value (200 OK); nur die Drop-Page hat `_MAX_VALUE = 65536` (`ownerdrop.py:42`); `reason`-Felder und Audit-`detail` ohne Length-Checks.

**Remediation:** Body-Size-Limit (z. B. 64 KiB) global (Middleware); Rate-Limit pro IP/Principal auf `/v1/principals`, `/owner/drop`, `/v1/handoffs`; Längenlimits für `reason`/`value` im Modell.

---

### M-07 — Mittel: Audit-Log-Lücken — Auth-Fehlschläge, Drop-Fehlschläge, keine IP, keine Tamper-Evidenz

**Quelle:** T2. **Ort:** `audit.py` / `api/audit.py`, `audit_events`-Schema.

**Beschreibung/Beweis:** State-Transitions werden gut erfasst, ABER: (1) 401er (fehlender/ungültiger Bearer) werden NICHT geloggt (~15 Auth-Fehlversuche → keine Audit-Einträge); (2) fehlgeschlagene Drop-Versuche (falscher/fehlender Token → 401) nicht; (3) Redeem abgelaufener/bereits eingelöster Codes nicht (nur `unknown_code`/`not_receiver`); (4) keine IP/User-Agent pro Event → keine Zuordnung/Forensik; (5) Audit liegt in derselben SQLite-DB ohne Hash-Chain — wer DB-Schreibzugriff hat, kann Events löschen/fälschen.

**Auswirkung:** Brute-Force-/Scanning-Aktivität bleibt unsichtbar; keine Quelle für Security-Monitoring; Audit nicht forensisch belastbar.

**Remediation:** Auth-/Drop-/Redeem-Fehlschläge mitloggen; IP/UA erfassen; append-only mit Hash-Chain oder externes Audit-Sink.

---

### M-08 — Mittel: Datei-Permissions — DB und Datenverzeichnis world-readable

**Quelle:** T2. **Ort:** Deployment-Dateisystem.

**Beschreibung/Beweis:** `.env` ist korrekt `600`. Aber: SQLite-DB hat Mode **644** (world-readable), Datenverzeichnis **755**, Access-Log **644**. Auf einem Shared-Host kann jeder lokale User die DB lesen (Envelope-Ciphertext, Token-Hashes, Audit-Daten; Token-Hashes sind hochentropisch, aber Ciphertext + Metadaten leaken).

**Remediation:** `umask 077` / `chmod 600` für DB + Logs, `chmod 700` fürs Datenverzeichnis; Startup-Check (wie beim Master-Key-File) auch für DB-Verzeichnis.

---

### M-09 — Mittel: Kein Backup-/Recovery-Konzept; DB-Pfad CWD-relativ

**Quelle:** T2. **Ort:** `openhandoff/config.py`, `bootstrap.sh`.

**Beschreibung:** Kein Backup-Tooling und kein Export der Secret-Materialien (by design). Bei DB-Verlust sind ALLE Secrets, Grants, Principals und das Audit unwiederbringlich weg. Der Default-DB-Pfad `sqlite:///./data/openhandoff.db` ist **relativ zum CWD** — startet man uvicorn aus einem anderen Verzeichnis, entsteht/nutzt man still eine ANDERE DB (stille Daten-Divergenz).

**Remediation:** Absoluten DB-Pfad erzwingen (oder dokumentieren); Backup-Anleitung (`sqlite3 .backup`) + getestete Recovery; optional `openhandoff backup`-Command.

---

### L-01 — Niedrig: 403/404-Enumeration-Oracle

**Quelle:** T1 F-11. **Beweis:** `GET /v1/handoffs/<id>`: unbekannt → 404, bekannt-fremd → 403; `GET /v1/secrets/<ref>/raw`: unbekannt → 404, bekannt-ohne-Grant → 403; Redeem unbekannter Code → 404.

**Auswirkung:** Existenz-Oracle für Handoff-UUIDs/Secret-Refs. Praxis-Risiko gering (hohe Entropie), aber Recon nach Leak möglich.

**Remediation:** Vereinheitlicht auf 404 für Nicht-Involved (oder dokumentierte bewusste Entscheidung beibehalten).

---

### L-02 — Niedrig: Non-ASCII-Drop-Token → 500 statt 401

**Quelle:** T1 F-12. **Beweis:** `GET /owner/drop?t=%C3%BC` → **500** (`hmac.compare_digest` wirft TypeError bei nicht-ASCII-Vergleich). Robustness-Bug, kein Leak im Body, Fehler-Pfad ohne Testabdeckung.

**Remediation:** Token vor Vergleich UTF-8-dekodieren/validieren oder `try/except TypeError → 401`.

---

### I-01 — Info: Ungesalzener SHA-256-Token-Hash

**Quelle:** T1 F-13. `tokens.py: hash_token` = ungesalztes SHA-256-Hex. Da alle Tokens 256-Bit-CSPRNG-Entropie haben, ist ein Rainbow-Angriff unrealistisch — unkritisch, solange keine extern erzeugten/schwachen Tokens akzeptiert werden.

---

### I-02 — Info: Docker-/Compose-Härtung

**Quelle:** T1 F-14. `Dockerfile`: `python:3.12-slim` ✓, non-root ✓. `docker-compose.yml`: `ports: "8000:8000"` bindet auf **alle** Interfaces (für Loopback-only-Annahme falsch → `127.0.0.1:8000:8000` oder Reverse-Proxie); `env_file: .env` (Secrets als Process-Env, nicht `secrets:`); **fehlen:** `read_only: true` + `tmpfs`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`. (Kein Docker-Daemon in der Sandbox → nur statisch bewertet.) Ergänzend aus T2: Der Server lauscht per Default auf `0.0.0.0` — in der Sandbox verifiziert, dass die Instanz über JEDE routbare Interface erreichbar ist; ohne Firewall/Proxy/VPN ist die Surface im lokalen Netz offen. **Remediation:** In Prod auf `127.0.0.1` binden und per Reverse-Proxie/VPN exponieren; Compose-Härtung wie oben.

---

## 4. Bereits behoben & verifiziert (keine Neumeldung)

Beide Audits haben positive Kontrollen verifiziert (T1: dynamisch auf :8010; T2: lokal + durch Tunnel auf :8020):

- **Docs-Gating (Commit `23b9f4d`): hält.** `/docs`, `/redoc`, `/openapi.json` → alle **404** (Default); Opt-in `OH_ENABLE_DOCS=1` → 200. ✓
- **`audit_events` wertfrei: empirisch bestätigt.** Alle Details nur Metadaten (`kind`/`reason`/`ref`/`key_name`); kein Fixture-Value in `audit_events` oder `handoff_codes`; `FORBIDDEN_DETAIL_KEYS` erzwingt das. Codes nur als `code_hash` + Envelope-Blob. ✓
- **Webhook-Payload wertfrei + signiert:** `X-OH-Signature: sha256=HMAC(secret, body)` verifiziert; kein `value` im Payload. ✓
- **XSS-Escaping korrekt** auf Drop-Result- und Approve-Seite (`html.escape`). ✓ (CSP-Defizit bleibt M-05.)
- **SQL-Injection: keine** — durchgängig parametrisierte ORM-Queries. ✓
- **Path-Traversal: keine** — kein Datei-Serving außer opt-in Docs; DB-Pfad nur aus Config. ✓
- **Fehlerbehandlung:** 500-Pfade leaken keine Stacktraces/Internals in Response-Bodies. ✓
- **State-Machine:** Double-Redeem → 409 ✓; expired Code → 410 ✓; expired Grant → 403 ✓; denied Request → Code withheld ✓; Approve-Sig-Replay nach Entscheidung → 409 ✓; `actor != requester` erzwungen ✓.
- **Kryptografie:** Envelope-Verschlüsselung AES-256-GCM mit DEK pro Secret korrekt; Tokens nur als SHA-256-Hash gespeichert; Drop-Token-Vergleich konstant-time (`hmac.compare_digest`) ✓.
- **MCP:** `POST /mcp` ohne Bearer → 401 ✓.
- **Dependencies:** `pip-audit` über alle Pins: „No known vulnerabilities found“ (cryptography 51.0.1, fastapi 0.168.4, starlette 1.11.2, pydantic 2.14.4, SQLAlchemy 2.1.10, uvicorn 0.58.0, httpx 0.29.0, python-multipart 0.0.37). ✓

---

## 5. Betriebs-Empfehlung Produktion (aus T2 übernommen)

1. **Kein anonymer Gratis-Tunnel.** Eigener Server mit Public-IP + eigenes TLS (Caddy/nginx + Let's Encrypt) ODER VPN (WireGuard/Tailscale). Uvicorn auf `127.0.0.1` binden, TLS am Reverse-Proxie terminieren.
2. **Critical/High-Fixes zuerst:** Owner-Prüfung bei approve/deny (sonst ist jedes bekannte Secret kompromittierbar), Registrierung absichern/deaktivieren, Principal-Token-Rotation/-Revoke.
3. **Secrets nie als Query-Parameter** (Drop-Token, Approval-Sig) → Header/Body; uvicorn-Access-Log aus oder Query-Masking; Log-/DB-Dateien `chmod 600`, Datenverzeichnis `700`, `umask 077`.
4. **Master-Key sauber halten:** `OH_MASTER_KEY_FILE` (Mode 600, wie erzwungen), Key-Escrow; das Re-Wrap-Tool abwarten, bevor rotiert wird (sonst Datenverlust).
5. **Backups + Recovery:** regelmäßiges `sqlite3 .backup` + offsite-Kopie, Recovery getestet; absoluten DB-Pfad setzen (kein CWD-Relativpfad).
6. **Netz-Härtung:** Firewall allowlist für /v1/* (nur bekannte Clients), Rate-Limit auf Registrierung, `server`-Header minimieren, Security-Header (CSP, X-Frame-Options, Referrer-Policy, HSTS).
7. **Audit-Monitoring:** Auth-/Drop-/Redeem-Fehlschläge mitloggen (aktuell Lücke), IP/UA erfassen, append-only/Hash-Chain oder externes Audit-Sink.
8. **Docs in Prod deaktiviert lassen** (`OH_ENABLE_DOCS` weglassen) — bereits Default.
9. **Nur für Demo/MVP** ohne echte Secrets; für echte Secret-Übergabe erst nach Behebung von K-01/K-02/H-01–H-05.

---

## 6. Priorisierte Remediation (Roadmap für Folge-Karten)

1. **K-01/K-02/H-01 (sofort):** Owner-Prüfung bei approve/deny; UNIQUE auf `principals.name`; authentifizierte Registrierung für `agent`/`service`; `_lookup_principal` kollisionsrobust (deckt auch M-01).
2. **H-02 (sofort):** Log-Redaction für `?t=…` und `?sig=…` + Timestamp/Nonce in Action-Signaturen; Approve an Approver-Principal binden; Tokens aus Query-Parametern nehmen.
3. **H-03:** Eigenes TLS/VPN statt anonymem Tunnel (Betriebs-Doku + Compose-Anpassung).
4. **H-04/H-05:** Audit-Export rollenpflichtig; Principal-Token-TTL + Revoke/Rotate.
5. **M-02/M-03/M-04:** key_name-Zeichensatz, Key-Rotation (Version + Re-Wrap), Notify-Fan-out in `service.create_request` ziehen.
6. **M-05/M-06/M-07/M-08/M-09/I-02:** Header-Middleware, Body-/Rate-Limits, Audit-Lücken schließen, File-Permissions, Backup-Konzept + absoluter DB-Pfad, Compose-Härtung.
7. **L-01/L-02/I-01:** 404-Hygiene vereinheitlichen, non-ASCII-Token-Handling, Doku-Hinweis zum ungesalzenen Hash.

---

## 7. Reproduktion & Artefakte

```bash
# T1-Checks (Audit-Instanz, Loopback-only, frische DB pro Lauf via rerun.sh):
bash /opt/data/sec-audit/rerun.sh /opt/data/sec-audit/t_squat.py   # 17/17
bash /opt/data/sec-audit/rerun.sh /opt/data/sec-audit/t_flow.py    # 29/29
python3 /opt/data/sec-audit/t_extra.py                             # 15/15
python3 /opt/data/sec-audit/dbdump.py                              # DB-Inspektion
.venv/bin/pip-audit                                                # Deps
```

Beweis-Artefakte (nur Nicht-Secret-Identifikatoren und Fixture-Werte): `/opt/data/sec-audit/server.log` (Drop-Token-Leak + MultipleResultsFound-Traceback), `server-extra.log` (sig=-Leaks), DB-Backups `openhandoff.db.*.bak`, T2-Scripts `e2e_flow.py`/`surface_audit.py`/`audit_inspect.py` (ebenfalls unter `/opt/data/sec-audit/`).

---

*Alle in diesem Dokument genannten `sref_`/UUIDs/Präfixe sind Nicht-Secret-Identifikatoren; Token-/Key-Werte wurden nie im Klartext ausgegeben (`[REDACTED]`). Fixture-Werte (`fixture-*`) sind synthetische Testdaten.*