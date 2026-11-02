# Read-Only Mode

`--read-only` turns SAPMAP into a **viewer** — discovery, vulnerability
checks, chain analysis, and report export still run; every action that
would touch a target system, dump credentials, or plant persistence is
refused.  Intended for blue-team / SOC engineers, defensive research,
customer demos, training, and any scenario where accidental clicks on
an "Exploit" button must be impossible.

```bash
python3 sapmap.py --read-only                                # GUI + read-only
python3 sapmap.py --read-only --no-gui --targets 10.0.0.0/24 # CLI scan, no exploits
python3 sapmap.py --read-only --mcp                          # MCP viewer for LLM agents
python3 sapmap.py --read-only --script scripts/scan_only.yaml # refuses if script has destructive steps
```

## What you'll see

- A boxed **READ-ONLY MODE — exploits disabled** banner after the
  DISCLAIMER at startup
- A green **READ-ONLY** pill next to the ⚡ SAPMAP logo in the top bar
- The Actions menu loses AutoPwn / Auto-Propagate / Cleanup All
- Node context menu hides the entire **Exploitation**, **Data Extraction**,
  **Cloud Connector**, **RanSAPware**, and **Cleanup** submenus
- SCC context menu keeps only "View SCC Details" and "Remove from Map"
- BTP context menu hides both mint-token entries
- Evasion submenu keeps the Tier 1 probes and Tier 3 discovery reads
  but hides every Tier 3 mutation
- Scanning submenu keeps the pre-auth vulnerability checks but hides
  actions that require an RFC login (Analyse User Capabilities,
  Retrieve Client Roles, Check Default Accounts)

![Read-only mode](images/landscape.jpg)

*Read-only mode: the green **READ-ONLY** pill sits beside the SAPMAP logo (top-left). Every destructive action is disabled, while discovery, vulnerability checks, chain analysis, and report export keep working.*

## What still works

- All discovery: port scan, RFC_SYSTEM_INFO pre-auth leak, SAPControl
  SOAP, `/sap/public/info`, SCC fingerprint, wdisp/admin, RECON /
  ICMAD / GW / MS / 31324 vulnerability checks
- All chain / trust analysis and ATT&CK coverage
- Report export (Engagement Report Markdown + HTML), JSON export,
  Diff Two Runs, save / load state
- Local map metadata edits (add system, set SID / type / DB / OS /
  SAProuter, provide/remove credentials in the local store)
- MCP read tools (`get_landscape`, `scan_network`, `probe_system`,
  `check_vulnerability`, `get_findings`, `get_attack_chains`,
  `get_system_detail`, `business_impact`, `export_report`, `save_state`,
  `add_system`)

## Authentication (`--auth`)

By default SAPMAP runs its GUI server with **no authentication**, bound to `127.0.0.1` — fine for the local pywebview window or an SSH tunnel.  When you serve SAPMAP to others over the network (the server-side scenario in [issue #40](https://github.com/SecuritySilverbacks/SAPMAP/issues/40)), pass `--auth` to gate the HTTP GUI behind **HTTP Basic authentication**.  `--auth` is strictly opt-in — without it nothing changes.

**Backends** (`SAPMAP_AUTH_BACKEND = pam | static | auto`, default `auto`):

- **`pam`** — authenticate against Linux / Active-Directory accounts through PAM (the *domain-joined access only* path).  Needs `python-pam` (`pip install python-pam six`) and a PAM stack that includes the domain modules (SSSD).  Access is an explicit **allowlist** of logins (no AD group required); PAM's account phase enforces SSSD host-access control and account expiry.  Nothing here stores passwords — AD remains the authority.
- **`static`** — a single `SAPMAP_USER` / `SAPMAP_PASSWORD` (a random password is generated and printed if unset).
- **`auto`** — `pam` if `python-pam` is importable, else `static`.

**Who is allowed in (pam):** set `SAPMAP_AUTH_USERS` (comma-separated logins; `*` = any account PAM accepts), or edit `ALLOWED_USERS` in `modules/core/sapmap_auth.py`.  An empty allowlist refuses to start rather than expose every domain account.  Names match case-insensitively and accept `DOMAIN\user` / `user@domain` forms.

| Environment variable | Default | Purpose |
|----------------------|---------|---------|
| `SAPMAP_AUTH_USERS` | — | Comma-separated allowlist (replaces `ALLOWED_USERS`; `*` = any) |
| `SAPMAP_AUTH_MAX_FAILURES` | 5 | Failed attempts per user before a **local** lockout.  Keep **below** the AD lockout threshold so the local `429` trips first and shields the domain account |
| `SAPMAP_AUTH_LOCKOUT` | 300 | Local lockout seconds |
| `SAPMAP_AUTH_CACHE_TTL` | 300 | Seconds to cache a successful login (0 = a PAM round-trip per request) |
| `SAPMAP_AUTH_EXCLUDE` | — | Comma-separated URL path prefixes left open (e.g. `/health`) |
| `SAPMAP_AUTH_REALM` | `SAPMAP` | Browser prompt realm |
| `SAPMAP_AUTH_PAM_SERVICE` | `sapmap`/`login` | PAM service name |
| `SAPMAP_AUTH_DISABLE` | — | Truthy → bypass auth entirely (even with `--auth`) |
| `SAPMAP_AUTH_DEBUG` | — | Truthy → log denial reasons + PAM codes |

**Caveats:**

- Pair `--auth` with **`--browser`** (or a reverse proxy).  The embedded pywebview window cannot answer a Basic-auth prompt, so auth is for the browser / served-to-others scenario.
- HTTP Basic is **cleartext** (base64, not encrypted).  Put **TLS** in front (reverse proxy) or keep the server on loopback / behind an SSH tunnel — otherwise a domain password is readable on the wire, and a scanner feeding failed logins into AD can lock out a colleague's account (the local lockout mitigates this; keep it below the AD threshold).
- `--no-gui` (CLI scans) and the MCP stdio server are unaffected — `--auth` only wraps the HTTP GUI.

```bash
# Domain-joined Linux host, served to the team over an SSH tunnel
export SAPMAP_AUTH_USERS="alice,bob@corp.example"
python3 sapmap.py --auth --browser --host 127.0.0.1
# colleagues: ssh -L 8080:127.0.0.1:<port> host, then browse http://localhost:8080
```

## Enforcement layers

- **Backend** — a Bottle `before_request` hook in `sapmap_gui.py`
  matches every request against a `WRITE_ROUTES` frozenset (~45 routes)
  and refuses with `403 {"error":"read_only_mode","message":...,"route":...}`
- **Frontend** — every destructive control carries a `write-op` class;
  CSS rule `body.read-only .write-op { display: none !important; }`
  hides them the moment the frontend polls `/api/mode` at boot
- **MCP** — write-side tools cache the server's mode at first call
  and return a helpful `"ERROR: SAPMAP is running in --read-only mode…"`
  reply instead of surfacing an HTTP 403
- **Script runner** — refuses to start any `--script` run that
  contains steps in `DESTRUCTIVE_ACTIONS`, listing each offender by
  index and action name

Read-only mode is a **UX + API guardrail**, not a security control.
An operator can restart the process without `--read-only` at any time.
For proper role separation across users, wait on the domain-joined
auth work planned in [issue #38](https://github.com/kloris/SAPMAP/issues/38).

---
