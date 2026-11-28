# Lock Guardrail

The **lock guardrail** is SAPMAP's scoping primitive: operator-marked systems are **excluded from every automated contact path** — scanning, probing, RFC, vulnerability checks, exploitation, propagation — while still rendering normally on the map, in diffs and in the engagement report.  It is how you carve out-of-scope hosts, Cloud Connectors and BTP subaccounts *before* discovery runs, and keep them out of everything that follows.

It is a **scoping guardrail**, not a security control.  An operator can restart the process and lift any lock from the GUI — like [Read-Only Mode](Read-Only-Mode), the point is to make accidents impossible, not to resist a determined user.

## What gets locked, what stays visible

A lock quarantines the **host**, not a single SID.  On a shared box every co-located SAP system, Host Agent, SCC and planted user is covered automatically — a sibling unlocked SID on the same OS could re-touch the quarantined host (GW SAPXPG RCE / 10KBLAZE / dpmon / Host-Agent sapadm shell all run OS commands), so SAPMAP intentionally resolves at box granularity.  BTP subaccounts are keyed by UUID, since a subaccount has no host.

On a locked entity:

- ✅ Visible on the map, in the inventory panel, in state diff and in the engagement report
- ✅ Cached topology, prior findings, cached trust edges, chain analysis
- ✅ Loot-only actions (Analyse Password Policy, Decrypt SSFS, online hash lookup) that read already-collected artifacts without re-touching the box
- ✅ Impact view (`/api/node/<sid>/impact`) — a read over the graph SAPMAP has already built
- ❌ Every HTTP route that contacts the target (RFC, SOAP, SAPControl, HTTP probe, SAPXPG, BTP region API, SCC admin API, the pre-scan port probe)
- ❌ Any in-process selection loop — AutoPwn, Auto-Propagate, every **Check all …** action, propagation spray

Blocked HTTP routes return **`423 Locked`** with `{"error":"host_locked", "message":"…"}`; blocked in-process actions log a `🔒 Blocked <action> — host <h> is LOCKED` line to the operator console.

## In the GUI

Every lockable entity gets a padlock badge on the map (left side of the node, opposite the pwned tag) and a **Locked** row in its details panel showing the recorded reason.

**Right-click to lock or unlock:**

| Entity | Menu label |
|---|---|
| SAP node | **🔒 Lock Host (exclude from contact)** / **🔓 Unlock Host (requires reason)** |
| Host Agent | Same labels — the agent and every co-located SAP node share one lock |
| Cloud Connector | **🔒 Lock (exclude from contact)** / **🔓 Unlock (requires reason)** |
| BTP subaccount | Same labels — UUID-keyed |

**Right-click the map background → 🔒 Auto-Lock Whitelist…** opens the whitelist editor (add / remove a pattern live; retroactively auto-locks any already-discovered host that now matches).

Locking never cleans up planted artifacts.  If SAPMAP has created users, forged tickets or written destinations on the host, the lock dialog warns with a count — unlock, run **Cleanup** first, then re-lock.

## The auto-lock whitelist

A whitelist entry is a **host / domain / IP / CIDR pattern**.  A newly discovered host that matches is auto-locked on the spot, and the pre-scan filter refuses to even open a socket against it.  Rules persist on `SAPMAPState` and survive save / load.

The default seed covers SAP's own update & documentation hosts and the two AWS DNS zones that account for most "stray" cloud placeholders in a landscape discovery:

```
notesdownloads.sap.com
documents.support.sap.com
apps.support.sap.com
s3.amazonaws.com
ec2.amazonaws.com
```

Pattern semantics (one set of rules for lock records and for whitelist entries alike):

- **IP / CIDR** (`192.0.2.7`, `192.0.2.0/24`) — matches an IP host inside the network.  A hostname **never** matches an IP rule.
- **Hostname / domain** (`sap.example.net`, `example.net`) — **dot-anchored suffix**: `host == pattern` or `host` ends in `. + pattern`.  So `example.net` matches `api.example.net` but **not** `evilexample.net`.  An IP never matches a hostname rule.

The matcher walks every canonical host a node answers on — node-level hostname, per-instance hostnames, and reachable IPs (the self-reported / NAT `reported_ip` is excluded to avoid CIDR false-positives from Docker / proxy addresses).  Any match locks the whole box.

**Removing a whitelist entry never unlocks anything** — that would bypass the recorded-reason invariant.  It only stops future auto-(re)locks.

**Session rules vs permanent rules.**  Each whitelist entry lives in one of two places:

- **Session** (default) — stored on `SAPMAPState`, written into the engagement's `.sapmap` when you save.  Disappears when you load a different engagement or start fresh without `--load`.
- **Permanent / global** — also written to `states/.sapmap_lock_whitelist.json` (plain JSON, safe to inspect or edit), and merged into *every* state the application constructs.  Use permanent rules for your standing out-of-scope list (your lab's CIDRs, SAP's support domains, cloud providers you never want to touch) — they survive leaving and relaunching SAPMAP, independent of which engagement file you load.  In the GUI, tick **Make permanent across all SAPMAP sessions** next to the Add button.  Permanent rows render with a small `global` badge in the whitelist editor.

**Auto-relock.**  The auto-lock funnel runs on *every* (re)discovery, not just the first one.  A host manually unlocked for a one-off action re-locks on the next scan if its canonical hosts still match a whitelist rule.  To make an unlock stick, remove the matching whitelist rule *and* unlock the host — the order is yours.

## Locking, unlocking, and the audit log

- **Locking takes an optional reason.**  The host-scoped manual lock accepts (and recommends) a free-text reason for team traceability.
- **Unlocking requires a non-empty reason** — the `/unlock` endpoints return `HTTP 400` on a blank reason, and every lift appends to `state.unlock_log` with the reason, the operator name (when set), and an ISO timestamp.
- Lock records carry `{host, reason, auto, whitelist_pattern, locked_at, locked_by}`; BTP subaccount records carry `{uuid, reason, locked_at, locked_by}`.  Unlock entries carry `{host|"BTP:<uuid>", reason, at, by}`.  All are plain JSON in the `.sapmap` state file.

## Cloud & relay

Cloud Connectors and BTP subaccounts don't flow through the central node-scoped gate, so each contact route guards itself in-handler:

- **SAP Cloud Connector** — host-scoped like Host Agent.  The five active admin routes (`probe_creds`, `pull_mappings`, `probe_mappings`, `extract_keystore`, `download_user_hashes`) refuse on a locked host.  `analyse_pp`, `decrypt_ssfs` and `lookup_hashes_online` stay available — they read loot or call hashes.com, not the connector.
- **BTP subaccount** — UUID-keyed, since the region API host is shared across all subaccounts in the region.  The destination-pull chokepoints resolve the subaccount UUID from the destination-token claim *offline* (no network) **before** any region-API contact.  `/api/btp/enumerate` stays open — region-wide enumeration is discovery, which the guardrail never blocks.

A manual lock on any co-located entity (SAP node ↔ Host Agent ↔ SCC on the same box) lands on all of them via the host matcher.  A BTP subaccount lock is independent — subaccounts have no host for the whitelist to match, so BTP lives on manual locks only.

## HTTP API

| Route | Method | Purpose |
|---|---|---|
| `/api/node/<sid>/lock` | POST | Lock a SAP node's host — body `{reason, by}` |
| `/api/node/<sid>/unlock` | POST | Unlock — body `{reason, by}`; blank reason → 400 |
| `/api/hostcontrol/<host>/lock` | POST | Lock a Host Agent box |
| `/api/hostcontrol/<host>/unlock` | POST | Unlock |
| `/api/scc/<host>/lock` | POST | Lock a Cloud Connector box |
| `/api/scc/<host>/unlock` | POST | Unlock |
| `/api/btp/subaccount/<uuid>/lock` | POST | Lock a BTP subaccount |
| `/api/btp/subaccount/<uuid>/unlock` | POST | Unlock |
| `/api/locks` | GET | Everything quarantined — `locked_hosts`, `locked_btp_subaccounts`, `lock_whitelist`, `unlock_log` |
| `/api/lock_whitelist` | GET / POST / DELETE | List rules; add one (`{pattern}`); remove one (`{pattern}`) |

Every lock / unlock / whitelist route is itself passive — editing a safety control stays reachable from a locked host, the same way the read-only-mode gate exempts its own toggle.

## Driving it from a script

Eight actions in the [scripted scenarios](Scripted-Scenarios) runner:

```yaml
# Pre-register two CIDRs + the SAP support DNS zone before any scan.
# `scope: global` persists to states/.sapmap_lock_whitelist.json, so
# the rule applies to every future launch without re-loading this
# playbook.  Omit `scope` (or pass `session`) for a one-engagement rule.
- action: lock_whitelist_add
  pattern: 192.0.2.0/24
  scope: global
- action: lock_whitelist_add
  pattern: 2001:db8::/32
- action: lock_whitelist_add
  pattern: notesdownloads.sap.com

# Scan.  The pre-scan filter drops anything matching the whitelist
# before parse_targets resolves it, so a locked host never sees a probe.
- action: scan
  targets: 192.0.2.0/23

# Manually quarantine one specific system.
- action: lock_host
  target: PRD
  reason: "owner declined testing for this engagement"
  by: alice

# ... later, with a recorded reason:
- action: unlock_host
  target: PRD
  reason: "scope expanded in change CR-4821"
  by: alice
```

Full action catalogue:

| Action | Target | Body |
|---|---|---|
| `lock_host` / `unlock_host` | SAP node SID | `reason`, `by` |
| `lock_scc` / `unlock_scc` | SCC host (IP or hostname) | `reason`, `by` |
| `lock_btp_subaccount` / `unlock_btp_subaccount` | Subaccount UUID | `reason`, `by` |
| `lock_whitelist_add` / `lock_whitelist_remove` | — | `pattern`, `scope` |

`scope` on the whitelist verbs is `session` (default), `global` (persistent across sessions, dotfile-backed), or `all` (session *and* the persistent dotfile).  The server defaults to `session` on **both** add and remove — a `remove` that must also strip the persistent copy needs an explicit `scope: 'all'` or `scope: 'global'`.  You can also use the shorthand `global: true` on either verb.  The GUI **Remove** button sends `scope: 'all'`.

Every unlock verb requires a non-empty `reason` — a script with a blank reason fails the step, not the run.

## Via MCP

The [MCP server](MCP-Server) exposes the guardrail as eight tools:

| Tool | Args |
|---|---|
| `list_locked()` | — returns locked hosts, locked subaccounts, whitelist rules and the unlock audit log |
| `lock_host(sid, reason, by)` | — host-scoped lock of a SAP node |
| `unlock_host(sid, reason, by)` | — `reason` required |
| `lock_scc_host(host, reason, by)` | — URL-encodes `host` |
| `unlock_scc_host(host, reason, by)` | — `reason` required |
| `lock_btp_subaccount(uuid, reason, by)` | — UUID-keyed |
| `unlock_btp_subaccount(uuid, reason, by)` | — `reason` required |
| `lock_whitelist(action, pattern, scope)` | — `action` is `'list'` (default) \| `'add'` \| `'remove'`; `scope` is `'session'` \| `'global'` \| `'all'` |

`list_locked()` is safe to call from any agent, including a fully read-only session — it's a straight read over `SAPMAPState`.

## In the engagement report

Both the markdown and self-contained HTML [engagement report](Reports-and-Diffs) carry a **🔒 Scoping & the host-lock guardrail** section (and a TOC anchor `sec-lock-guardrail`), rendered only when something is actually locked.  It is four tables:

1. **Locked hosts** — host, reason, source (`manual` vs `auto-lock`, with the matching whitelist pattern shown inline for auto-locks), who locked it, when
2. **Locked BTP subaccounts** — UUID, reason, by, at
3. **Auto-lock whitelist rules** — the rules that were in effect when the report was generated
4. **Unlock audit log** — every lift, in chronological order, with the recorded reason

A **Hosts quarantined** KPI card sits alongside the headline numbers.  The landscape SVG snapshot marks quarantined nodes with a 🔒 badge so a reviewer can read the scope straight off the picture.

## Enforcement layers

The guardrail lives in one policy module — `modules/core/sapmap_lock.py` — and bites in six places.  No single network chokepoint exists in SAPMAP (around 120 scattered `socket.connect` sites), so enforcement happens where the target is in hand:

1. **HTTP `before_request` gate (default-deny)** — every `/api/node/<sid>/…` route against a locked host returns `423 Locked` unless the route is on the explicit passive allowlist (lock / unlock, viewer reads, loot-only).  An un-reviewed GET fails closed *and* fails a durable CI invariant, so a new read route cannot silently leak contact.
2. **In-process selection loops** — AutoPwn, `exploit.propagate_all`, the eleven `/api/actions/check_all_*` routes, and the password-spray target matrix all funnel through `actionable_nodes(state)` / `is_locked(state, node)`.  A locked host is dropped from the target set before any work begins.
3. **Body-keyed BTP routes** — `test_destination`, `pull_destinations_for_token`, `create_user_on_target`, and the cert-auth auto-sweep resolve the target from the request body (or the destination-token claim, offline) and refuse when the mapped node or BTP subaccount is locked.
4. **Create-then-probe** — `/api/node/add` adds the node to the inventory *first*, then skips the RFC_SYSTEM_INFO enrichment probe if the host is locked.  Visible on the map, no live contact.
5. **Cloud / relay contact routes** — SCC active routes and BTP destination-pull routes each guard themselves in-handler (the central node-gate can't see them; they key on `<host>` and `<uuid>`).  The classification set (`SCC_ACTIVE_HOST_ROUTES`, `BTP_ACTIVE_UUID_ROUTES`) is the single source of truth, pinned by the completeness test.
6. **Pre-scan filter** — `filter_scan_targets` runs on every first-contact entry (GUI scan route, CLI `--targets`, and the SAProuter internal scan), dropping literal whitelisted hostnames **before** DNS resolution and then any resolved IPs that are locked or match a CIDR rule.  A whitelisted host never sees a port probe.

A durable CI invariant enumerates the Bottle routing table on every test run and refuses to let an un-classified contact route merge — the guardrail cannot silently drift as the codebase grows.

---

*All IPs, SIDs and hostnames in the examples above (PRD, `192.0.2.0/24`, `sap.example.net`, …) are generic placeholders.  Replace with the values from your authorized engagement.*
