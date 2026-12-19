# WebSocket RFC

**Issue:** [#305](https://github.com/SecuritySilverbacks/SAPMAP/issues/305)

SAP's **WebSocket RFC** (SAP's own term: *WebSocket Remote Function Call*; SM59 destination type `W`; JCo property `jco.client.type=W`) carries RFC payload inside binary WebSocket frames on an HTTPS/WSS connection to the ABAP Platform's Internet Communication Manager (ICM). It lets RFC traverse the same internet infrastructure as any other HTTPS traffic — reverse proxies, Web Dispatcher, BTP edge — **replacing the classic 33NN gateway + SAProuter transport**.

Introduced in **ABAP Platform 1909 FPS00** (SAP_BASIS 754 SP0 + SAP_KERNEL 777 PL0) per [SAP KBA 3333728](https://userapps.support.sap.com/sap/support/knowledge/en/3333728).

SAPMAP ships **pre-authentication detection** of this capability. Authenticated wsRFC calls delegate to `saprfclib`'s native WebSocket support in a follow-up PR.

## Why it matters

A system that exposes `/sap/bc/rfc` is reachable for RFC **even when the classic 33NN gateway port is firewalled** — which is the *common* corporate deployment, where ICM HTTPS is published through a reverse proxy but the raw gateway port is not. SAPMAP flagging a wsRFC endpoint on an otherwise-unreachable system means the operator has a transport that trusted-RFC and SAProuter scans would never surface.

## Operator prerequisites

Pre-auth **detection** (the HTTP Upgrade probe) runs on every scan with zero configuration — it ships a verdict on every ICM-bearing node and needs nothing on the target side. But before authenticated wsRFC calls (Test Connection, capability analyser, SXPG via OS Console / File Browser, LPE, user creation, …) actually work, three gates all have to be open:

### 1. SAPMAP side — opt the node into wsRFC

By default (as of PR #323) SAPMAP routes every authenticated call over classic CPIC on the 33NN gateway, even on nodes where the wsRFC probe reports `confirmed_wsrfc`. To flip a specific node onto wsRFC:

- **Right-click the node → *Enable wsRFC for this host***
- Or REST: `POST /api/node/<SID>/set_wsrfc_override` with `wsrfc_opt_in=true`

When wsRFC is live the status bar logs `WSRFC transport active (endpoint=wss://…/sap/bc/rfc)` on every call. To pin a host back on classic CPIC permanently, right-click → *Disable wsRFC for this host* instead (`wsrfc_disabled=true`); the two flags are mutually exclusive (PR #324).

### 2. TLS — accept the ICM cert

Production ICM certs are chained to a public CA and verify out of the box. **Lab and dev systems** usually serve a self-signed cert on the ICM HTTPS port, which the Python `ssl` module rejects by default. When that happens the Test Connection modal fails with a TLS handshake error (not an RFC error). To bypass cert validation on a specific lab node:

- **Right-click the node → *Set wsRFC TLS Verify → False*** — the status bar logs `wsRFC TLS verify set to False ⚠ INSECURE — only for lab self-signed certs` so the operator sees the downgrade in the session log.
- Or REST: `POST /api/node/<SID>/set_wsrfc_override` with `wsrfc_tls_verify=false`

SAPMAP **never** auto-downgrades TLS — the same principle as memory [`btp_tls_certifi_238`](https://github.com/SecuritySilverbacks/SAPMAP/pull/239) for BTP. The operator has to flip the switch per-node and SAPMAP logs the downgrade on every subsequent wsRFC call.

### 3. Server side — the three SAP-side prerequisites

#### 3a. Profile parameter `rfc/websocket/external_active = 1`

The kernel refuses wsRFC sign-ons for external callers unless this is set to `1`. Common lab default on new installs is `2` (restricted), which lets RFC_PING succeed but rejects authenticated logons with `Name or password is incorrect (repeat logon)` — even with correct credentials. Set it in the instance profile (RZ11 for a dynamic change, or the profile file for a persistent one) and restart the ICM.

| Value | Meaning |
|---|---|
| `0` | wsRFC disabled entirely |
| `1` | wsRFC enabled for external clients ← **required for SAPMAP** |
| `2` | wsRFC enabled but restricted (fails authenticated logon from external callers) |

#### 3b. ICF node `/sap/bc/rfc` active

Via SICF, ensure the `/default_host/sap/bc/rfc` service node is active. If it is not, the probe already reports `icf_node_disabled` (HTTP 404 with `x-sap-icm-err-id`) and you have a crisp operator action.

#### 3c. UCON **WebSocket RFC** scenario — populate the FM allowlist

wsRFC has its **own** UCON scenario (SAP Help: *Unified Connectivity → WebSocket RFC scenario*), **separate** from the classic CPIC-RFC scenario. An FM whitelisted on the CPIC scenario is **blocked** over wsRFC until it is explicitly added to the WebSocket-RFC scenario. If you only populated the CPIC scenario, every SAPMAP authenticated-wsRFC call will fail with either:

- a `UCON RFC Rejected; CPROG:PYTHON DEST:<dest> PARTNER:<host>` ABAP exception surfaced as a soft error, or
- a `WebSocket closed by peer (code 1001)` transport error (the kernel can also drop the WS session after rejecting an FM — same root cause, different surface).

**Full inventory** — every FM any SAPMAP code path invokes against an authenticated RFC target (`SAP_UCON_TRANSACTIONS` → *Phase 2* → add FM). This is enumerated directly from the repo, not inferred: every row cites `file:line`. Group `metadata-bootstrap` is saprfclib's internals — saprfclib auto-dispatches these on *every* authenticated session regardless of what SAPMAP asks for, so a missing row here will fail the next real call (not Test Connection, which caches), exactly the shape of the S4H / kernel 916 incident where `RFC_GET_STRUCTURE_DEFINITION` was absent and the WS session got closed with code 1001.

**Group 1 — metadata-bootstrap (saprfclib internals; required for every authenticated wsRFC session)**

| FM | SAPMAP call site(s) | Why wsRFC needs it |
|---|---|---|
| `RFC_PING` | `sapmap_rfc.py`, `sap_ticket_propagate.py:350`, `sap_tms_propagate.py:355`, `sap_transport_import.py:1014`, `sapmap_lpe.py:444` | SAPMAP uses it as a connectivity probe; essential for "Test Connection" and LPE buffer refresh |
| `RFC_GET_FUNCTION_INTERFACE` | `sap_tms_propagate.py:2249`, `sapmap_evasion_tier3.py:322` + saprfclib internal | saprfclib's primary metadata path — auto-called on every typed `.call()` unless cached |
| `RFC_GET_STRUCTURE_DEFINITION` | saprfclib internal (auto-dispatched per structure referenced) | **Most commonly forgotten.** Resolves the layout of every table/struct referenced in the FM's parameter list (`TAB512`, `RFCCBWHITELIST_TAB`, `RFCSNCPARA`, …). Without this, 90% of authenticated SAPMAP operations fail |
| `RFC_METADATA_GET` | saprfclib internal (connection.py:4105, 6802) | Newer consolidated metadata path; saprfclib falls through to it when `RFC_GET_FUNCTION_INTERFACE` is unavailable. Allowlist to cover both paths |
| `DDIF_FIELDINFO_GET` | `sapmap_rfc.py:7052`, `sap_ransapware.py:124` + saprfclib internal | DDIC field-info lookups (SAPMAP's OA2C mining + saprfclib for unknown types) |
| `STFC_CONNECTION` | saprfclib canonical healthcheck | Allowlist anyway — some SAP-side pre-flight tooling (SMGW, SM59 Test Connection) uses it, and future paths may reach for it |
| `BAPI_TRANSACTION_COMMIT` | `sapmap_exploit.py:2960, 5867`, `sapmap_lpe.py:505, 652` + saprfclib on `.commit()` | Required after every write-path BAPI |
| `BAPI_TRANSACTION_ROLLBACK` | saprfclib on error cleanup | Unwinds failed update tasks |
| `SYSTEM_RESET_RFC_SERVER` | saprfclib on session teardown (connection.py:275) | Protocol-level reset; usually transparent to UCON (handled below the application dispatcher), but safe to allowlist |

**Group 2 — discovery / reconnaissance (read-only)**

| FM | SAPMAP call site(s) | What it does |
|---|---|---|
| `RFC_SYSTEM_INFO` | `sapmap_rfc.py:1430, 1660, 1773, 5093`, `sapmap_exploit.py:7861`, `sapmap_gui.py:16645` | SID / kernel / codepage fingerprint on every authenticated logon |
| `RFC_GET_SYSTEM_INFO` | `sapmap_rfc.py:3855, 3926` | Distinct SM59-destination variant (takes `DESTINATION=`) |
| `RFC_READ_TABLE` | `sapmap_rfc.py:5041`, `sap_ransapware.py:154`, `sap_tms_propagate.py:1542`, `sapmap_impact.py:135`, `sapmap_ucon.py:134`, `sap_rfc_ctypes.py:753, 917` | Workhorse for `RFCDES`, `USR02`, `TOJT`, `SNCSYSACL`, `OA2C_*`, `TPFLAGS`, `AGR_USERS`, `UST04`, … |
| `GET_TABLEBLOCK_COMPRESSED_RFC` | `sapmap_rfc.py:6224` | 4th-tier `RFCDES` fallback (compressed; bypasses `RFC_GET_FUNCTION_INTERFACE` when it is blocked) |
| `/SDF/RFC_CHECK` | `sapmap_rfc.py:3526, 3901` | Primary SM59 Test-RFC probe |
| `IWB_SHE_RFCDESTINATION_CHECK` | `sapmap_rfc.py:5002` | SM59 probe fallback |
| `DEST_CHECK_CONNECTION` | `sapmap_rfc.py:3643, 3812` | Maps SM59 destination → remote SID, bounded 20s |
| `CNV_MBT_SHELL_GET_CLIENTS` | `sapmap_rfc.py:7601` | Client-list enumeration (CNV tool) |
| `FUNCTION_EXISTS` | `sapmap_rfc.py:3243`, `sap_tms_propagate.py:2218`, `sapmap_evasion_tier3.py:310` | Capability-analyser FM-availability probe |
| `TH_GET_PARAMETER` | `sapmap_telemetry.py:199`, `sapmap_ucon.py:88`, `sapmap_evasion_baseline.py:548`, `sapmap_evasion_tier3.py:55` | Reads kernel profile params (`login/*`, `rfc/*`, `auth/*`, `snc/*`) for the profile audit |
| `PFL_GET_SINGLE_PARAMETER` | `sap_profile_check.py:726` | Fallback profile-parameter reader |
| `ICM_GET_INFO` | `sap_profile_check.py:430` | ICM port/service enumeration |
| `RSPO_R_SAPGPARAM` | `sap_tms_propagate.py:1592` | Reads profile params like `DIR_TRANS` (transport directory) |
| `BAPI_USER_GET_DETAIL` | `sapmap_exploit.py:2677`, `sapmap_rfc.py:2068, 2786, 3002` | User enumeration + SAP_ALL probe; also SAPMAP's logon-validator — called on every "Test Credentials" |
| `SUSR_SUIM_API_RSUSR050_USER` | `sapmap_rfc.py:2729` | SUIM-based SAP_ALL probe (fallback when `RFC_ABAP_INSTALL_AND_RUN` is blocked) |
| `BAPI_COMPANY_GETLIST` | `sap_rfc_ctypes.py:20` | Smoke-test FM in the ctypes backend; may fire from the Tier-3 FM-availability probe |

**Group 3 — user management (mutating; allowlist deliberately per capability)**

| FM | SAPMAP call site(s) | Capability |
|---|---|---|
| `BAPI_USER_CREATE1` | `sap_soap_rfc.py:15` | ⚠ Creates the SAPMAP user |
| `BAPI_USER_DELETE` | `sapmap_rfc.py:2980` | Undo path |
| `BAPI_USER_CHANGE` | `sapmap_rfc.py:2920` | Password reset of an existing SAPMAP user |
| `BAPI_USER_UNLOCK` | `sapmap_rfc.py:2891` | Unlock after lockout |
| `BAPI_USER_PROFILES_ASSIGN` | `sapmap_rfc.py:2944, 3152`, `sapmap_exploit.py:2935, 5844` | ⚠ Assigns `SAP_ALL` / `SAP_NEW` — the privilege-escalation primitive |

**Group 4 — exploit (OS exec / ABAP RCE / destination mutation / OPSEC)**

| FM | SAPMAP call site(s) | Capability |
|---|---|---|
| `SXPG_STEP_XPG_START` | `sapmap_rfc.py:8182` | **Authenticated OS-command execution — the FM that File Browser + OS Console use over wsRFC.** If you want those two capabilities working, this is the one you cannot skip |
| `DEST_RFC_TCPIP_CREATE` | `sapmap_rfc.py:8074` | ⚠ Creates `SAPMAP_<SID>_GW` sapxpg destinations (auth RFC path to the GW chain) |
| `DEST_RFC_TCPIP_DELETE` | `sapmap_rfc.py:7872` | Destination teardown counterpart |
| `RFC_ABAP_INSTALL_AND_RUN` | `sap_tms_propagate.py:828, 1047, 1360, 1459, 1884`, `sap_tms_probe.py:1464`, `sap_http_via_dest.py:594` | ⚠ Writes & executes an ABAP report on the remote (TMS chain, SecStore mining, cert-auth destination probing). `TMS_MGR_*` and `SSFC_BASE64_ENCODE` run **inside** that report, below UCON's dispatcher gate — only the outer FM needs to be allowlisted. **Verified blocked over wsRFC on S4H / kernel 916 (2026-12-19)** — SecStore Method 1 and the cert-auth kernel-proxy probe (`call_via_destination`) both surface as `WebSocket closed by peer (code 1001)` when this FM is absent from the WebSocket-RFC scenario |
| `/SAPDS/RFC_ABAP_INSTALL_RUN` | `sapmap_rfc.py:2669, 2825, 3241, 3253, 3426` (probed), `sapmap_secstore.py:1445, 1529` | ⚠ SAP Data Services variant of `RFC_ABAP_INSTALL_AND_RUN`. SAPMAP's `_run_abap_program` probes `RFC_ABAP_INSTALL_AND_RUN` first and falls through to this one — on S4H / kernel 916 the fallback succeeded (SecStore Method 3) where the classic form was UCON-blocked. Whitelist both for maximum resilience |
| `BAPI_XMI_LOGON` | `sap_tms_propagate.py:1085`, `sapmap_rfc.py:5182` | XBP interface session start (TMS propagation **and** RSRFCCHK destination retrieval) |
| `BAPI_XMI_LOGOFF` | `sap_tms_propagate.py:1310`, `sapmap_rfc.py:5295` | XBP interface session end |
| `BAPI_XBP_JOB_OPEN` | `sap_tms_propagate.py:1099`, `sapmap_rfc.py:5201` | Create a batch job |
| `BAPI_XBP_JOB_ADD_ABAP_STEP` | `sap_tms_propagate.py:1112`, `poc_remote_abap_exec.py:102`, `sapmap_rfc.py:5212` | Add an ABAP step (`RSBDCOS0`, `ARFC_*`, `RSRFCCHK`) |
| `BAPI_XBP_JOB_CLOSE` | `sapmap_rfc.py:5221` | Close the batch job before dispatching. **Missed in earlier allowlists** — surfaced in the S4H / kernel 916 operator log (2026-12-19) where RSRFCCHK destination retrieval hit `UCON RFC Rejected; CPROG:PYTHON DEST:s4hanadev_S4H_00` after `BAPI_XMI_LOGON` succeeded |
| `BAPI_XBP_JOB_START_IMMEDIATELY` | `sap_tms_propagate.py:1127`, `sapmap_rfc.py:5229` | Fire the batch job |
| `BAPI_XBP_JOB_STATUS_GET` | `sap_tms_propagate.py:1144`, `sapmap_rfc.py:5240` | Poll completion |
| `BAPI_XBP_JOB_JOBLOG_READ` | `sap_tms_propagate.py:1169` | Read job runtime log (TMS propagation — parses the `RESULT_SUBRC` line) |
| `BAPI_XBP_JOB_SPOOLLIST_READ` | `sapmap_rfc.py:5266` | Read the batch job's spool output. **Missed in earlier allowlists** — without it, the RSRFCCHK destination-retrieval flow finishes the job but can't read what the job printed, so SAPMAP silently falls through to the `RFC_READ_TABLE` RFCDES fallback instead of the authoritative RSRFCCHK parse |
| `TH_POPUP` | `sap_ransapware.py:293` | Push SAPGUI popup (ransapware demo) |
| `TH_CHANGE_PARAMETER` | `sapmap_evasion_baseline.py:680` | ⚠ Dynamic profile-parameter mutation (Tier-3 evasion) |

**Group 5 — audit / OPSEC (post-exploitation; mix of read and mutating)**

| FM | SAPMAP call site(s) | Capability |
|---|---|---|
| `RSAU_GET_AUDIT_CONFIG` | `sapmap_evasion_baseline.py:336` | Read audit baseline (legacy) |
| `RSAU_API_GET_AUDIT_CONFIG` | `sapmap_evasion_baseline.py:486` | Read audit baseline (new API) |
| `RSAU_API_GET_PROFILE` | `sapmap_evasion_baseline.py:578`, `sapmap_evasion_tier3.py:405` | Read SAL profile (new API) |
| `RSAU_UPD_AUDIT_CONFIG` | `sapmap_evasion_baseline.py:370` | ⚠ Primary SAL filter-slot disable path |
| `RSAU_API_SET_PROFILE` | evasion tier-3 fallback | ⚠ Disk-persisting SAL filter mutation |

### Paste-ready flat list for UCONCOCKPIT

Every FM from the five groups above, sorted alphabetically — paste into `SAP_UCON_TRANSACTIONS` / *Phase 2* add-list. Leading-slash FMs (`/SAPDS/RFC_ABAP_INSTALL_RUN`, `/SDF/RFC_CHECK`) sort under `S` here because the leading slash follows sort order in most UCON screens; in `SAP_UCON_TRANSACTIONS` itself they appear in the raw lexical position (`/S…`) — add them exactly as written below and the UI will accept either form:

```
BAPI_COMPANY_GETLIST
BAPI_TRANSACTION_COMMIT
BAPI_TRANSACTION_ROLLBACK
BAPI_USER_CHANGE
BAPI_USER_CREATE1
BAPI_USER_DELETE
BAPI_USER_GET_DETAIL
BAPI_USER_PROFILES_ASSIGN
BAPI_USER_UNLOCK
BAPI_XBP_JOB_ADD_ABAP_STEP
BAPI_XBP_JOB_CLOSE
BAPI_XBP_JOB_JOBLOG_READ
BAPI_XBP_JOB_OPEN
BAPI_XBP_JOB_SPOOLLIST_READ
BAPI_XBP_JOB_START_IMMEDIATELY
BAPI_XBP_JOB_STATUS_GET
BAPI_XMI_LOGOFF
BAPI_XMI_LOGON
CNV_MBT_SHELL_GET_CLIENTS
DDIF_FIELDINFO_GET
DEST_CHECK_CONNECTION
DEST_RFC_TCPIP_CREATE
DEST_RFC_TCPIP_DELETE
FUNCTION_EXISTS
GET_TABLEBLOCK_COMPRESSED_RFC
ICM_GET_INFO
IWB_SHE_RFCDESTINATION_CHECK
PFL_GET_SINGLE_PARAMETER
RFC_ABAP_INSTALL_AND_RUN
RFC_GET_FUNCTION_INTERFACE
RFC_GET_STRUCTURE_DEFINITION
RFC_GET_SYSTEM_INFO
RFC_METADATA_GET
RFC_PING
RFC_READ_TABLE
RFC_SYSTEM_INFO
RSAU_API_GET_AUDIT_CONFIG
RSAU_API_GET_PROFILE
RSAU_API_SET_PROFILE
RSAU_GET_AUDIT_CONFIG
RSAU_UPD_AUDIT_CONFIG
RSPO_R_SAPGPARAM
/SAPDS/RFC_ABAP_INSTALL_RUN
/SDF/RFC_CHECK
STFC_CONNECTION
SUSR_SUIM_API_RSUSR050_USER
SXPG_STEP_XPG_START
SYSTEM_RESET_RFC_SERVER
TH_CHANGE_PARAMETER
TH_GET_PARAMETER
TH_POPUP
```

### Minimum viable (17 FMs — reconnaissance + File Browser + OS Console)

If you don't want to enable the mutation surface yet, this is the smallest allowlist that still gives SAPMAP a working authenticated-wsRFC session plus the File Browser + OS Console capabilities verified live on S4H / kernel 916:

```
# metadata bootstrap (saprfclib needs these on EVERY auth call)
RFC_PING
RFC_GET_FUNCTION_INTERFACE
RFC_GET_STRUCTURE_DEFINITION
RFC_METADATA_GET
DDIF_FIELDINFO_GET
STFC_CONNECTION
BAPI_TRANSACTION_COMMIT
BAPI_TRANSACTION_ROLLBACK

# baseline reconnaissance (what every SAPMAP session does on first logon)
RFC_SYSTEM_INFO
RFC_READ_TABLE
BAPI_USER_GET_DETAIL
FUNCTION_EXISTS
TH_GET_PARAMETER

# SM59 Test-RFC / destination enumeration
/SDF/RFC_CHECK
DEST_CHECK_CONNECTION
RFC_GET_SYSTEM_INFO

# authenticated OS exec (File Browser + OS Console — your use case)
SXPG_STEP_XPG_START
```

**Chicken-and-egg warning for UCON POC-disable:** if the WebSocket-RFC scenario itself blocks `TH_CHANGE_PARAMETER`, you can't disable UCON over wsRFC. Prefer CPIC for that specific chain when both transports are reachable (see also the compatibility matrix below).

### Field-verified incident log — S4H / kernel 916 (2026-12-19)

A full post-exploit cascade on a kernel-916 S4H with wsRFC + UCON (classic CPIC scenario populated, WebSocket-RFC scenario sparse) surfaced exactly which chains break and which have working fallbacks. Use this as the operator's reference for "what will degrade silently if I skip these FMs":

| Capability | FM blocked | Fallback that kicked in | Operator impact |
|---|---|---|---|
| SecStore Method 1 (SSFS via ABAP) | `RFC_ABAP_INSTALL_AND_RUN` | Method 2 (SXPG OS read) → Method 3 (`/SAPDS/RFC_ABAP_INSTALL_RUN`) succeeded | **Full recovery** — SecStore decrypted, 54 RFC destination passwords harvested |
| RFC connection retrieval (RSRFCCHK) | `BAPI_XBP_JOB_OPEN` (post-`BAPI_XMI_LOGON`) | `RFC_READ_TABLE` on RFCDES → 45 connections recovered | **Full recovery** — connection graph complete |
| Cert-auth destination probing (`call_via_destination` → kernel-proxy GET) | `FUNCTION_EXISTS` + `RFC_ABAP_INSTALL_AND_RUN` | **None** — the probe is 100% ABAP-based | **Hard break** — 6 cert-auth destinations all surfaced as `WebSocket closed by peer (code 1001)`, zero visibility into mTLS trust posture |
| Gateway SAPXPG bind/reverse shell | not UCON-gated (NI protocol, not RFC) | n/a | **Works unchanged** — all 17 chunks of Copy Fail LPE delivered, root obtained |

**Takeaway:** the SecStore and RFCDES chains will always recover from an incomplete wsRFC UCON allowlist because SAPMAP carries multi-method fallback chains. The cert-auth kernel-proxy probe does not — it has exactly one path (`_run_abap_program` which requires `FUNCTION_EXISTS` + one of the two INSTALL_AND_RUN variants). If you populate only the 17-FM minimum-viable list and don't add `RFC_ABAP_INSTALL_AND_RUN` + `/SAPDS/RFC_ABAP_INSTALL_RUN` + `FUNCTION_EXISTS`, cert-auth trust evaluation will come back empty and look like a clean posture when it isn't.

### Diagnosing a wsRFC failure in two steps

1. **Capture a wire trace** (saprfclib ≥ 0.2.5 instruments wsRFC — earlier releases produced header-only trace files):

   ```bash
   export SAPMAP_SAPRFCLIB_TRACE=/tmp/sapmap_traces
   mkdir -p /tmp/sapmap_traces
   # then repro the failure in SAPMAP; one .trc file lands per RFC connection
   ```

   The trace contains full RFC payload in both directions with passwords (tag `0x0117`) and logon tickets (`0x0670`) zeroed by saprfclib 0.2.4+.

2. **Grep the trace for `UCON`** — the kernel's rejection message (`UCON RFC Rejected; CPROG:PYTHON DEST:<dest> PARTNER:<host>`) is sent **in the response payload** of the first FM the scenario blocks. The FM name immediately before that frame tells you what to add to the scenario. The `CPROG:PYTHON` suffix is saprfclib identifying itself — if your UCON setup also filters by client program name, that's the identifier to whitelist.

The classifier verdicts are:

| Verdict | Meaning |
|---|---|
| **Reachable** (TLS or plain) | HTTP 101 Switching Protocols with a crypto-valid `Sec-WebSocket-Accept` per RFC 6455. wsRFC is live on this port. |
| Impostor WS | HTTP 101 but the Accept hash is wrong — not a real WebSocket server |
| ICM refused upgrade | HTTP 400 / 426; usually `icm/HTTP/support_websocket_upgrade=FALSE` ([SAP KBA 2562895](https://userapps.support.sap.com/sap/support/knowledge/en/2562895)) |
| ICF node disabled | HTTP 404 with `x-sap-icm-err-id` — the SICF node for `/sap/bc/rfc` is deactivated |
| Not wsRFC | ICM answered on this port but not with a WS 101 |
| No ICM port | The node has no `icm_http` / `icm_https` / `wd_http` / `wd_https` / `java_http` / `java_https` label on any instance |
| Probe error | Network / TLS failure (connection refused, handshake failure, etc.) |

## Detection

Pre-authentication, read-only, one HTTP `GET` per candidate port per node. TLS is auto-detected (try `wss://`, fall back to `ws://` on `SSL: WRONG_VERSION_NUMBER` only — other TLS failures are not retried over plain). No credentials sent.

Scanner-side implementation: [`modules/protocols/sap_wsrfc_probe.py`](https://github.com/SecuritySilverbacks/SAPMAP/blob/main/modules/protocols/sap_wsrfc_probe.py) — pure stdlib (`socket` + `ssl` + `hashlib` + `base64`), no new dependencies. Wired into **three** parallel scan sinks:

- `fast_scan_host` — probes each ABAP/Java/dual-stack node right after node construction
- `_sapology_system_to_node` — the deep-scan bridge enriches SAPology's output
- `scan_host_via_saprouter` — the probe tunnels HTTP + TLS Upgrade over NI_RAW_IO so SAProuter-routed targets get the capability stamp too

### Trigger

| Where | How |
|---|---|
| Right-click on a node | *Scanning → Check WebSocket RFC Endpoint* |
| Right-click on empty canvas | *Check All WebSocket RFC Endpoints* (sweep every ICM-bearing node) |
| AutoPwn | Priority 2d enrichment — on by default (`AutoPwnConfig.scan_wsrfc`), does NOT bump `node_had_vuln` because wsRFC availability is a transport fact, not a vulnerability |
| Scripting | `check_wsrfc` / `check_all_wsrfc` verbs |
| MCP | `check_vulnerability` tool with `vuln="wsrfc"` (per-system) or `vuln="all_wsrfc"` (landscape) |

### The lab-resolved facts

The detection classifier was tuned against an authorised S/4HANA 1909 lab box. Non-obvious findings:

- **Service path** is `/sap/bc/rfc` on NetWeaver ≥ 7.54. Other `/sap/bc/*` candidates (`/sap/bc/wsrfc`, `/sap/bc/wsrfc_srv`, `/sap/bc/sapwsrfc`) all return HTTP 404 — SAP uses the shorter name. Operators can pin a non-default path per-node via `wsrfc_override` (see below) for proxies that rewrite the SICF path.
- The 101 arrives **without** a `WWW-Authenticate` challenge and **without** a `server: SAP…` header. ABAP authentication happens inside the WebSocket stream, not at the HTTP layer — so the valid `Sec-WebSocket-Accept` alone is the detection signature.
- `Sec-WebSocket-Protocol` is **not echoed** by SAP. Scanner probes omit the header; there is no subprotocol-based signature to tighten the detection.
- TLS is strongly recommended but not technically mandatory on-prem — a dev system may serve plain `ws://` over the ICM HTTP port.

## Detail panel

Opening a node's details shows a **WebSocket RFC** section (next to the SNC posture row) when the probe has run. It lists:

- the verdict (color-coded; green for TLS-confirmed, amber for plain `ws://` or `upgrade_denied`)
- the full endpoint URL
- the TLS version and cipher (when applicable) + cert SHA-256 fingerprint
- the operator override (if set)
- the number of ports probed
- *Re-probe* and *Set Override* buttons

## Operator override

If a reverse proxy / BTP edge rewrites `/sap/bc/rfc` to some other path, or if the wsRFC endpoint is on a host or port that doesn't appear as an ICM-labelled port on the node, you can pin an override.

**Right-click → Settings → Set WSRFC URL Override** — or scripting / MCP:

- A bare path like `/alternate/rfc` **replaces the path only**; the candidate list of ICM ports is kept.
- A full URL like `wss://proxy.example.com:443/alt/rfc` overrides host, port **and** path — the labelled ICM ports are ignored and only the override endpoint is probed.
- Empty string or `"-"` clears the override.

## Scripting

| Verb | Parameters | Effect |
|---|---|---|
| `check_wsrfc` | `target: <sid>` | Probe the ICM HTTP/HTTPS ports on this node |
| `check_all_wsrfc` | — | Sweep every non-SAProuter node on the landscape |
| `set_wsrfc_override` | `target: <sid>`, `wsrfc_override: <path or URL>` | Pin a non-default endpoint URL; `"-"` or empty clears |

Example — one scripted probe:

```yaml
- action: check_wsrfc
  target: S4H
```

Sweep + set an override for a system behind a rewrite proxy:

```yaml
- action: set_wsrfc_override
  target: S4H
  wsrfc_override: "wss://proxy.example.com:443/sap/bc/rfc"
- action: check_wsrfc
  target: S4H
```

None of these are confirm-gated (`DESTRUCTIVE_ACTIONS`) — the probe is a single read-only HTTP GET per port, the override is a config change, and the sweep hits only nodes already discovered.

## MCP

The existing `check_vulnerability` MCP tool gains two keys:

- `check_vulnerability(sid="S4H", vuln="wsrfc")` → per-system probe
- `check_vulnerability(sid="", vuln="all_wsrfc")` → landscape sweep

And `configure_system` gains a `wsrfc_override` kwarg with the same `"-"` clear-sentinel pattern as `gw_source_ip` and `snc_partnername`, plus a `wsrfc_tls_verify` toggle:

```python
configure_system(sid="S4H", wsrfc_override="wss://proxy.example.com:443/sap/bc/rfc")
# Toggle TLS cert verification for a lab target with a self-signed cert:
configure_system(sid="S4H", wsrfc_tls_verify="false")
# Clear the override:
configure_system(sid="S4H", wsrfc_override="-")
```

### Running OS commands over wsRFC

Once a node has a confirmed `/sap/bc/rfc` endpoint AND a verified ABAP credential, the `exec_command` tool can route SXPG over it:

```python
exec_command(sid="S4H", cmdline="whoami", method="wsrfc", confirm=True)
```

`method="wsrfc"` runs `SXPG_STEP_XPG_START` — the same FM `method="sxpg"` uses — but transports it over WebSocket RFC instead of the classic 33NN gateway. Same SAL footprint as the gateway-port SXPG path (it IS the same FM, just a different wire). Works on firewalled Java-only boxes where neither CPIC nor SOAP-RFC are reachable but the ICM is.

The dispatcher also auto-prefers wsRFC on `method="sxpg"` when the gateway port is unreachable from the SAPMAP host — so a scripted `sxpg` call transparently falls through to wsRFC on such a target without any code change.

## Engagement report

The MD + HTML engagement reports gain a **WebSocket RFC posture** section listing every probed system (scheme, endpoint, TLS cipher, operator override, verdict). A KPI line in the executive summary — "WebSocket RFC endpoints — N (reachable over HTTPS/WS — bypass of classic 33NN gateway path)" — fires when at least one system has a confirmed endpoint. Clean landscapes get neither.

## ATT&CK / compliance mapping

- ATT&CK: `recon.wsrfc_endpoint_check` → **T1082** (System Information Discovery), **T1046** (Network Service Discovery)
- Compliance: NIS2, ISO 27001

See [Detection & Defense](Detection-and-Defense).

## Capability floor and interop notes

- **Server-side minimum:** ABAP Platform 1909 FPS00 — SAP_BASIS 754 SP0 + SAP_KERNEL 777 PL0 (SAP KBA 3333728). Older ABAP systems do not serve wsRFC natively; SAP's recommended shim is SAP Business Connector (SAP_COM_0636 / Program ID CLOUD_SYSTEM_VIA_BC).
- **Authentication:** Basic HTTP over TLS using an SM59 "alias user" (NOT a normal ABAP user — see SAP KBA 3437405), or X.509 client cert mapped to ABAP via STRUST ([SAP KBA 3152253](https://userapps.support.sap.com/sap/support/knowledge/en/3152253)). SNC does **not** apply (SNC is CPIC-layer; wsRFC replaces the CPIC transport). SAProuter does **not** traverse wsRFC — the two transports are mutually exclusive.
- **UCON:** wsRFC has its **own** UCON scenario, separate from the classic CPIC-RFC scenario. A function module whitelisted for CPIC-RFC is blocked over wsRFC until explicitly added to the WebSocket-RFC scenario. This is the single most important operational difference for anyone writing exploit code that uses wsRFC as the transport.
- **Capability subset vs classic RFC:** no RFC callbacks, no `DESTINATION BACK`, no RFMs that drive SAPGUI, no tRFC/bgRFC. Classic synchronous `CALL FUNCTION '…' DESTINATION '…'` works exactly as on CPIC once UCON lets the RFM through.

## References

- SAP help page: *RFC Communication via WebSocket* — [51f1edadb2754e539f6e6335dd1eb4cc](https://help.sap.com/docs/ABAP_PLATFORM_NEW/753088fc00704d0a80e7fbd6803c8adb/51f1edadb2754e539f6e6335dd1eb4cc.html)
- SAP KBA 3333728 — version floor
- SAP KBA 3437405 — alias-user requirement
- SAP KBA 3152253 — X.509 configuration
- SAP KBA 2562895 — `forbidden protocol upgrade to websocket`
- SAP Note 2573881 — NW RFC SDK 7.50 release notes
- SAP developer tutorial — [`abap-websocket-rfc`](https://developers.sap.com/tutorials/abap-websocket-rfc.html)
- SAP community — [*WebSocket RFC — RFC for the Internet*](https://community.sap.com/t5/technology-blog-posts-by-sap/websocket-rfc-rfc-for-the-internet/ba-p/13502531)
- RFC 6455 — the IETF WebSocket protocol specification SAPMAP's probe implements
## Chain compatibility matrix

PR 4 of [#305](https://github.com/SecuritySilverbacks/SAPMAP/issues/305) audited every SAPMAP exploit, post-ex and data-extraction chain against the wsRFC capability floor (no callbacks, no tRFC, no SAPGUI RFMs, no `DESTINATION 'BACK'`). The cross-cutting result: **every authenticated-RFC primitive in SAPMAP funnels through a single `_get_connection(node, creds)` context manager**, which is exactly where PR 2 injects the wsRFC transport. A chain that reaches `_get_connection` auto-benefits — no per-call changes.

The matrix below gives per-chain verdicts. **WORKS** = wire-level compatible, routes over wsRFC through the PR 2 seam. **N_A** = chain doesn't speak RFC at all (raw CPIC, HTTP, direct DB driver, paramiko, ...). **PARTIAL** = seam-coverage gap or operator-posture question (not a wire-level block). **BLOCKED** = chain bypasses `_get_connection` and would need code changes to reach wsRFC-only targets.

### Authenticated RFC primitives

| Chain | Entry | Verdict | Notes |
|---|---|---|---|
| SXPG OS exec (`SXPG_STEP_XPG_START`) | `sapmap_rfc.execute_local_command` / `execute_remote_command` | **WORKS** | PR 2 lab-verified on NPL. Same FM as `method="sxpg"`. |
| BAPI user create (local) | `sapmap_rfc.create_user_via_bapi` | **WORKS** | DATS handled explicitly (issue #215 fix carries over). |
| Direct SAP_ALL LPE (`BAPI_USER_PROFILES_ASSIGN`) | `sapmap_lpe.lpe_bapi_profiles_assign` | **WORKS** | Headline LPE named in `CLAUDE.md`: opens `_get_connection` and assigns `[SAP_ALL, SAP_NEW]` in one sync BAPI. No callbacks, no dialog. The companion `webgui_rsbdcos0` LPE method is HTTP/dialog, not RFC — see the HTTP chain table below. |
| BAPI user create (remote via `CALL FUNCTION ... DESTINATION '<SM59>'`) | `sapmap_rfc.create_user_via_destination` | **WORKS** | The `DESTINATION 'X'` is forward-RFC on the source's own CPIC, **not** `DESTINATION 'BACK'`. The SAPMAP↔source leg is wsRFC-eligible. |
| `RFC_READ_TABLE` (ubiquitous read primitive) | `sapmap_rfc.read_table` | **WORKS** | Covers USR02, USRACL, STRUSTSSO2, TMSCSYS, TMSMCONF, DBCON, RSECTAB, RFCDES, ... Call-raw / TABLEBLOCK fallbacks inherit the seam. |
| `RFC_PING` / `RFCPING` | `sapmap_rfc.test_connection` (plus `sap_transport_import` post-import verify) | **WORKS** | Role-limited-user classification path backend-agnostic. `host_override` is a no-op on wsRFC (host comes from the parsed `wss://` endpoint). Also used as the sap_transport_import post-import verify (`sap_transport_import.py:1013`) to prove a SAPMAP-provided user transport actually created a logon-capable user. |
| `BAPI_USER_GET_DETAIL` | `sapmap_rfc.check_user_exists` / `get_user_details` | **WORKS** | PROFILES/ROLES nested tables returned in identical shape. Also called by the password-spray post-hit authority classifier (`sapmap_pwspray`) after a DIAG-sprayed credential hit — so a wsRFC-only target can still get classified after the spray's own DIAG transport lands. |
| `dpmon` virtual SAP\* activation (authenticated LPE) | `sap_dpmon_sapstar.activate_sap_star` driven via `execute_local_command` | **WORKS** | The caller-supplied `exec_fn` is `SXPG_STEP_XPG_START` — plain sync FM, not callback-driven. OTP line captured from LOG table. |
| UCON status probe | `sapmap_ucon.check_ucon_status` | **WORKS** | `TH_GET_PARAMETER` + `RFC_READ_TABLE` via seam. **See UCON-scenario caveat below.** |
| UCON POC disable (`TH_CHANGE_PARAMETER`) | `sapmap_ucon.poc_disable_ucon` | **WORKS** | Chicken-and-egg: if the wsRFC scenario itself blocks `TH_CHANGE_PARAMETER`, you can't disable UCON over wsRFC. Prefer CPIC for this chain when both are reachable. |
| SSFS SecStore decryption (RSECTAB mining) | `sapmap_secstore.extract_secstore` | **WORKS** | Five-method chain: all synchronous (`RFC_READ_TABLE`, `RFC_ABAP_INSTALL_AND_RUN`, `/SAPDS/RFC_ABAP_INSTALL_RUN`, SXPG fallback) via seam. |
| OA2C OAuth2 profile mining | `sap_oa2c.harvest_oa2c` | **WORKS** | `DDIF_FIELDINFO_GET` → `RFC_READ_TABLE` → `RFC_ABAP_INSTALL_AND_RUN` fallback — all sync, all via seam. |
| TMS topology discovery | `sap_tms_probe.probe_tms_topology` | **WORKS** | TMSCSYS/TMSMCONF reads + `BAPI_USER_GET_DETAIL` on TMSADM via seam. |
| USR02 hash dump | `sapmap_rfc.download_usr02_hashes` | **WORKS** | Primary `RFC_READ_TABLE`; SXPG DB-CLI fallback routes via seam but needs the loopback TCP/IP RFC dest `DEST_RFC_TCPIP_CREATE` — a kernel-side CPIC construct on the backend (independent of the client's wire). |
| Business-impact table harvest | `sapmap_impact` | **WORKS** | Shared `read_table` wrapper. |
| STRUSTSSO2 trust-graph reads | `sap_mysapsso2` / `sap_ticket_propagate` (via `RFC_READ_TABLE`) | **WORKS** | No dedicated `sap_strust.py` today; the reads are embedded in callers. |
| DBCON pivot — RFC discovery leg | `sap_dbcon_probe.read_dbcon` / `_read_dbcon_via_abap` | **WORKS** | Via seam. |
| TMS/CTS pivot (source leg) | `sap_tms_propagate._try_rfc_path_impl` | **WORKS** | `CTS_API_IMPORT_CHANGE_REQUEST`, `TMS_MGR_FORWARD_TR_REQUEST`, `TMS_MGR_IMPORT_TR_REQUEST`, `BAPI_XBP_*` — all sync, all via seam. Source→target TMSADM hop is source-internal CPIC (independent). |
| Trusted-RFC user propagation | `sapmap_exploit.propagate_from_node` / `propagate_all` | **WORKS** | Always carries explicit creds (secstore-decrypted) — does NOT rely on SMT1/SMT2 trust-seal semantics, so the "trust does not extend to wsRFC" SAP Help caveat does NOT bite today. |
| SM59 discovery (XBP `RSRFCCHK` + RFCDES fallback) | `sapmap_rfc.retrieve_rfc_connections` | **WORKS** | `BAPI_XMI_LOGON` + BTC job + `RFC_READ_TABLE` — all sync, all via seam. |
| SSH-lateral OS-exec harvest (SXPG branch) | `sap_ssh_lateral.ssh_harvest` via `_make_exec_fn("sxpg")` | **WORKS** | The GW SAPXPG branch is raw CPIC (independent); the `cve31324` branch is direct HTTPS (independent); only the SXPG branch rides the seam. |
| BTP → on-prem credential fan-out | `sap_btp.link_destinations_to_onprem` + downstream RFC on target | **WORKS** | `link_destinations_to_onprem` writes credentials to `target_node.credentials`; the actual logon flows through `_get_connection(target_node, creds)` → seam. |
| Impact / OA2C / SecStore ABAP-report fallbacks | `RFC_ABAP_INSTALL_AND_RUN` / `/SAPDS/RFC_ABAP_INSTALL_RUN` | **WORKS** | One-shot synchronous report dispatch, tabular return. Also the transport for the DBTABLOG post-hoc purge (`sap_dbtablog_purge.purge_dbtablog`) Tier-3 cleanup primitive — the RFC branch inherits the seam; its GW-SAPXPG → hdbsql sibling is N_A (raw CPIC). |
| RanSAPware ABAP table encryption / popup | `sap_ransapware.encrypt_table` / `decrypt_table` / `send_ransom_popup` | **WORKS** | 5 `_get_connection` sites invoking `DDIF_FIELDINFO_GET` (field enumeration), `RFC_READ_TABLE` (row count), `TH_POPUP` (ransom popup to every active user), and `RFC_ABAP_INSTALL_AND_RUN` (ZSAPMAP_ENC / ZSAPMAP_DEC drivers). All sync, all via seam. |
| Tier-1 audit-posture telemetry (Tier-1 OPSEC probe) | `sapmap_telemetry` | **WORKS** | Pre-action read-only scan operators run **before** any Tier-3 move: per-parameter `TH_GET_PARAMETER` reads of `rsau/*`, `rec/client`, `stat/level`, `gw/log_level`, `rdisp/TRACE` + `RFC_READ_TABLE` reads against RSAU_PERS / RSAUPROF. Sync reads via seam — but see the UCON caveat: `TH_GET_PARAMETER` on the WebSocket scenario must be allow-listed, so the probe itself can fail the first time if only the CPIC scenario is populated. |
| Tier-3 OPSEC evasion (kernel-param + SAL mutation) | `sapmap_evasion_baseline` + `sapmap_evasion_tier3` | **WORKS** (wire-level) / **UCON-sensitive** (operationally) | 12 `_get_connection` sites invoking `TH_CHANGE_PARAMETER` (dynamic kernel-param mutation), `RSAU_GET_AUDIT_CONFIG` / `RSAU_UPD_AUDIT_CONFIG` / `RSAU_API_SET_PROFILE` (SAL filter writer), `FUNCTION_EXISTS`, `RFC_GET_FUNCTION_INTERFACE`, plus legacy `read_legacy_sal_config` / `write_legacy_sal_config` for SHM-only slot writes. All sync, all via seam. **The whole Tier-3 stack is UCON-scenario-sensitive write surface** — mutation FMs are exactly the kind the WebSocket-RFC UCON scenario blocks independently of CPIC. Expect every Tier-3 action to fail the first time over wsRFC on UCON-enforcing landscapes until the scenario is populated. |
| HTTP-via-destination (ABAP `CL_HTTP_CLIENT` through SM59 G/H) | `sap_http_via_dest.http_via_destination` | **WORKS** | Dispatches a generated ZHTTPDEST ABAP program via `RFC_ABAP_INSTALL_AND_RUN` through `_get_connection` → seam. The ABAP uses `CL_HTTP_CLIENT` with destination type G/H, NOT type 3/RFC, so no `DESTINATION 'BACK'` concern. This is the transport the BTP cleartext-destination enumeration uses when it has an on-prem RFC foothold (distinct from the SAPMAP-direct BTP enumeration in the N_A table below and from the BTP → on-prem credential fan-out row above). |
| ICM port + SSO2 config read (`ICM_GET_INFO`, `PFL_GET_SINGLE_PARAMETER`) | `sap_profile_check.extract_icm_ports_via_icm_get_info` / `check_sso2_via_rfc` | **WORKS** | Two sync reads via the seam. `ICM_GET_INFO` is the kernel-port oracle (returns the live-listening HTTP/HTTPS port list without reading profile files); `PFL_GET_SINGLE_PARAMETER` merges SSO2 config from the kernel the same way. |

### HTTP / raw-socket chains (wsRFC is not the right axis)

| Chain | Entry | Verdict | Notes |
|---|---|---|---|
| SOAP-RFC `/sap/bc/soap/rfc` | `sap_soap_rfc.SOAPRFCClient.call` | **N_A** | Parallel HTTP-transported RFC variant with its own ICF auth. Does not touch `_get_connection`. Keep in the fallback ladder as an independent channel. |
| CVE-2025-31324 VisualComposer JSP RCE | `sap_cve_2025_31324` | **N_A** | AS-Java, HTTP-only. |
| CVE-2025-42884 EP PCM JNDI RCE | `sap_cve_2025_42884` | **N_A** | AS-Java, HTTP-only. |
| CVE-2020-6287 RECON | `sap_cve_2020_6287` | **N_A** | AS-Java CTC config WS, HTTP-only. |
| CVE-2020-6207 MS betrusted chain (10KBLAZE) | `sap_ms_betrusted` + `sap_betrusted_chain` | **N_A** | Message Server internal port, raw SAP NI. |
| GW SAPXPG unauth RCE | `sap_gw_xpg_standalone` | **N_A** | Raw CPIC `STARTED_PRG=sapxpg`. Independent transport. |
| CVE-2026-58240 MS ASCS_GW rogue reg | `sap_cve_2026_58240` | **N_A** | Message Server, not RFC. |
| Java SecStoreFS extraction | `sap_java_secstore` | **N_A** | JSP-deploy + HTTP GET against AS-Java. |
| MYSAPSSO2 ticket forge (crypto-only) | `sap_mysapsso2.forge_ticket` | **N_A** | Pure Python PKCS7 + DSA/RSA signing. No sockets. |
| MYSAPSSO2 ticket HTTP replay | `sap_ticket_propagate.http_replay_ticket` | **N_A** | HTTPS with SSO2 cookie. |
| MYSAPSSO2 ticket-delivery helpers | `sap_ticket_delivery` | **N_A** | Offline artifact writers (SAPGUI shortcut, curl command, pyrfc kwargs snippet). |
| DBCON pivot — direct-driver leg | `sap_dbcon_probe.probe_dbcon_edge` + `hdbcli` | **N_A** | HANA client protocol on 3NN15 / 3NN13. **Point of the pivot** is to bypass RFC entirely. |
| TMS/CTS pivot — `tp` + bundle upload | `sap_tms_propagate._source_side_addtobuffer` | **WORKS** (SXPG branch) / **N_A** (GW SAPXPG branch) | Channel is `auto`; the SXPG path rides the seam, the GW SAPXPG path is raw CPIC. |
| SSH paramiko lateral | `sap_ssh_lateral.ssh_lateral_phase` | **N_A** | Port 22, paramiko. |
| SAP(Host)Control / Host Agent | `sap_cve_2026_58240` + `HostControlNode` | **N_A** | `SAPHostControl.CGI` SOAP on 1128/1129. |
| SAP Cloud Connector probes | `sapmap_scc_fingerprint` / `scc_cve_buckets` / `scc_relay` | **N_A** | HTTPS/8443 or raw TCP; never RFC. |
| SAP BTP enumeration | `sap_btp.enumerate_btp_subaccount` | **N_A** | BTP Destination Service API over HTTPS. |
| SNC posture scan (unauth DIAG / SAPRouter probes) | `sap_snc.scan_snc_diag` / `scan_snc_router` | **N_A** | Raw SAPSNCFrame, pre-auth. |

### Partial coverage — operator should know

| Chain | Entry | Verdict | Why |
|---|---|---|---|
| SNC-authenticated RFC calls | `sapmap_rfc._get_connection` SNC branch | **PARTIAL** | The seam warns-and-strips SNC params when wsRFC is active — protocol-correct (wsRFC WSS crypto replaces CPIC SNC), but it is **unconditional**. On a node with both a looted PSE and a scanner-detected wsRFC endpoint, operator intent to **use** SNC is silently overridden. Workaround: clear `wsrfc_override` and `wsrfc_info` to force the SNC branch. A `prefer="snc"` escape hatch is tracked as a follow-up. |
| SAProuter-tunneled wsRFC (authenticated) | `_get_connection` + `_wsrfc_resolve_route` | **WORKS (via CPIC fallback)** | PR 1's scanner tunnels the WS handshake over SAProuter `NI_RAW_IO talk_mode=1` fine; PR 5a adds a `via_saprouter` tag on `wsrfc_info` so the authed seam can detect the asymmetry. When tagged AND the node carries a `saprouter` prefix, `_wsrfc_resolve_route` falls back to classic CPIC with SAProuter intact (not a silent direct-dial attempt). Two operator opt-outs: `wsrfc_override` (vouches for a public reverse-proxy endpoint reachable without the router) and `prefer="wsrfc"` (dispatch-ladder opt-in — PR 5b wires the authed-seam kwarg). Fail-closed edge: tagged but no `saprouter` on the node → `RuntimeError` instead of a silent-direct-dial. |
| MYSAPSSO2 ticket RFC replay | `sap_ticket_propagate.rfc_replay_ticket` | **BLOCKED** | Builds its own `pyrfc.Connection(..., mysapsso2=cookie_b64)` directly — **bypasses `_get_connection`**, so the PR 2 wsRFC seam never sees it. Workaround: the HTTP leg of the same propagator (`http_replay_ticket`) **does** cover wsRFC-only targets (ICM is reachable when wsRFC is). Tracked as a follow-up for wsRFC-RFC-leg parity. |
| Engagement-finalization SM59 cleanup | `sapmap_cleanup.cleanup_destinations` | **BLOCKED** | Obtains the backend via `sapmap_rfc._get_rfc_backend()` and constructs `RFCConnection(ashost=...)` directly — **second wsRFC-seam bypass alongside `rfc_replay_ticket`**. Issues `DEST_RFC_TCPIP_DELETE` for every SAPMAP_* SM59 entry. Currently has no callers in the tree (dormant / future code), but on a wsRFC-only target the finalization step would not clean up the SM59 TCPIP destinations the engagement created. Workaround: fall back to CPIC-RFC for finalization. |

### UCON scenario separation

**The single most important operational note for anyone using wsRFC as a pivot transport:** wsRFC has its **own** UCON scenario (SAP Help: *Unified Connectivity → WebSocket RFC scenario*), separate from the classic CPIC-RFC scenario. A function module whitelisted on the CPIC scenario is **blocked** over wsRFC until it is explicitly added to the WebSocket-RFC scenario. Practical implications for the chains above:

- On a UCON-enforcing landscape, every chain with **WORKS** verdict above will fail the first time it is dispatched over wsRFC — not because of the wire protocol, but because UCON blocks the FM on the new scenario.
- Operators relying on the UCON-POC-disable chain (`poc_disable_ucon`) should prefer CPIC-RFC for that chain specifically: if the wsRFC scenario itself blocks `TH_CHANGE_PARAMETER`, the operator can't even reach the point of disabling UCON over wsRFC.
- SAPMAP's existing `sapmap_ucon` module covers the classic scenario. A doc-only follow-up is open to extend the UCON surfacing to report on the WebSocket-RFC scenario separately.

### Cross-cutting invariants worth pinning

The audit identified four invariants that future contributors should preserve:

1. **Every authenticated-RFC primitive funnels through `_get_connection(node, creds)`.** Any new ABAP-side exploit code must open its RFC connection via `_get_connection`, not by constructing a `pyrfc.Connection` / `saprfclib.connect` directly. The two currently-allowed exceptions are `rfc_replay_ticket` (passes a `mysapsso2=` cookie Credentials doesn't model) and `sapmap_cleanup.cleanup_destinations` (dormant; pre-dates the PR 2 seam). Both are listed in `KNOWN_BYPASS` in the test file; adding a third requires updating the allow-list with a reason and flagging the matrix.
2. **No SAPMAP primitive uses `CALL FUNCTION ... DESTINATION 'BACK'`.** The wsRFC capability floor forbids RFC callbacks; preserving this invariant is what makes the "WORKS" column green.
3. **No SAPMAP primitive uses tRFC / bgRFC / qRFC.** None of the FMs invoked by SAPMAP today need `CALL FUNCTION ... IN BACKGROUND TASK` or `CALL FUNCTION ... IN BACKGROUND UNIT`. The transactional-RFC wsRFC block is irrelevant to SAPMAP's existing surface.
4. **No SAPMAP primitive drives SAPGUI / dialog RFMs.** All SAPMAP's RFMs are plain synchronous back-office FMs (BAPIs, `RFC_READ_TABLE`, `RFC_ABAP_INSTALL_AND_RUN`, `SXPG_STEP_XPG_START`, `TH_GET_PARAMETER` / `TH_CHANGE_PARAMETER`, `BAPI_XBP_*`, `CTS_API_*`, `TMS_MGR_*`, `DDIF_FIELDINFO_GET`, `BAPI_USER_PROFILES_ASSIGN`, `TH_POPUP`, `RSAU_API_*`) — no forward-debug, no dialog handles.

The chain-audit test suite (`tests/test_wsrfc_chain_audit.py`) pins all four invariants with case-insensitive, whitespace-robust regexes (invariant #2 and #3) and a dynamic scan over every file in `modules/` that constructs a backend `RFCConnection(ashost=...)` (invariant #1 — a new bypass must either call `_get_connection` or be added to the explicit `KNOWN_BYPASS` allow-list, each entry carrying a reason). Invariant #4 is kept by convention (no automated test; reviewers watch for dialog-RFM additions).

The seam itself is pinned semantically: the SNC-strip and SAProuter-strip tests capture the backend-received kwargs via a fake `RFCConnection` and assert that no `snc_*` / `saprouter` keys reach the wsRFC call — not just that the operator-facing warn text is printed.
