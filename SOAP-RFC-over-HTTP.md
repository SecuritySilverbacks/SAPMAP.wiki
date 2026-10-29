# SOAP-RFC over HTTP (firewalled targets)

Modern SAP landscapes routinely firewall the dispatcher (sapdp&lt;NN&gt;, port 32NN) and the gateway (sapgw&lt;NN&gt;, port 33NN) so that only the ICM HTTP/HTTPS port is reachable from outside the secure zone — Type-H HTTP destinations on the source system then proxy RFC calls inside the firewall.  From the attacker's perspective this means pyrfc (which speaks raw CPIC to the gateway) sits there for 60-120s per call before failing.  SAPMAP's SOAP-RFC transport works around that by speaking SAP's SOAP-over-HTTP RFC bridge at `/sap/bc/soap/rfc` directly.

## How it kicks in

For every authenticated operation against an ABAP target SAPMAP:

1. **Resolves a SOAP-RFC route** — scans the state for any Type-G/H HTTP destination targeting that node which has been verified by Test Connection and carries a SecStore-decrypted password.  The destination's RFC user + password become the SOAP basic-auth credential; the target's ICM HTTP port is discovered by `_discover_sid_http` (TCP-sweep of common ICM ports 8000-8050 / 8400-8450 / 50000-50020 + parsing of `/sap/public/info`)
2. **TCP-probes the gateway port** — 2-second `socket.connect` to 33NN on the target's first instance
3. **Routes the call accordingly** — if the gateway is reachable, uses the existing pyrfc path; if not, dispatches to `SOAPRFCSession` instead.  No operator action required — the fallback is fully transparent to every existing call site

When the SOAP path is taken, the operator sees it: the OS Command Terminal labels each command with `[channel: soap_rfc, 234ms — soap-rfc via to_ABAP (gateway down)]`, retrieve-RFCs / create-user / cleanup all log `gateway down — using SOAP-RFC via &lt;destination&gt;`.

## What works over HTTP

| Capability | FM(s) | Notes |
|---|---|---|
| Credential verification | `RFC_PING` | Sets `conn.soap_rfc_verified` |
| User creation + SAP_ALL | `BAPI_USER_CREATE1` + `BAPI_USER_PROFILES_ASSIGN` + `BAPI_TRANSACTION_COMMIT` | Continues past "user already exists" (01/102) |
| User deletion (cleanup) | `BAPI_USER_DELETE` + `BAPI_TRANSACTION_COMMIT` | "Already gone" (01/124) treated as success |
| Profile / role enumeration | `BAPI_USER_GET_DETAIL` | Drives the SAP_ALL badge in the modal |
| System metadata | `RFC_GET_SYSTEM_INFO` | Populates OS / DB / Kernel / SAP Release in System Details |
| Table read | `RFC_READ_TABLE` | Generic — used for T000 (client roles), RFCDES (destinations), RFCTRUST (outbound trust), RFCSYSACL (inbound ACL) |
| Schema discovery | `RFC_READ_TABLE` with `NO_DATA=X` | Kernel-version resilient: requests only fields the target's RFCSYSACL/RFCTRUST schema actually has (kernel 742 strips RFCEQUSER/RFCUSER/RFCSAMEUSR — schema probe handles transparently) |
| RFC destination ping | `DEST_CHECK_CONNECTION` | Replaces the 60-90s pyrfc ping per destination during Retrieve RFCs |
| OS command execution | `SXPG_STEP_XPG_START` | Drives the OS Command Terminal, bind shells, reverse shells, all chunked-payload writes |
| ABAP install + run | `RFC_ABAP_INSTALL_AND_RUN` | Drives SecStore RSECTAB hex-dump, SSFS file read (`OPEN DATASET`), OA2C profile harvest.  120-180s HTTP timeout because the kernel compiles the program before executing |

## Measured wall-clock impact

Live verification against an HTTP-only kernel-742 target (W74) with 3340 firewalled:

| Operation | pyrfc (gateway down) | SOAP-RFC |
|---|---|---|
| Retrieve RFCs (RFCDES + RFCTRUST + RFCSYSACL + 7 destination pings) | ~10 minutes | **0.25 seconds** |
| Test Connection on a Type-3 destination | 60-90 seconds | **<200 ms** |
| Create Remote User (RFC_PING → CREATE → PROFILES_ASSIGN → COMMIT) | 60-120 s (then errored) | **~600 ms** |
| Cleanup (delete user) | 60 s | **86 ms** |
| OS Command (`whoami` via SXPG) | 60-90 s (then errored) | **~250 ms** |
| Bind shell delivery (9-chunk payload + final exec) | timed out | succeeded end-to-end |

## Auth modes

* **HTTP basic auth** (`SOAPRFCSession` in `modules/protocols/sap_soap_basic.py`) — primary path, used for SecStore-recovered destination credentials
* **MYSAPSSO2 cookie auth** (`SOAPRFCClient` in `modules/exploitation/sap_soap_rfc.py`) — ticket-forgery chain, used to call BAPIs as a forged SAP\* without knowing the password

Both share envelope builders + the `parse_response` parser in `modules/protocols/sap_soap_envelopes.py`.

## Wire-format notes

A handful of SAP kernel quirks that bit us live and have been baked in:

* The kernel only emits an output TABLE in the response if it was DECLARED as an empty placeholder in the request — every envelope builder declares `&lt;PROFILES/&gt;`, `&lt;WRITES/&gt;`, `&lt;LOG/&gt;`, `&lt;RETURN/&gt;` etc. as appropriate
* SOAP faults bury the actually-useful kernel message under `&lt;detail&gt;&lt;rfc:Error&gt;&lt;type&gt;` / `&lt;message&gt;` — `parse_response` flattens that into the error string so callers can substring-match (`"not permitted in this client"`, `"NOT_AUTHORIZED"`, etc.) without bespoke XML parsing
* `SXPG_STEP_XPG_START` requires `STDOUTCNTL=M` / `STDERRCNTL=M` to merge OS stdout+stderr into the LOG table — without them the kernel sends output to a /usr/sap log file the caller can't see
* `MXROW` on SXPG must be retried without it on older kernels (Basis 7.0x) that raise `RFC_INVALID_PARAMETER`; session method handles this fallback automatically
* `SOAPAction` header MUST be `""` (empty quoted string) — non-empty values trigger `invalid action` rejection on SAP's ICM

---
