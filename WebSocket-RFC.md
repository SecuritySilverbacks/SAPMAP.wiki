# WebSocket RFC

**Issue:** [#305](https://github.com/SecuritySilverbacks/SAPMAP/issues/305)

SAP's **WebSocket RFC** (SAP's own term: *WebSocket Remote Function Call*; SM59 destination type `W`; JCo property `jco.client.type=W`) carries RFC payload inside binary WebSocket frames on an HTTPS/WSS connection to the ABAP Platform's Internet Communication Manager (ICM). It lets RFC traverse the same internet infrastructure as any other HTTPS traffic — reverse proxies, Web Dispatcher, BTP edge — **replacing the classic 33NN gateway + SAProuter transport**.

Introduced in **ABAP Platform 1909 FPS00** (SAP_BASIS 754 SP0 + SAP_KERNEL 777 PL0) per [SAP KBA 3333728](https://userapps.support.sap.com/sap/support/knowledge/en/3333728).

SAPMAP ships **pre-authentication detection** of this capability. Authenticated wsRFC calls delegate to `saprfclib`'s native WebSocket support in a follow-up PR.

## Why it matters

A system that exposes `/sap/bc/rfc` is reachable for RFC **even when the classic 33NN gateway port is firewalled** — which is the *common* corporate deployment, where ICM HTTPS is published through a reverse proxy but the raw gateway port is not. SAPMAP flagging a wsRFC endpoint on an otherwise-unreachable system means the operator has a transport that trusted-RFC and SAProuter scans would never surface.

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
