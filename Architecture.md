# Architecture

The codebase is organised under `modules/` by concern.  `sapmap.py` at the project root is the entry point; every other Python file lives in a topical subpackage.

```
sapmap.py                              Entry point — CLI args, server launch, state management
modules/
├── core/
│   ├── sapmap_models.py               Data models — SAPNode, RFCConnection, CreatedUser, SAPMAPState
│   ├── sapmap_state.py                State persistence — save/load JSON, RFC cache, loot dir helpers
│   ├── sapmap_config.py               Configuration — SQL templates, password hashes, defaults
│   ├── sapmap_findings.py             Critical-finding bus (independent of GUI)
│   ├── sapmap_errors.py               format_rfc_exception() — pyrfc detail extractor
│   ├── sapmap_stop.py                 Process-wide stop signal for background ops
│   ├── sapmap_report.py               Engagement report — Markdown + self-contained HTML (KPIs, SVG landscape map, structural recommendations)
│   ├── sapmap_diff.py                 Diff between two .sapmap snapshots (Markdown + HTML)
│   ├── sapmap_gui.py                  Bottle HTTP server — 60+ REST API routes
│   └── sapmap_html.py                 Single-page web application (HTML/CSS/JS)
│
├── automation/
│   └── sapmap_script.py               YAML / JSON script runner for repeatable scenarios
│
├── mcp/
│   └── sapmap_mcp_server.py           Model Context Protocol server for LLM-driven operation
│
├── protocols/                         Low-level SAP protocol primitives
│   ├── sap_rfc_ctypes.py              ctypes wrapper for SAP NW RFC SDK
│   ├── sap_rfc_system_info.py         Unauthenticated RFC_SYSTEM_INFO probing
│   ├── sap_rsec_cipher.py             SAP RSECCipher — proprietary 8-round Feistel 3DES
│   ├── sap_router_info.py             SAProuter ROUTER_ADM info request
│   ├── sap_saprouter.py               SAProuter NI_ROUTE tunnel
│   ├── sap_soap_envelopes.py          SOAP-RFC envelope builders + ElementTree response parser
│   │                                   (RFC_PING, RFC_GET_SYSTEM_INFO, RFC_READ_TABLE,
│   │                                    DEST_CHECK_CONNECTION, SXPG_STEP_XPG_START,
│   │                                    RFC_ABAP_INSTALL_AND_RUN, BAPI_USER_*)
│   └── sap_soap_basic.py              SOAPRFCSession — HTTP basic-auth SOAP-RFC client.
│                                       Auto-fallback for firewalled gateways; drop-in
│                                       shape for sapmap_rfc dispatcher
│
├── discovery/                         Network discovery + recon
│   ├── sapmap_scanner.py              Fast/deep scan, SAPControl, RFC probing
│   ├── sapmap_rfc.py                  Authenticated RFC operations — BAPI, table reads, dest mgmt
│   ├── sap_client_enum.py             DIAG client enumeration
│   ├── sap_default_creds.py           Default SAP credential scanner via DIAG
│   ├── sapmap_scc_fingerprint.py      SCC TLS / HTTP / favicon fingerprint ladder
│   ├── sapmap_scc_cve_buckets.py      Version → CVE lookup for fingerprinted SCC instances
│   └── sapmap_scc_relay.py            Reachability probe for SCC mappings
│
├── exploitation/                      Initial-access exploits + RCE primitives
│   ├── sapmap_exploit.py              Umbrella orchestrator (re-exports from siblings below)
│   ├── sap_cve_2020_6287.py           RECON unauth user create
│   ├── sap_cve_2025_31324.py          VisualComposer JSP webshell
│   ├── sap_ms_betrusted.py            Message Server betrusted (10KBLAZE) — protocol layer
│   ├── sap_betrusted_chain.py         Full 10KBLAZE chain: betrusted → GW trust → user create
│   ├── sap_gw_xpg_standalone.py       Standalone Gateway SAPXPG client
│   ├── sap_db_sql_writers.py          GW-SAPXPG database SQL writers (HANA / MSSQL / Oracle / MaxDB / DB2 / Sybase)
│   ├── sap_ransapware.py             RanSAPware Awareness PoC — table data encryption/decryption
│   ├── sap_java_ctc.py                Java CTC ConfigServlet deploy
│   ├── sap_java_telnet.py             Java telnet console deploy
│   └── sapmap_copyfail.py             CVE-2026-31431 root LPE on Linux (page-cache patch) — validated on SLES 11 + 15 + 6.4.0
│
├── postex/                            Post-exploitation: privesc + lateral movement + evasion
│   ├── sapmap_lpe.py                  ABAP local privilege escalation registry
│   ├── sap_ume_user_create.py         Java UME admin user creation
│   ├── sapmap_chain.py                Multi-hop RFC trust-chain analysis
│   ├── sap_ssh_lateral.py             SSH key harvest, lateral movement, OS Console/shell via SSH
│   ├── sap_pse_loot.py               SAPSYS.pse + cred_v2 extraction with chunked binary reads
│   ├── sapmap_evasion_baseline.py     Tier 3 baseline capture + SAL config readers/writers
│   ├── sapmap_evasion_tier3.py        Tier 3 technique entry points (SAL slot disable, param set, Java SAL suppress, DBTABLOG purge)
│   ├── sap_java_logctl.py            Java SAL LogController JSP — deploy, invoke, baseline/restore via HTTP
│   └── sap_dbtablog_purge.py         DBTABLOG MAX(LOGID) baseline + DELETE via RFC_ABAP_INSTALL_AND_RUN
│
├── data_extraction/                   Credential / data harvesting
│   ├── sapmap_secstore.py             ABAP RSECTAB / SSFS decryption + map integration
│   ├── sap_java_secstore.py           Java SecStoreFS via dropped JSP
│   ├── sap_java_secstore_runner.py    Java Secure Store extraction orchestrator (deploys JSP, decrypts entries, plots downstream creds)
│   ├── sap_java_secstore_offline.py   Pure-Python Java SecStore decrypt (3DES era)
│   ├── sap_java_runner.py             Java DB / data extraction (download_java_table, extract_java_password_hashes, assess_java_impact, read_java_destinations) + _wait_for_jsp_ready helper for the Tomcat / Jasper compile race
│   ├── sap_java_db.py                 JDBC dump + UME hashes via JSP
│   ├── poc_remote_abap_exec.py        XBP job-scheduling RCE for SQL extraction
│   ├── sapmap_scc_admin.py            SCC authenticated REST helpers
│   ├── sapmap_scc_keystore.py         SCC backup zip parsing + keystore extraction
│   ├── sapmap_scc_ssfs_decrypt.py     SCC SSFS decryption (JNI helper + on-host fallback)
│   └── sap_scc_harvest.py             SCC post-RCE harvest (ARP sweep, SSH key hunt, mappings exfil)
│
├── business_impact/
│   ├── sapmap_impact.py               ABAP-RFC business impact scenarios
│   └── sap_java_impact.py             Java equivalent (J2EE_CONFIGENTRY-driven)
│
└── ops/
    └── sapmap_cleanup.py              Cleanup — delete users, remove destinations
```

The `modules/__init__.py` registers each subpackage on `sys.path` so existing flat imports (`import sapmap_models`, `from sap_rfc_ctypes import ...`) continue to work.

## Loot vs State directories

- **`states/`** — session state files: `.sapmap` autosaves, RFC check cache, destination log
- **`loot/`** — downloaded artefacts, organised by category (gitignored):
  - `loot/hashes/` — ABAP BCODE/PASSCODE/PWDSALTEDHASH dumps + Java UME hashes + SecStore configentry secrets, both as raw JSON and ready-to-crack hashcat files
  - `loot/secstore/` — decrypted ABAP RSECTAB and Java SecStoreFS entries (JSON)
  - `loot/tables/` — ABAP and Java DB table dumps (JSON / CSV)
  - `loot/bia/` — Business Impact Assessment exports per scenario (CSV)
  - `loot/scc/<host>/` — SCC backup zips, decrypted SSFS secrets, cracked passwords

## Key Data Models

| Model | Purpose |
|-------|---------|
| `SAPNode` | An SAP system: SID, type, instances, ports, credentials, findings, position on map |
| `RFCConnection` | An RFC link between two systems: destination name, user, profiles, SAP_ALL status, risk level |
| `CreatedUser` | A user created by SAPMAP: username, method (gw_exploit/bapi/sxpg), password, timestamp |
| `SAPMAPState` | The full session: all nodes, connections, created users, scan config |

---
