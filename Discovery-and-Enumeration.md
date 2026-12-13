# Discovery & Enumeration

![System detail panel](images/node-detail.jpg)

*A discovered system's detail panel — identity, per-instance ports, clients, SNC posture, and pre-auth vulnerability flags, all gathered without credentials. (Lab IP/hostname redacted.)*

- **Network scanning** — Fast mode (dispatcher/gateway ports) and deep mode (full SAPology fingerprinting)
- **Target parsing** — Single IPs, CIDR subnets, IP ranges, comma-separated lists, files (`@targets.txt`)
- **Client enumeration** — Bruteforce SAP clients 000–999 via DIAG protocol
- **System identification** — Unauthenticated RFC_SYSTEM_INFO probing (3 methods: V6 single-packet, V2 error leak, Chipik-style)
- **SAPControl queries** — Extract SID, database type, system type, and OS via SOAP API (GetInstanceProperties, GetProcessList)
- **Message Server info disclosure (CVE-2026-120179)** — Unauthenticated HTTP GET on the MS HTTP port (81NN) hits `/msgserver/text/dump?3=1` for the full `ms/*` profile parameter table and `?8=1` for the precise kernel release + patch level + Git commit hash.  Tracked as **CVE-2026-120179** (SAP Note 3830809); fires whenever `ms/acl_info` + `ms/HTTP/acl_info` are at their defaults — enforce the MS ACLs to close it (SAP Notes 1421005 / 2696233).  Both dumps land in `loot/msinfo/<SID>_<host>_<inst>_*.txt`; raises a HIGH finding, adds the discovered port to the node's port list, and populates a dedicated sidebar block with SID / instance / kernel PL / MS ports (36NN + 39NN) / system-type banner and in-app viewers for the raw dumps
- **UCON status probe (issue #27)** — Read-only RFC allowlist posture check.  Reads `ucon/rfc/active` via `TH_GET_PARAMETER` and per-phase RFM counts from `UCONRFCSTATEHEAD` + default-CA membership from `UCONRFCSRVFMRT`.  Reports one-word posture (`off` / `initialized-but-off` / `final-phase-empty` / `enforcing`).  Also folded into the Tier 1 telemetry pass so it lands on the defender-side radar automatically, and emits an ATT&CK-tagged finding (T1518.001 Security Software Discovery).  Available under Node → Evasion in the right-click menu
- **Database detection** — Port fingerprinting for HANA, MaxDB, MSSQL, Oracle, DB2, Sybase ASE

![Session findings drawer](images/findings-drawer.jpg)

*The session findings drawer collates every discovery and enumeration result — severity-filtered, SID-tagged, and annotated with MITRE ATT&CK technique IDs and remediation guidance. (Created-user names redacted.)*
