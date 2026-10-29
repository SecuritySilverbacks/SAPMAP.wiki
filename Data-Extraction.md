# Data Extraction

- **Password hash download (5-method fallback chain)** — (1) SXPG database CLI for full BCODE/PASSCODE/PWDSALTEDHASH via `sqlplus` / `hdbsql` / `sqlcmd` — (2) wide RFC_READ_TABLE on USR02 with all fields — (3) RAW-less retry (PWDSALTEDHASH only — the modern iSSHA-1 hash, hashcat mode 10300) — (4) **legacy USR02** (BCODE + PASSCODE without PWDSALTEDHASH for pre-6.40 SAP_BASIS Oracle landscapes) — (5) bare user inventory.  Existing TCP/IP destination reuse to sidestep the FL046 / S_RFC_ADM dest-creation restriction
- **Java password hashes** — Dump UME_STRINGS j_user / j_password pairs via dropped JSP for offline cracking
- **ABAP SecStore (RSECTAB) decryption** — Full decryption chain (see below) writes loot/secstore/secstore_<SID>_<ts>.json
- **Java SecStore (SecStoreFS) decryption** — Server-side decryption via dropped JSP, classifies entries (sapjsf / jdbc_local / jco_dest / configentry), auto-plots downstream ABAP credentials onto the map.  Loot saved to loot/secstore/java_secstore_<SID>_<ts>.json
- **Arbitrary table reads** — Download any SAP or Java DB table via RFC_READ_TABLE / dropped JSP JDBC.  Saved to loot/tables/
- **Business Impact Assessment (BIA)** — Scenario-based queries against compromised systems (customer data breach, payroll, supply chain, etc.) — exports per-scenario CSV to loot/bia/
- **Client role detection** — Identify production (P), QA (Q), test (T) systems from T000 with CCCORACTIV
- **hashes.com integration** — Submit recovered hashes (ABAP BCODE/PASSCODE/PWDSALTEDHASH and SCC SHA-1/SHA-256/PBKDF2) directly to hashes.com rainbow-table API; cracked plaintext is auto-stored as a credential and the node is marked pwned. Auto-lookup toggle (default ON) fires immediately after every hash extract; results fan out across users that share a hash so one cracked password lights up every account using it
