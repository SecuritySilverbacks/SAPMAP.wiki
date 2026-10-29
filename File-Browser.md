# File Browser

- **Interactive file browser** — Browse, upload, and download files on compromised SAP targets through any available OS-exec channel (GW SAPXPG, SXPG-authenticated, CTCWebService, SAPControl, CVE-2025-31324 JSP webshell).  Address bar navigation, clickable column sorting, Windows drive enumeration
- **Cross-OS** — Linux (python3 chunked b64 + /usr/bin/base64) and Windows (certutil -encode/-decode + cmd.exe echo) with automatic OS detection
- **Integrity verification** — Every upload computes local MD5, transfers via chunked base64, computes remote MD5, and hard-fails on mismatch.  Downloads verify reassembled size against pre-flight stat
- **SAPXPG-resilient** — Multi-fallback chain for stdout-dropping exec channels: dir /-C /A → dir /B /A (bare names + batched stat) → file redirect (dir > tmpfile + type) for directory listings; single-shot base64 → python3 chunked read for downloads
- **ATT&CK mapped** — T1083 File and Directory Discovery, T1005 Data from Local System, T1105 Ingress Tool Transfer
