# MYSAPSSO2 Ticket Forgery

Forges a MYSAPSSO2 logon ticket signed by the target system's own `SAPSYS.pse`, enabling single-sign-on impersonation of any user (default SAP\*) across the system's STRUSTSSO2 trust subgraph.

1. **PSE extraction** — Reads `SAPSYS.pse` + `cred_v2` from the target's SECUDIR. Multi-instance directory probing expands each known instance number to all SAP naming patterns (D/DVEBMGS/ASCS/SCS). Chunked binary read adapter works around SAPXPG's 128-byte TLV ceiling on kernel 793+ with automatic `python3` → `python` fallback for older hosts
2. **Key derivation** — Decrypts the PSE using PIN candidates (NULL-PIN, cred_v2-recovered, legacy defaults) and extracts the RSA/DSA signing key
3. **Ticket signing** — Generates a PKCS#7-signed MYSAPSSO2 cookie with configurable user, client, validity, and digest algorithm
4. **Artifact delivery** — Saves `.sap` GUI shortcut (correct instance number derived from SECUDIR path), `curl.sh`, `pyrfc.json`, and `ticket.b64` to the loot directory

---
