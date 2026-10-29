# Propagation

Propagation is the core lateral movement capability. From a compromised system, SAPMAP:

1. **Retrieves RFC connections** — Runs RSRFCCHK to discover all Type 3 and TCP/IP destinations
2. **Tests each destination** — Validates logon success, SAP_ALL on the RFC user, and TCP/IP ping
3. **Creates users on targets** — Uses the best available method:
   - BAPI via RFC destination (if logon works and RFC user has SAP_ALL)
   - SXPG via TCP/IP destination (if remote command execution works)
   - Gateway exploit (if target gateway is vulnerable)
4. **Recurses** — Repeats from each newly compromised system

The map updates in real-time as new systems are reached, showing attack paths as colored connection lines.

---
