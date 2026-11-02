# Web GUI

The web interface is a single-page application with an interactive SVG map.

![The SAPMAP web GUI](images/landscape-live.jpg)

*The single-page web GUI: the interactive landscape map, the scan toolbar, the colour-coded trust-edge legend, and the live console. (Lab IPs/hostnames redacted.)*

## Map Interaction

| Action | Effect |
|--------|--------|
| **Drag node** | Reposition a system on the map |
| **Left-click node** | Show system info panel |
| **Right-click node** | Open system context menu |
| **Right-click background** | Open global actions menu |
| **Hover connection** | Show RFC connection details |
| **Mouse wheel** | Zoom in/out |
| **Ctrl+S** | Save state |

![System detail panel](images/node-detail.jpg)

*Left-clicking a node opens its detail panel — SID, kernel, stack, per-instance ports, SNC posture, vulnerability flags, and the SCAN / VULNS / EXPLOIT / EXTRACT / MOVE action tabs. (Lab IP/hostname redacted.)*

## System Context Menu

![Node right-click context menu](images/context-menu.jpg)

*Right-clicking a node opens its context menu — context-aware "Suggested next" actions plus the full Scanning / Exploitation / Business Impact / Settings surface. (Created-user name redacted.)*

| Action | Description |
|--------|-------------|
| RFC System Info | Unauthenticated system probing (SID, OS, DB, kernel) |
| Deep Scan | Full SAPology vulnerability assessment |
| Set/Test Credentials | Manage authentication for the system |
| Retrieve RFC Connections | Map all RFC destinations (via RSRFCCHK) |
| Test RFC Destinations | Validate all discovered connections |
| Check Gateway | Test SAPXPG vulnerability |
| Check Default Accounts | ⚠️ Test 16 default SAP credentials via DIAG (may lock accounts!) |
| Create User (GW Exploit) | Unauthenticated user creation via gateway |
| Create User (BAPI) | Authenticated user creation |
| Try Local Privilege Escalation | Assign SAP_ALL to current user (tries BAPI, then WebGUI SQL) |
| Propagate | Exploit RFC links to reach other systems |
| Download Hashes | Extract USR02 password hashes (BCODE/PASSCODE/PWDSALTEDHASH) |
| Download SecStore | Decrypt RSECTAB — extract RFC/DB/CTS/SMTP passwords |
| Download Table | Read arbitrary SAP table data |
| Set OS/DB/System Type | Manual override for detection gaps |
| Set SAProuter | Configure SAProuter route string for this system |
| Cleanup Users | Delete all SAPMAP-created users |
| Delete System | Remove from the map |

## Map Background Menu

| Action | Description |
|--------|-------------|
| ⚡ **AutoPwn** | One-click full-landscape convergence loop — scan, exploit, enrich, propagate across all systems until no new pwns (see [AutoPwn section](AutoPwn)) |
| Add System Manually | Add a system by IP/hostname (with optional SAProuter) |
| Set Default Password | Change SAPMAP00 password for this session |
| Auto-Propagate All | Propagate from all compromised systems |
| Check All GW Vulnerabilities | Test gateway exploit on all systems with 2+ nodes |
| Cleanup All Users | Delete all created users across all systems |
| Fit to Window | Auto-zoom to fit all systems |
| Reset Layout | Rearrange all systems |

The same **⚡ AutoPwn** entry is also available in the top **Actions** dropdown.

## Visual Indicators

| Element | Meaning |
|---------|---------|
| Green border | Normal system |
| Dark red border | Critical findings or vulnerable gateway |
| Red-tinted fill | Production system |
| Orange-tinted fill | Non-production system |
| Red connection line | RFC destination with SAP_ALL |
| Blue connection line | Regular RFC connection |
| Orange connection line | Gateway exploit path |
| Lightning bolt icon | System is compromised (pwned) |
| 🔗 via SAProuter | System is accessed through SAP Router proxy |
| PRD bar (red) | Production system detected |
| Non-PRD bar (orange) | Clients found, no production client |
| "Clients found" bar | Clients enumerated, roles not yet retrieved |
| SecStore Pwd indicator | Decrypted password available on RFC connection (click to reveal) |

---
