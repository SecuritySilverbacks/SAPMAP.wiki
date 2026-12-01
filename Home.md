# SAPMAP

```
   _____ ___    ____  __  ______    ____
  / ___//   |  / __ \/  |/  /   |  / __ \
  \__ \/ /| | / /_/ / /|_/ / /| | / /_/ /
 ___/ / ___ |/ ____/ /  / / ___ |/ ____/
/____/_/  |_/_/   /_/  /_/_/  |_/_/
```

**Like BloodHound for Active Directory, but for SAP.**

SAPMAP discovers SAP systems on a network, maps RFC connections between them, exploits gateway vulnerabilities and weak configurations, and charts lateral movement paths across the entire SAP landscape — all from an interactive web-based map.

![A discovered SAP landscape in SAPMAP](https://raw.githubusercontent.com/wiki/SecuritySilverbacks/SAPMAP/images/landscape.jpg)

*A SAP landscape mapped by SAPMAP — ABAP and HANA systems, a SAProuter, and a Cloud Connector, wired together by colour-coded RFC trust edges, with pwned nodes flagged. (Lab hostnames and IPs redacted.)*

> ### ⚠️ Disclaimer — Use at your own risk
>
> SAPMAP implements **real, working exploits** against SAP systems. Running it against a system you do not own or do not have explicit written permission to test is **illegal** in most jurisdictions and may cause data loss, account lockouts, outages, and audit findings.
>
> **Intended solely for:** authorized penetration tests, defensive research on systems you own, educational study of SAP attack surfaces, and SOC / blue-team detection-engineering exercises. **No warranty.**
>
> See [Disclaimer](Disclaimer) for the full text.

## Start here

- **New?** → [Installation](Installation) then [Launch & CLI Options](Launch-and-CLI-Options)
- **Using it** → [Web GUI](Web-GUI) · [Scanning](Scanning) · [Read-Only Mode](Read-Only-Mode) · [Lock Guardrail](Lock-Guardrail)
- **Blue team** → [Detection & Defense](Detection-and-Defense) · [SNC Posture](SNC-Posture)
- **Automating** → [Scripted Scenarios](Scripted-Scenarios) · [MCP Server](MCP-Server)

## Capabilities at a glance

Discovery & enumeration, default-account detection, gateway & config exploitation, [AutoPwn](AutoPwn) full-landscape convergence, local privilege escalation, SSH lateral movement, SOAP-RFC-over-HTTP for firewalled targets, MYSAPSSO2 ticket forgery, SAProuter & SNC transport, Secure Store (RSECTAB) decryption, SAP(Host)Control / Host-Agent OS-exec pivots, SAP Cloud Connector & BTP pivots, data extraction & file browsing, a RanSAPware awareness PoC, Tier-3 evasion, and engagement reports with run diffs.

See the [Capabilities](Discovery-and-Enumeration) section in the sidebar for one page per feature.

## In the press

- **Onapsis, 2026** — [SAPMAP: mapping the SAP attack surface](https://onapsis.com/blog/sapmap/)
