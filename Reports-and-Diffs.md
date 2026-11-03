# Engagement Reports & Diffs

Two file-menu actions turn the live engagement state into deliverables.

## Export Engagement Report (HTML + Markdown)

`File → Export Engagement Report` writes both formats to `loot/reports/sapmap_report_<ts>.{md,html}`.

![Engagement report](images/engagement-report.jpg)

*The self-contained HTML engagement report — an overall-risk hero strip and KPI cards summarising systems discovered and pwned, critical findings, trust chains, and recovered SecStore secrets.*

The **HTML version** is the one to hand to management:
- **Hero strip** — engagement title, generation timestamp, colour-coded `Overall risk` pill (CRITICAL when production is pwned, HIGH when any CRITICAL finding exists, MEDIUM on HIGH-only, LOW for clean, UNKNOWN on empty state). Pulsing dot anchors the eye.
- **9 KPI cards** — systems / pwned / production-pwned / critical / trust-chains-to-PRD / accounts-created / ABAP SecStore / Java SecStore / SCC count, each with a coloured left-border by severity.
- **Inline SVG landscape map** — auto-grid layout (no external image), SAP nodes colour-coded by stack (ABAP blue, Java green, ABAP+JAVA purple, HANA red, SAProuter grey), Cloud Connectors as teal hexagons, ⚡ overlay on pwned, red halo on production, curved arrows for RFC trust edges (red for SAP_ALL, dashed for untested), legend in lower-right.
- **CRITICAL + HIGH findings** as severity-bordered cards with description, detail, and a green-highlighted **Remediation** block.
- **Kill-chain storyboard** — the highest-severity path rendered hop-by-hop as an inline SVG strip (each arrow coloured by per-hop severity, captioned with its technique, dashed for untested hops), opening the trust-chains section. The print-friendly counterpart of the GUI [Kill-Chain Player](Kill-Chain-Player).
- **Trust-chains table** with `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` coloured pills + `PRD` badges + narrative for the top 10.
- **Blast-radius section** — per foothold, how much of the landscape falls (reachable count, max hops, per-ring breakdown) with the widest-reaching foothold called out, plus a crown-jewel exposure table (how many systems can reach each production system). The headless counterpart of the GUI [Blast Radius](Blast-Radius) view.
- **Landscape inventory** with PWNED + PRD badges per row, critical-count pill (red > 0, green = 0), and SCC nodes folded inline (no separate section).
- **Recovered credentials** — passwords masked, source / verified pills.
- **Recommendations** section — combines per-finding remediations with up to 10 **structural categories derived from state** (gateway ACL, MS ACL, SAProuter ACL, Java patching, default-cred rotation, SecStore rotation, SCC default creds, IR for pwned PRD, untested-RFC-to-PRD review, SCC keystore rebuild). Each carries category, scope (SIDs/hosts), title, multi-paragraph body, and SAP Note references. Cards are colour-coded by severity tier.
- `@media print` rules — prints to PDF cleanly without surprises.

## Compliance Framework Tags (issue #28)

Every finding carries a `compliance_tags` list mapping it to the regulatory frameworks it implicates, so a SAPMAP report doubles as cross-framework audit evidence.  Five frameworks ship mapped:

| Tag | Framework | Control area |
|-----|-----------|--------------|
| `SOX` | Sarbanes-Oxley Act (§404 — ICFR) | Internal controls over financial reporting — access governance, segregation of duties |
| `GDPR` | General Data Protection Regulation (EU) 2016/679 | Confidentiality, integrity & accountability for personal data |
| `NIS2` | NIS2 Directive (EU) 2022/2555 | Cyber risk-management measures & incident readiness |
| `ISO27001` | ISO/IEC 27001:2022 (Annex A) | ISMS technical & organisational controls — access, crypto, logging |
| `DORA` | Digital Operational Resilience Act (EU) 2022/2554 | ICT risk management & operational resilience for financial entities |

**How tagging works** — identical to the MITRE ATT&CK mapping it mirrors.  Tags are resolved from the finding's `attack_capability` key via a central catalog (`modules/core/sapmap_compliance.py`, `COMPLIANCE_MAP`), so any `emit_finding(..., attack_capability=...)` callsite picks up compliance tags automatically — no per-callsite wiring.  A callsite can also pass an explicit `compliance=["PCI-DSS", ...]` list, which is merged on top (unknown framework IDs are allowed through, so the registry extends without a code change).  Findings store only the framework IDs; names and links are resolved at render time (keeping `.sapmap` files small, exactly like ATT&CK storing raw technique IDs).

**Where tags surface:**
- **GUI findings panel** — green compliance chips next to the ATT&CK pills on each finding.
- **Engagement report** — a per-finding **Compliance:** line, plus a **Compliance coverage** section: a table of per-framework finding counts (catalog version stamped), followed by a **Findings by framework** drill-down that lists *which* findings (SID + name + severity) map to each regulation.  The whole section is omitted when no finding carries a tag.

> Tags are indicative mappings to help assemble audit evidence — **not** a formal compliance assessment.

## Diff Two Runs

`File → Diff Two Runs` opens a picker with every `.sapmap` file under `states/` plus a "(live, in-memory state)" option. Pick a baseline and a current snapshot, click Compare. Both Markdown and HTML diff renderings are written to `loot/reports/sapmap_diff_<ts>.{md,html}`.

The HTML diff has:
- **Hero strip** colour-banded by severity: `MAJOR REGRESSION` (newly-pwned PRD or new chains → PRD), `New exposure` (new findings without offsetting fixes), `Remediation progress` (findings removed and none added), `No major change` (identical snapshots).
- **9 signed-delta KPI cards** — newly pwned, new CRITICAL findings, new chains → PRD, findings added / remediated, nodes added / removed, trust chains added / removed.
- **Sections** for new findings, remediated findings, new vs. disappeared trust chains, added/removed/changed nodes (with before-after tables for every changed field), connection promotions to SAP_ALL, SCC changes, and SAPMAP-created-account delta.

The diff is a pure structural delta over JSON — **no live data is queried at diff time**, so it's safe to run repeatedly during and after an engagement.

---
