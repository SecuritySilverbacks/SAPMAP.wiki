# Kill-Chain Player

The **kill-chain player** replays a discovered attack path **hop by hop** — from an internet-facing entry node to a crown-jewel target — as an animation on the landscape map, instead of lighting the whole path at once. It turns a static "these systems are linked" picture into a narrated *"own this box → pivot here → reach production"* story, which lands far better in a live demo or a client debrief.

It is a **presentation / replay layer** over the trust chains SAPMAP already computes (`Analyse Chains`). It performs **no new discovery or exploitation**.

## Using it in the GUI

1. Run **Analyse Chains** (right-click the canvas, or Actions → Analyse Chains). The Trust Chain panel lists the ranked attack paths.
2. Each chain card has a control row: **▶ Play · ⏸ (pause/resume) · ↺ (replay)** and a **0.5× / 1× / 2×** speed selector.
3. Press **Play**. For each hop the player:
   - draws the edge on from the source to the next system,
   - pulses the system it lands on,
   - shows a caption naming the **technique** for that hop (e.g. `BAPI (SAP_ALL)`, `Trusted RFC (no password)`, `Forged MYSAPSSO2 ticket (STRUSTSSO2)`, `DBCON direct SQL`, `TMSADM RFC`).

Each hop is coloured by its **per-hop severity**:

| Colour | Severity | Meaning |
|---|---|---|
| Red | CRITICAL (5) | Passwordless lateral movement (trusted RFC / forged SSO2 ticket) |
| Orange | HIGH (4) | Lands SAP_ALL-equivalent rights (BAPI SAP_ALL, direct-DB user plant, TMS transport edge) |
| Amber | MEDIUM (3) | Authenticated RFC logon |
| Green | LOW (2) | Downgraded — an **untested** hop |

**Untested** hops (the destination exists on disk but the logon hasn't been proven) are drawn **faint and dashed** with a `— UNTESTED` caption, so a demo never over-claims an unvalidated step. The technique caption is also shown in each hop row of the Trust Chain panel.

## Driving it from a script

The scripting engine has a `play_chain` verb (sibling of `highlight_chain`). Select the chain by its start/end SID pair, or by index (0 = highest-ranked):

```yaml
- action: analyze_chains
- action: play_chain
  start: DEV
  end: PRD
# or: play_chain with index: 0
```

This replays that chain in the player during a scripted walkthrough. A ready-to-run example ships as `scripts/killchain_demo.yaml` — it builds a small landscape, analyses the chains, then replays the top path (by rank and by endpoints). Run it **with the GUI** so the replay is visible:

```bash
python3 sapmap.py --script scripts/killchain_demo.yaml --confirm
```

See [Scripted Scenarios](Scripted-Scenarios) for the full action catalogue.

## In the engagement report

The HTML [report](Reports-and-Diffs)'s **Lateral movement / trust chains** section opens with a static **storyboard** of the highest-severity path (a production-reaching chain when one exists): the ordered hops left-to-right, each arrow coloured by per-hop severity and captioned with its technique, dashed for untested hops. It's the print-friendly counterpart of the animated player, so the figure survives a PDF export.

## Via MCP

[`get_attack_chains()`](MCP-Server) returns the ranked chains as JSON; each chain's ordered `hops` carry a per-hop `method`, `severity` (5=CRITICAL … 2=LOW) and `untested` flag, so an agent can reason about or render the path step by step.

---
*All SIDs above (DEV / QA / PRD) are generic placeholders.*
