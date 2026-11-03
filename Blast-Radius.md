# Blast Radius

The **blast-radius flood** answers the blunt question *"own this box — what else falls?"* directly on the map. Click a system and everything reachable from it lights up **ring by ring, colour-graded by hop distance**. The inverse view starts from a crown jewel and floods everything that **can reach it** — the exposure cone.

Where the [Kill-Chain Player](Kill-Chain-Player) replays one ranked *path*, the blast-radius flood shows the whole reachable *set* at a glance. It is a **view over the RFC/trust graph SAPMAP already computes** — the same adjacency and the same propagation rule the chain ranker walks. It performs **no new discovery or exploitation**.

## Reach vs. own

The flood distinguishes two things, because conflating them overstates reach:

- You **own** a system when you arrive over a **propagating** edge — SAP_ALL, a trusted RFC (log in as anyone), or a forged MYSAPSSO2 ticket — so you fully control it and can use *its* outbound destinations.
- You **reach** a system when any owned system has an edge to it; the last hop need not propagate (a plain RFC logon still *reaches* a box).

So a system can be reached over a weak edge yet only be pivoted *through* via a stronger path — and only ownership lets the flood continue past it. Each ring is the **shortest reach distance**, and the forward flood and the inverse cone are exact inverses: `J` is reachable from `S` **iff** `S` is in the exposure cone of `J`.

## Using it in the GUI

Two ways to trigger a flood, from any node on the map:

**Context menu** (works any time) — right-click a node:
- **💥 Blast Radius (reachable from here)** — flood what this node can reach.
- **🎯 Exposure Cone (who can reach this)** — flood everything that can reach this node.

**Blast-Radius Mode** (View → *Blast-Radius Mode*) — while it is on, **left-click** a node floods forward and **right-click** floods the inverse; node dragging is suspended until you turn it off.

Either way, the flood animates outward one hop-ring at a time (the edge draws on, the landing system pulses), and leaves a **persistent, distance-graded outline** on every reached node. A legend shows the count — *"N systems reachable in ≤ K hops"* — with a swatch per ring. The anchor node carries a dashed outline. Click empty map space (or the legend's ✕) to clear.

The ring colours run near → far:

| Ring | Colour |
|---|---|
| hop 1 | Red |
| hop 2 | Orange |
| hop 3 | Yellow |
| hop 4 | Green |
| hop 5 | Cyan |
| hop 6 | Indigo |
| beyond | Grey |

## Driving it from a script

The scripting engine has a `blast_radius` verb (a GUI view command, like `highlight_chain` / `play_chain`). Give it the node and the direction:

```yaml
# flood what PRD can reach
- action: blast_radius
  sid: PRD
# flood who can reach PRD (the exposure cone)
- action: blast_radius
  sid: PRD
  mode: inverse
```

`mode` defaults to `forward`. Run it **with the GUI** so the flood is visible. See [Scripted Scenarios](Scripted-Scenarios) for the full action catalogue.

## In the engagement report

The [report](Reports-and-Diffs) has a **Blast radius** section (after the trust-chains section). For each foothold you hold it tabulates how much of the landscape falls — *reachable count, max hops, and the per-ring breakdown* — and names the widest-reaching foothold (the one worth containing first). A second table gives the **crown-jewel exposure** — for each production system, how many systems can reach it and from how few hops away. It is the print-friendly, headless counterpart of the interactive flood.

## Via MCP

[`get_blast_radius(sid, mode)`](MCP-Server) returns the flood as JSON: the reachable nodes grouped into shortest-distance `rings`, each node carrying `hop` / `method` / `severity` / `untested` / `via`, plus `reachable` and `max_hop` totals. `mode` is `forward` (default) or `inverse`.

---
*All SIDs above (DEV / QA / PRD) are generic placeholders.*
