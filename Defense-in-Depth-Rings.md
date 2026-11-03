# Defense-in-Depth Rings

The **defense-in-depth rings layout** rearranges the map so the crown jewel sits at the **centre** and every other system is placed on a concentric ring by its **exploit distance** — the shortest hop count from an internet-facing / compromised / credentialed entry point. One glance answers the question a flat landscape hides: *is production one hop from the edge, or five?*

It is a **layout lens** over the trust graph SAPMAP already computes (the same adjacency and entry points the [Kill-Chain Player](Kill-Chain-Player) and [Blast Radius](Blast-Radius) use). It performs **no new discovery or exploitation**.

## How the rings are built

- **Centre** — the crown jewel: the production system with the greatest exploit distance (the deepest, best-defended target). If no production system is reachable from an entry, the centre is left empty.
- **Rings outward** — one ring per hop of exploit distance. Entry points (distance 0) sit on the **outermost** reachable ring; each ring **inward** is one hop closer to the jewel. So a short landscape has few rings between the edge and the centre (exposed), a deep one has many (defence in depth).
- **Outer band** — systems with **no path from any entry** (and SAP Cloud Connector hosts, which aren't in the exploit graph) sit in a separated band beyond the entries, so "unreachable from the attack edge" reads at a glance.

Exploit distance uses the same **own-vs-reach** rule as the rest of the chain engine: you *own* a system by arriving over a propagating edge (SAP_ALL / trusted RFC / forged MYSAPSSO2 ticket) and can then pivot through it; you *reach* a system when any owned system has an edge to it, even a plain RFC logon. A system reachable only through a longer owning path still lands on its true ring.

## Using it in the GUI

**View → 💥 Layout: Defense-in-Depth Rings** toggles it on. A toast reports the headline — e.g. *"production is 3 hops from the attack edge (2 unreachable from any entry)."*

It is a **toggle**: turning it on snapshots your current node positions, and turning it **off restores them** exactly — so you can flip into the rings view and back without losing a hand-arranged layout. Switching to any other layout (Circle / Star / Hierarchy / Group by Stack / Reset) simply replaces the rings view. The existing hide/filter toggles still apply.

## Driving it from a script

The rings layout is a mode of the existing `layout` verb:

```yaml
- action: layout
  mode: rings      # aliases: defense, defense_rings
```

Run it **with the GUI** so the rearrangement is visible. See [Scripted Scenarios](Scripted-Scenarios) for the full action catalogue.

---
*All SIDs discussed elsewhere (DEV / QA / PRD) are generic placeholders.*
