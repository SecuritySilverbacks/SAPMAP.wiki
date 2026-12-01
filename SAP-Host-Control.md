# SAP(Host)Control (Host Agent)

The **SAP Host Agent** (SAPHostControl / `saphostexec`, TCP **1128** HTTP / **1129** HTTPS) is a *host-level* management service: one per box, managing every SAP instance installed on it. Its highest-value capability is an **OS shell as `<sid>adm` / `sapadm`** via `/SAPHostControl.CGI` — and an OS shell on the host owns every SAP instance co-located there.

Historically SAPMAP folded 1128/1129 onto whichever SAP SID happened to share the host (the *"Inst XX / ports 1128,1129"* symptom), which mis-attributes a host service to one application instance. As of **issue #91**, the Host Agent is modelled as its **own first-class map entity** — a `⚙ HOST AGENT` box — so its capability, version / CVE exposure and host-lock state are attributed to the host service itself, and it participates in trust-chain / blast-radius analysis, the engagement report and the ATT&CK coverage map in its own right.

> The Host Agent entity lives outside `state.nodes` (like the [SAP Cloud Connector](SAP-Cloud-Connector) and [BTP](BTP-Integration) entities), so it is never swept up by SAP-node iterators, counts or a deep re-scan merge.

![SAP Host Agent — map entity and detail panel](images/host-agent-detail.png)

*A discovered SAP Host Agent as its own `⚙ HOST AGENT` map entity, wired to the co-located SAP systems it manages, alongside its detail panel: the 5-pip assessment bar, OS-exec-as-`sapadm` status, host-lock state and ATT&CK-tagged findings. (Synthetic lab values — on a plain discovery scan the agent confers nothing yet, so Exploit/Extract/Move stay dark until it is pwned.)*

## Discovery & Detection

Host Agents are discovered automatically during both **Fast** and **Deep** ([Scanning](Scanning)) scans:

- **Ports:** 1128 (`saphost_http`) / 1129 (`saphost_https`). Many hardened boxes mute plaintext 1128 but keep TLS 1129 open.
- **Corroboration:** a bare open 1128/1129 is only plotted when **either** a positive Host-Agent fingerprint answers (`GetSystemInstanceList`) **or** a real SAP system was discovered on the same host. A lone 1128/1129 with neither signal is *not* plotted (anti-clutter guard).
- **Port stripping:** 1128/1129 are stripped off the co-located SAP node, so they no longer show up as a phantom `Inst XX` on a neighbouring SID.
- **Through a [SAProuter](SAProuter-Support):** the direct SOAP fingerprint is skipped (it uses a plain socket that won't traverse the tunnel) and the node is corroborated purely by the co-located SIDs.

The `Discovered via` field records how it was found: `scan`, `hostagent_soap`, `sapology_deep`, or `exploit_probe`.

## Details Panel

Clicking the Host Agent box opens a detail panel carrying a **5-pip phase-progress bar** aligned with the SAP / SCC / BTP bars:

| Pip | Lights when |
|-----|-------------|
| **Scan** | Host Agent fingerprinted (reachable / version / source known) |
| **Vulns** | version-based CVE exposure flagged on the agent |
| **Exploit** | OS-exec as `sapadm` confirmed, or the agent is pwned |
| **Extract** | credentials / secrets captured off the host |
| **Move** | a co-located SAP system has been compromised via this host |

The panel also lists the host, SAPHostControl ports, version, OS-exec (`sapadm`) status, pwned / locked state, the **co-located SAP systems it manages**, and its findings.

## Right-Click Menu

| Action | Description |
|--------|-------------|
| 🔍 **View Host Agent Details** | Open the detail panel (rows + phase bar) |
| 💥 **Blast Radius (reachable from here)** | Flood every SAP system this agent reaches. Needs a **confirmed OS-exec / pwned** agent to show anything — see below |
| 🔗 **Analyze Trust Chains** | Run landscape-wide trust-chain analysis; a conferring Host Agent participates as a chain origin |
| 🔒 **Lock Host (exclude from contact)** | Host-scoped [Lock Guardrail](Lock-Guardrail): excludes the agent **and every co-located SAP system** from all further automated contact |
| 🔓 **Unlock Host (requires reason)** | Re-arm live testing against the host; a recorded reason is required |

A **Suggested Next** block appears at the top of the menu (and the matching items are highlighted) once the agent confers OS-exec — recommending **Blast Radius** and **Analyze Trust Chains**.

## Trust-Graph Participation

A Host Agent is a *host service*, not an attack step, until it **confers OS-exec** (`os_exec_capable`) or is **pwned**. Once it does, the trust-graph engine treats it as a first-class pivot:

- It is added to the graph under the sentinel **`HOSTCTL:<host>`**, with synthetic edges to every co-located SAP SID (trust type `hostagent_osexec`, carrying `SAP_ALL`-equivalent reach — an OS shell as `<sid>adm` owns the whole instance).
- It becomes a **BFS entry point**, so [Kill-Chain Player](Kill-Chain-Player) paths and [Blast Radius](Blast-Radius) floods can originate at the box and pivot into co-located systems.

> **Why Blast Radius can look empty.** On a plain discovery scan the agent is merely *discovered* — it confers nothing yet, so the forward flood returns "nothing reachable" and the Exploit/Move pips stay dark. Confirm OS-exec (exploit the agent) first; the box, its menu and its phase bar all render regardless.

## ATT&CK Coverage

Host Agents carry ATT&CK-tagged findings of their own (attached at discovery, since they live outside the findings bus' reach), so they light the [ATT&CK coverage grid](Detection-and-Defense) and the Navigator layer:

| Capability | Techniques |
|-----------|-----------|
| `recon.hostagent_fingerprint` (discovery) | **T1046** Network Service Discovery · **T1592** Gather Victim Host Info · **T1518** Software Discovery |
| `exploit.hostagent_osexec` (OS-exec, lights once the agent confers / is pwned) | **T1190** Exploit Public-Facing Application · **T1059** Command & Scripting Interpreter |

## Engagement Report

The HTML / Markdown [engagement report](Reports-and-Diffs) carries a dedicated **"SAP(Host)Control (Host Agent)"** section plus a KPI card, lists each agent's OS-shell-via-`/SAPHostControl.CGI` capability and CVE exposure, and draws the agent as its own box on the landscape SVG snapshot.

## Locking / Quarantine

The host-scoped [Lock Guardrail](Lock-Guardrail) (issue #85) applies to Host Agents: locking the agent's host excludes the agent **and every co-located SAP system on that box** from all further automated contact, while keeping it visible on the map and in the report. Unlock requires a recorded reason.

## Scripting

Lock / unlock are scriptable via the [Scripted Scenarios](Scripted-Scenarios) engine. The `target` is the **Host Agent host** (IP or hostname — whatever the map shows).

| Action | Target | Parameters | Description |
|--------|--------|-----------|-------------|
| `lock_hostcontrol` | Host Agent host | `reason`, `by` | Host-scoped lock (covers co-located SAP systems too) |
| `unlock_hostcontrol` | Host Agent host | `reason` *(required)*, `by` | Re-arm live testing; backend rejects a blank reason |

```yaml
name: "Quarantine a Host Agent host"
steps:
  # Exclude the Host Agent AND every co-located SAP system from contact
  - action: lock_hostcontrol
    target: "10.0.0.20"
    reason: "Change freeze — production host, read-only engagement"
    by: "operator"

  # ... later, re-arm with a recorded reason
  - action: unlock_hostcontrol
    target: "10.0.0.20"
    reason: "Window opened, change ticket CHG-1234 approved"
    by: "operator"
```

## MCP Server

The same operations are exposed as [MCP Server](MCP-Server) tools:

| Tool | Parameters | Description |
|------|-----------|-------------|
| `lock_hostcontrol_host` | `host`, `reason`, `by` | Host-scoped lock on a Host Agent host |
| `unlock_hostcontrol_host` | `host`, `reason`, `by` | Unlock (reason required) |

## Defensive Notes (Blue Team)

- **Firewall 1128/1129** to management networks only — the Host Agent should never be reachable from a user or DMZ segment.
- **Patch `saphostexec` / SAPHostAgent** to a current kernel patch level.
- **Require authentication + TLS** on SAPHostControl operations; rotate the `sapadm` credential.
- Treat an OS shell as `<sid>adm` / `sapadm` as **full compromise of every SAP instance on the host** — not a single-system event.

---
