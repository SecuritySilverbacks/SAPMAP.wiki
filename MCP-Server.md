# MCP Server

SAPMAP includes a [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server that exposes SAPMAP's capabilities as 30 curated tool functions plus a generic passthrough, allowing LLM agents (Claude, GPT, etc.) to drive SAPMAP programmatically.  The MCP server runs as a separate process using stdio transport, connecting to SAPMAP's Bottle HTTP server over localhost.

## Quick Start

```bash
# Terminal 1: Start SAPMAP
python3 sapmap.py --no-gui --port 8080

# Terminal 2: Run the MCP server standalone
python3 modules/mcp/sapmap_mcp_server.py --port 8080
```

Or launch both together:

```bash
python3 sapmap.py --mcp --port 8080
```

## Claude Code (.mcp.json)

Create a `.mcp.json` in the SAPMAP directory (already gitignored):

```json
{
  "mcpServers": {
    "sapmap": {
      "command": "python3",
      "args": ["modules/mcp/sapmap_mcp_server.py", "--port", "8080"]
    }
  }
}
```

Then start SAPMAP (`python3 sapmap.py --no-gui --port 8080`) and open Claude Code in the same directory — it will detect and offer to connect to the SAPMAP MCP server.

## Claude Desktop (claude_desktop_config.json)

```json
{
  "mcpServers": {
    "sapmap": {
      "command": "python3",
      "args": ["modules/mcp/sapmap_mcp_server.py", "--port", "8080"],
      "cwd": "/path/to/SAPMAP"
    }
  }
}
```

## MCP Inspector (debugging)

```bash
npx @modelcontextprotocol/inspector python3 modules/mcp/sapmap_mcp_server.py --port 8080
```

Opens a browser UI to browse tool schemas, call tools interactively, and inspect JSON-RPC traffic.

## Available Tools (30)

| Tool | Description |
|------|-------------|
| **Landscape & State** | |
| `get_landscape` | Current landscape state — systems, findings, tasks |
| `get_system_detail` | Detailed info for a specific SID |
| `get_findings` | All security findings by severity |
| `get_attack_chains` | RFC trust-chain attack path analysis — each chain's ordered `hops` carry a per-hop `method` / `severity` / `untested` (see [Kill-Chain Player](Kill-Chain-Player)) |
| `get_blast_radius` | Flood one system's reachable set over the RFC/trust graph (`mode` `forward` = what it can reach, `inverse` = who can reach it) — nodes grouped into distance `rings` with per-node `hop` / `method` / `severity` / `via` (see [Blast Radius](Blast-Radius)) |
| `save_state` | Save session to `.sapmap` file |
| **System Management** | |
| `add_system` | Add an SAP system to the map |
| `set_credentials` | Store credentials for a system |
| `configure_system` | Set system type, DB, OS, SAProuter |
| **Scanning & Discovery** | |
| `scan_network` | Scan a network range for SAP systems |
| `probe_system` | Probe a system (RFC info, clients, SNC, ports) |
| `check_default_credentials` | Test 16 default SAP credentials |
| **Vulnerability Checking** | |
| `check_vulnerability` | Check specific CVEs (GW, MS, MS text/dump info leak, 31324, **42884** (AS Java EP PCM JNDI injection — `vuln="cve_2025_42884"` per-node / `vuln="all_cve_42884"` landscape), RECON, ICMAD).  Pass `vuln="ms_info"` (per-node) or `vuln="all_ms_info"` (landscape sweep) for the CVE-2026-120179 MS text/dump info disclosure (SAP Note 3830809; ACL config SAP Notes 1421005 / 2696233).  Pass `vuln="wsrfc"` (per-node) or `vuln="all_wsrfc"` (landscape) for the [WebSocket RFC](WebSocket-RFC) transport-posture check at `/sap/bc/rfc` (issue #305 — not a vulnerability, a transport-reachability fact). |
| **Exploitation** | |
| `exploit` | Execute exploitation actions (requires `confirm: true`) |
| `exec_command` | OS command execution on pwned systems.  `method=` picks the channel: `gateway`, `sxpg`, `cve_31324`, `cve_42884`, `sapcontrol`, `soap_rfc`, or (issue #305 PR 3) `wsrfc` — SXPG routed over [WebSocket RFC](WebSocket-RFC) on `/sap/bc/rfc` for firewalled targets where neither CPIC nor SOAP-RFC are reachable. |
| `autopwn` | Full convergence loop — scan → exploit → propagate |
| **RFC & Lateral Movement** | |
| `manage_rfcs` | RFC destination discovery, testing, propagation |
| `create_user_via_rfc` | Create SAPMAP user on remote system via RFC destination |
| `create_tcpip_dest` | Create TCP/IP (Type-T) RFC destination for pivoting |
| `sapcontrol_osexecute` | OS command execution via SAPControl Type-G destination |
| **Data Extraction** | |
| `extract_data` | Hashes, SecStore, tables, OA2C, Java artifacts |
| **Cloud & SCC** | |
| `scc_action` | SAP Cloud Connector operations |
| `btp_action` | BTP cloud lateral movement |
| **Identity & Persistence** | |
| `ticket_forgery` | MYSAPSSO2 ticket forging and fanout |
| `ssh_lateral` | SSH key harvesting, testing, planting |
| **RanSAPware** | |
| `ransapware` | RanSAPware Awareness PoC operations |
| **Reporting & Cleanup** | |
| `business_impact` | Impact assessment scenarios |
| `export_report` | Generate engagement report |
| `cleanup` | Remove SAPMAP-created users |
| **Generic** | |
| `run_sapmap_action` | Passthrough for any scripting action not covered above |

## Safety

All exploitation and lateral movement tools require `confirm: true` to execute — without it they return a preview of what would happen.  This mirrors the `--confirm` gate from Scripted Scenarios and prevents accidental exploitation by an LLM agent.

## Resources

The MCP server also exposes read-only MCP resources:

- `sapmap://landscape` — Full landscape state with system summaries
- `sapmap://findings` — Security findings sorted by severity
- `sapmap://console` — Recent console output from SAPMAP operations
- `sapmap://chains` — RFC trust-chain attack paths

---
