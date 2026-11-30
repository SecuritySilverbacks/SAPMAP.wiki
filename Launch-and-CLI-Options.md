# Launch & CLI Options

## Launch the GUI

```bash
python3 sapmap.py                                    # Auto-detect: pywebview or browser
python3 sapmap.py --browser                          # Force browser mode
python3 sapmap.py --port 8080                        # Custom port
python3 sapmap.py --load states/my_landscape.sapmap  # Resume a saved session
python3 sapmap.py --sdk /opt/nwrfcsdk/lib            # Set NW RFC SDK path
python3 sapmap.py --script scripts/demo_10kblaze.yaml  # Run scripted scenario with GUI
```

## CLI Options

| Option | Description |
|--------|-------------|
| `--load FILE` | Load a saved `.sapmap` state file |
| `--sdk PATH` | Path to SAP NW RFC SDK lib directory |
| `--sapology PATH` | Path to the SAPology checkout for Deep Scan (default: `../SAPology`) |
| `--port PORT` | HTTP server port (0 = auto-select) |
| `--host ADDR` | HTTP server bind address (default: `127.0.0.1`). Binding beyond loopback without `--auth` **fails closed** (see [Authentication](Read-Only-Mode#binding-beyond-loopback-now-fails-closed-issue-267)) |
| `--script FILE` | Run a scripted scenario (YAML/JSON) with GUI visualization ([details](Scripted-Scenarios)) |
| `--browser` | Force browser mode (skip pywebview) |
| `--no-gui` | Server only — open browser manually |
| `--auth` | Require HTTP Basic authentication on the GUI server (opt-in; PAM or static backend via `SAPMAP_AUTH_*`). See [Authentication](Read-Only-Mode#authentication---auth) |
| `--insecure-no-auth` | Permit a non-loopback `--host` bind **without** `--auth` — the explicit "I accept the exposure" override (e.g. a loopback-published Docker port). See [Authentication](Read-Only-Mode#binding-beyond-loopback-now-fails-closed-issue-267) |
| `--targets TARGETS` | Scan targets (CLI mode, implies --no-gui) |
| `--fast` | Fast scan mode (default) |
| `--deep` | Deep scan mode (full SAPology) |
| `--mcp` | Launch MCP server alongside GUI for LLM-driven operation ([details](MCP-Server)) |
| `--pure-rfc` | Use pure-Python RFC backend (saprfclib) instead of the SAP NW RFC SDK.  Requires Python 3.12+ and saprfclib installed.  Falls back to the C SDK if unavailable |
| `--allow-evasion` | Arm Tier 3 active-evasion techniques (SAL filter narrow, kernel-param dynamic-set, STAD silencing, DBTABLOG suppression, NWA log-config flip, ICM trace flip).  Without this flag, every Tier 3 entry point refuses with `EvasionGateError` |
| `--read-only` | Viewer-safe mode — disable every destructive action (see [Read-Only Mode](Read-Only-Mode)) |
| `--enable-loot-browser` | Enable a read-only loot browser + download endpoint reachable from the web GUI, gated by a per-run random token printed to the console at boot (see [Loot Browser](Loot-Browser)) |
| `-v, --verbose` | Verbose output |
| `--debug` | Enable debug logging |

---
