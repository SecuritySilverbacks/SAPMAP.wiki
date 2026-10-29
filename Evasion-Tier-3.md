# Evasion & Detection Avoidance (Tier 3)

Tier 3 techniques temporarily suppress SAP-native monitoring controls during an engagement window, then auto-restore the original configuration on exit.  Designed for **authorized red-team exercises** where the scope explicitly includes detection-evasion testing against SAP SOC / SIEM pipelines.

## Arming

All Tier 3 entry points are gated behind a CLI flag and a per-node baseline:

```bash
python3 sapmap.py --allow-evasion          # arm gate for the session
```

Once armed, a red **⚡ Tier 3 Armed** banner appears in the GUI.  Before any mutation can run, the operator must right-click the target node → Evasion → **Capture Evasion Baseline** to snapshot the current state (kernel params + SAL slot config + filter rows).  The baseline is saved to `loot/baseline/<SID>/baseline_<ts>.json` and serves as the restore target.

## Techniques

### SAL Slot Disable

Right-click → Evasion → **Disable SAL Slot(s)**

Temporarily disables one or more Security Audit Log recording slots for a configurable hold window (default 60 s), then auto-restores.

**Dual-path writer:**

| Path | FM | Persistence | SM19 header changed? |
|------|-----|------------|----------------------|
| Stealth (primary) | `RSAU_UPD_AUDIT_CONFIG` | Shared memory only | No — "Last changed by" stays at previous date |
| Fallback | `RSAU_API_SET_PROFILE` | Disk + shared memory | Yes — updates "Last changed by" to SAPMAP00 |

The stealth path is attempted first.  If the legacy `RSAU_GET_AUDIT_CONFIG` / `RSAU_UPD_AUDIT_CONFIG` function modules are not available on the target kernel, the code falls back to the API path transparently.

**Slot selection:** Single slot (`1`), comma-separated (`1,2,3`), or `ALL` (flips every slot whose STATUS is currently active).

**Live countdown timer:** While slots are disabled, a pulsing activity-bar entry shows the remaining hold time (e.g. "🚨 SAL slot(s) 1,2 DISABLED — 42s").

**Connection management:** The stealth path opens/closes RFC connections per operation (read → write → sleep → restore) rather than holding a single connection open during the hold window, preventing timeouts on long holds.

### Kernel Parameter Dynamic-Set

`tier3_set_param(state, node, param, value, ...)` — sets an SAP profile parameter at runtime via `TH_SET_PARAM` (shared memory only, no profile file change).  The original value is read first and restored automatically when the evasion window closes.

### RSAU API Surface Probe

Right-click → Evasion → **Probe RSAU API Surface**

Discovery-only read that calls `FUNCTION_EXISTS` + `RFC_GET_FUNCTION_INTERFACE` for each FM in the `RSAU_API_*` family (`GET_AUDIT_CONFIG`, `SET_PROFILE`, `GET_PROFILE`, `SET_PARAM`, `GET_PARAM`, `UPD_AUDIT_CONFIG`).  Dumps each existing FM's IMPORT/EXPORT/TABLES signature to `loot/baseline/<SID>/rsau_api_probe_<ts>.json`.  Pure metadata — no SAL config is touched.

### Dynamic SAL Profile Dump

Right-click → Evasion → **Dump Dynamic Profile**

Calls `RSAU_API_GET_PROFILE(ID_DYN_CONF='X')` and dumps the verbatim `ET_FILT` / `ET_FILTEX` / `ET_TEXT` / `ET_LOG` rows to `loot/baseline/<SID>/dyn_profile_<ts>.json`.  Reveals the exact 12-field RSAUPROF row shape the writer needs to construct.  Pure read — no mutation.

### Virtual SAP Death Star (ptrace SAL suppressor)

Right-click → Evasion → **Arm Death Star** / **Disarm Death Star**

Deploys Julian Petersohn's [`sap_audit_hook`](modules/postex/vendor/sap_audit_hook.c) to `/tmp` on the target as `<sid>adm`, then PTRACE_ATTACHes to every `disp+work` worker and plants `INT3` breakpoints at the audit-writer callsites inside `rsauwr1ex` — `fwrite` for the file sink, `write_event_to_DB` (all overloads — see below) for the DB sink, `EtdSenderIsActive` + `EtdSendEvent` for SAP Enterprise Threat Detection.  Every trap dispatches to a handler that either lets the write through or (in `--suppress` mode) rewrites `RIP` past the call site with `RAX=0` — the audit event is silently dropped in-memory across all three sinks.

**Prerequisites:**
- `<sid>adm` shell access via any OS-exec channel (SAPXPG P1→P2→P3, SXPG, LPE)
- Linux `kernel.yama.ptrace_scope <= 1` (default on RHEL / SUSE / Ubuntu without hardening)
- Vendored pre-built binary (`sap_audit_hook.linux-x86_64`, 91 KB stripped, musl-static) — no compiler on the target needed

**Arm flow:** Chunked SXPG-safe base-64 upload of the 91 KB binary (~7 min on typical hosts, with elapsed / ETA / KB/s in the operator console + per-50-chunk `wc -c` size-verify) → chmod +x → SAL audit-file auto-discovery (`find /usr/sap/<SID>/*/log/*.AUD` for the `--audit-file` inotify-poison path) → `disp+work` audit-symbol diagnostic (see next) → launch detached via `setsid` with `exec >>` subshell FD redirects (works around SUSE PrivateTmp mount-namespace quirks) → pidfile-based liveness verify.

**Filter:** `filter_classes` is a comma-separated list of SAL event classes (`AUW,AU3,EUP`).  Empty string → suppress every class (default).

**Kernel 793 / S/4HANA 2023 dual-overload fix:** disp+work on kernel 793 ships **two** overloaded `write_event_to_DB` functions.  Julian's original hook resolved only the first symbol match, leaving CUZ / BU4 / AU3 / AU1 writes on the second overload completely un-hooked (SM20 kept receiving events while armed).  SAPMAP's vendored copy of the hook now walks the entire `.symtab` collecting up to 6 STT_FUNC matches for the demangled `write_event_to_DB` prefix, then plants a breakpoint at every rsauwr1ex call site targeting any overload.  Confirmed working on S4H 793 in July 2026 — SM20 clean during arm window.

**Auto symbol diagnostic:** Every arm runs a `nm -C` dump of the target's `disp+work` binary (with `readelf -s` fallback), server-side-grepped for audit-writer patterns (`write.*_to_.*DB`, `rsau_`, `AI_write`, `arch_write`, `EtdSend*`, `flush_ae`, `insert_rsauxad`), and categorises the matches in the operator log.  When a future SAP kernel renames or splits an audit-writer function, the diagnostic surfaces the new symbol name so the hook can be extended without guesswork.

**Disarm flow:** Read pidfile → SIGTERM the hook → the hook's SIGTERM handler runs `detach_all()` which restores every INT3 byte in the target `disp+work` text segment and releases ptrace.  Idempotent: safe to call when no hook is armed.

**Vendor build:** `modules/postex/vendor/build_sap_audit_hook.sh` rebuilds the binary via `musl-gcc -O2 -static` and re-runs a `--help` sanity check + strip.  Rebuild whenever `sap_audit_hook.c` changes.

## Architecture

- **`modules/postex/sapmap_evasion_baseline.py`** — Baseline snapshot capture, SAL config readers/writers (`read_legacy_sal_config`, `write_legacy_sal_config`, `capture_baseline`)
- **`modules/postex/sapmap_evasion_tier3.py`** — Technique entry points (`tier3_sal_slot_disable`, `tier3_set_param`, `probe_rsau_api_surface`, `tier3_probe_dyn_profile`, `tier3_capture_baseline_only`)
- **`modules/core/sapmap_gui.py`** — REST API routes for each technique (POST `/api/node/<sid>/tier3_sal_slot_disable`, etc.)
- **`modules/core/sapmap_html.py`** — Evasion submenu in the right-click context menu, armed-bar, countdown timer

## Restore Guarantees

Every Tier 3 mutation is wrapped in a try/finally block.  The original state (from the baseline snapshot) is replayed via the same writer FM on exit — even if the hold window is interrupted by an exception or process kill.  The stealth SAL slot writer opens a fresh RFC connection for the restore call, so a stale connection doesn't block rollback.

---
