# SNC Posture

The **SNC posture** is SAPMAP's per-system verdict on whether SNC is required, optional, or absent on the RFC path. It is derived from how the target behaves under three probes — a TCP reachability check on `3300+sysnr` and `4800+sysnr`, an unauthenticated `RFC_SYSTEM_INFO`, and an SNC-authenticated `RFC_SYSTEM_INFO` — then collapsed to one of **8 verdicts**. The value lives on `SAPNode.snc_posture`, round-trips with `.sapmap` files, and is surfaced in the inventory table, the details panel, the KPI header, and the engagement report (see [SNC Support](SNC-Support) for the operator identity side, and [Pure-Python RFC Backend](Pure-Python-RFC-Backend) for how the SNC-auth path chooses `snc_pse` vs `snc_lib`).

Where [SNC Support](SNC-Support) tells you *how to speak SNC*, this page tells you *what we learned about the other side*.

## The 8 verdicts

| `snc_posture` | What SAPMAP saw | What it means |
|---|---|---|
| `""` *(empty)* | Classifier didn't run or returned a transient error | No verdict — treat as unknown |
| `no_sap_signal` | Neither `3300+sysnr` nor `4800+sysnr` is reachable | Probably not an SAP system, or firewalled end-to-end |
| `none` | `3300+sysnr` answers RFC; no SNC is negotiated | **SNC is not enforced.** Classic unencrypted RFC. |
| `optional` | Both `3300+sysnr` and `4800+sysnr` answer RFC | SNC is available but not forced — plain and SNC accept connections |
| `enforced_no_creds` | `4800+sysnr` reachable, `3300+sysnr` not; no SNC identity configured on our side *or* no looted PSE reaches this target | **SNC is enforced.** We can't currently speak SNC to it (our-side gap) |
| `enforced_handshake_failed` | SNC-authed probe failed before logon — TLS/CCL/`snc_pse` handshake rejected | **SNC is enforced.** Our client identity doesn't satisfy the target's `snc/permit/*` ACL |
| `enforced_logon_failed` | SNC handshake OK; RFC logon rejected (bad credentials, lock, auth failure) | **SNC is enforced.** Our identity was accepted on the wire; the app-layer credentials weren't |
| `reachable_auth` | SNC-authed `RFC_SYSTEM_INFO` succeeded | **SNC is enforced and we can speak it.** The looted PSE (or operator posture) is accepted end-to-end |

**Sticky semantics.** A transport-class error (socket reset, timeout, SAProuter hiccup) returns `""` and the prior posture is left intact. Only the three deterministic probe outcomes above overwrite it. This prevents a flaky network from demoting a known `reachable_auth` to `enforced_handshake_failed`.

## How the classifier decides

```
┌─ TCP 3300+sysnr reachable? ─────────┐
│                                      │
│  no                      yes         │
│   │                       │          │
│   ▼                       ▼          │
│  TCP 4800+sysnr?        TCP 4800+sysnr? ─── both reachable ──► optional
│   │                       │                                      
│   ├─ no  ──► no_sap_signal                                        
│   │                       └─ only 3300 ──► none                   
│   └─ yes ──► SNC-auth probe needed                                
│                │                                                   
│                ▼                                                   
│  ┌─ have cred reaching this target? ──┐                           
│  │                                      │                           
│  │  no ──► enforced_no_creds            │                           
│  │                                      │                           
│  │  yes ──► RFC_SYSTEM_INFO over SNC ───┤                           
│  │            │                         │                           
│  │            ├─ handshake phase fail   │                           
│  │            │   ──► enforced_handshake_failed                   
│  │            │                                                     
│  │            ├─ logon phase fail                                   
│  │            │   ──► enforced_logon_failed                       
│  │            │                                                     
│  │            ├─ transport phase fail                               
│  │            │   ──► "" (sticky)                                   
│  │            │                                                     
│  │            └─ success                                            
│  │                ──► reachable_auth                                
└──┴──────────────────────────────────────┘
```

**Gates that keep the SNC-auth probe cheap.**

- **Reach-hint gate.** If the picked credential's source SID has a known STRUSTSSO2 trust graph (`state.reach_targets_for_snc_identity(source_sid)`), the probe is skipped when the target isn't in that set — the verdict stays `enforced_no_creds`. This is a prioritisation gate, not an ACL verdict (SNC acceptance also depends on `snc/permit/*`), but it avoids one TCP + one handshake per out-of-reach system.
- **Per-node rate limit.** The classifier re-probes a given node at most every **300 s** — repeated map refreshes or state imports do not spam the target. The last probe timestamp lives under `node.snc_info['last_probe_at']`.
- **No credentials → no SNC-auth attempt.** `enforced_no_creds` is reached without any SNC handshake being issued. The `3300`/`4800` reachability check is the only network I/O.

## Where posture shows up

### Map node and details panel

A posture badge sits in the node's detail panel between the SID header and the Scan block. The badge's colour matches its strength:

| Posture | Badge |
|---|---|
| `reachable_auth` | success (green) |
| `enforced_logon_failed` | info (blue) — handshake worked, only credentials failed |
| `enforced_handshake_failed` | warning (amber) — target rejects our identity |
| `enforced_no_creds` | warning (amber) — our-side gap |
| `optional` | neutral — SNC available, not forced |
| `none` | neutral — plain RFC only |
| `no_sap_signal` | neutral — probably not SAP |
| `""` | hidden |

### Inventory table

The inventory table (details panel's *All systems* tab, and the engagement report's inventory) carries an **SNC posture** column that renders the same badge. Rows for non-RFC objects (SCC, BTP) render `n/a` — the classifier is RFC-only.

### KPI card

The engagement report's header has a **SNC-enforced systems** KPI card that counts nodes with posture in `{enforced_no_creds, enforced_handshake_failed, enforced_logon_failed, reachable_auth}` — i.e. everything we observed as SNC-mandatory, regardless of whether we got through. The card is rendered next to the existing BTP KPI.

### Report Markdown table

```
| SID | Host | ... | SNC posture |
|---|---|---|---|
| ... | ... | ... | **reachable_auth** |
| ... | ... | ... | enforced_no_creds |
```

The HTML inventory uses the badge classes, Markdown uses bold on the stronger verdicts.

## Scripting and MCP

### Scripting

The YAML scripts expose it read-only via the standard system detail:

```yaml
- action: assert
  node_sid: PRD
  field: snc_posture
  equals: reachable_auth
```

### MCP

`get_system_detail` returns:

```json
{
  "sid": "PRD",
  "snc_posture": "reachable_auth",
  "snc_partnername": "p/secude:CN=...",
  "snc_posture_last_probe": "2026-11-13T...Z"
}
```

For an AI pair-up: the posture answers *should I try this as an SNC target?* without re-probing. The partner name is only populated when SNC has been seen on the wire; the last-probe timestamp is the gate on re-issuing the classifier.

## Troubleshooting

- **Everything comes back `enforced_no_creds`.** The operator posture (SECUDIR + sapcryptolib + identity) isn't configured, *or* no looted PSE is wallet-active, *or* the active identity doesn't reach any discovered target in the STRUSTSSO2 graph. Open *Actions* → *Configure SNC* and either configure the operator posture or pick a looted PSE from *Active SNC client identity*.
- **`enforced_handshake_failed` on a box where you expected trust.** The target's `snc/permit/*` ACL does not list our SNC name — the STRUSTSSO2 reach hint is advisory, not an ACL verdict. See the reach-hint note in [SNC Support](SNC-Support#the-reach-hint-is-a-hint-not-an-acl-verdict).
- **`enforced_logon_failed` only.** Good news — SNC is working. The app-layer credentials failed; try a different user or check that the cred bundle you forged is for the right client.
- **Posture stays `""` across refreshes.** Either every probe hit a transport-class error (sticky empty; see [SNC Support](SNC-Support) for the SAProuter / timeout caveats) or the node isn't ABAP (the classifier is RFC-only).

## See also

- [SNC Support](SNC-Support) — operator / looted-PSE identity side (how SAPMAP speaks SNC)
- [Pure-Python RFC Backend](Pure-Python-RFC-Backend) — the saprfclib 0.2.0 path selection
- [MYSAPSSO2 Ticket Forgery](MYSAPSSO2-Ticket-Forgery) — how looted PSEs enter the wallet
- [Scanning](Scanning) — the discovery-time scan entry point that runs the classifier
