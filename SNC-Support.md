# SNC Support

> SAPMAP's **per-system SNC verdict** (does the target enforce SNC, is our identity accepted, is this box even reachable?) lives on its own page — see [SNC Posture](SNC-Posture). This page is the operator-side setup; that page is what we learned about the targets.

SAPMAP can leverage SNC for RFC connections. In order to do that, you need a key pair in form of a PSE file and the SAPCRYPTOLIB package from me.sap.com. When SNC for server-to-server RFC connections is configured on the target, you need a key pair that is trusted by the target. The safest way to get one is to steal `SAPSNCS.pse` from a pwned application server. Currently, only Linux is supported.

> **"Linux" means the host running SAPMAP — not the target.** The one-OS constraint is about the machine SAPMAP runs on (where the SAPCRYPTOLIB and `SECUDIR` live); it says nothing about the target SAP system. SNC is negotiated on the wire, so SAPMAP speaks SNC to a target on **AIX, Windows, HP-UX, Linux, …** exactly the same way — there are no target-OS-specific steps. You only need SAPMAP itself to run on Linux.

> **Scope: SNC applies to the RFC path only.** The plaintext-DIAG features (client enumeration, the DIAG login-screen scan) are **not** SNC-wrapped. On a target that enforces SNC for GUI logon (`snc/only_encrypted_gui=1`) those stay blocked regardless of your SNC config — that is the server correctly refusing cleartext, not a SAPMAP limitation. To read the client list on such a target, use the SNC-RFC path instead (e.g. `RFC_READ_TABLE` on `T000`).

## Installation

1. Create a directory on the box that runs sapmap. Unpack the SAPCRYPTOLIB.SAR into that directory. Globally set the `SECUDIR` environment variable to that directory.
2. Copy your PSE file into `$SECUDIR`. In case you stole a `cred_v2`, use pysap (https://github.com/OWASP/pysap/blob/master/pysap/SAPCredv2.py) to extract the PIN. Then change the PIN to the empty PIN. (`sapgenpse seclogin -r`).
3. In SAPMAP, choose the menu item *Actions* ──► *SNC Configuration*. Please note that SAPMAP must also access the environment variable `SECUDIR`.
4. If the dialog that opens says "SNC Configuration not ok" you need to check steps 1 and 2. In that case, the OS process running SAPMAP cannot see `SECUDIR` and thus not access the shared object and the PSE. Otherwise continue to 5.
5. Click on "Test SNC Configuration". SAPMAP will start a subprocess running `sapgenpse seclogin`. It will determine the SNC name used by SAPMAP which appears in the text field "SNC Identity".

## SNC communication to targets

Now SAPMAP is capable of speaking RFC over SNC. SAPMAP chooses to speak SNC to a target as soon as you maintain the "SNC name" on the target. That can be done throught the context menu on server nodes. Whenever SAPMAP tries to establish an SNC connection to a target, it will automatically determine the target port for RFC based on the SNC configuration. This means: Is SAPMAP correctly SNC configured and target has an SNC name? RFC port is 4800 + sysnr. Is one of the two conditions not met? RFC port is 3300 + sysnr.

The SNC name can also be set without typing it: a SAP UI landscape XML import picks up the `sncname` attribute on each `<Service>` entry and stores it on the node automatically (issue #163). Re-importing over an already-known system fills in a missing SNC name without overwriting anything else.

The same SNC gate applies to the password-spray **RFC fallback** (issue #106) that validates SYSTEM / COMMUNICATION / SERVICE users (`USTYP B/S/C`) which DIAG cannot confirm: when a target carries an SNC name and the global SNC posture is configured, the name is threaded through the spray engine into the credential check, so those service-user candidates can be validated against SNC-only targets as well (issue #168).

## Looted-PSE SNC client identity (issue #137)

The *operator posture* above (your own `SAPSNCS.pse` under `SECUDIR`) is SAPMAP's default SNC client identity. **Issue #137 lets a PSE pulled off a pwned SAP box stand in as the client identity instead.** A looted `SAPSYS.pse` IS the box's own SAP signing identity, so every landscape system that already trusts that box — anything whose SNC ACL lists its SNC name, or whose STRUSTSSO2 carries its cert — accepts SNC handshakes from SAPMAP once SAPMAP presents it as the client identity. The classic *pwn one box → loot its PSE → RFC over SNC everywhere it's trusted* pivot.

### Auto-populate: looted PSEs enter the wallet on their own

The forge chain (`Forge MYSAPSSO2 Ticket` on a pwned ABAP node) already extracts `SAPSYS.pse` + `cred_v2` into `loot/pse/<SID>_<timestamp>/`. SAPMAP now registers every such extraction as an `SNCCredential` on the state. The *wallet* lives on `SAPMAPState.snc_credentials`; one entry per looted PSE, keyed `<source-SID>:<PSE-stem>` (a later PSE looted from the same box with a different loot path gets a `#2` suffix instead of overwriting the first; re-adding the identical `pse_path` updates in place). The wallet round-trips with the `.sapmap` file.

Nothing is activated automatically — until you pick one, the operator posture keeps being used.

### Activate a looted PSE from the GUI

Two paths; both do the same thing (update `SAPMAPState.active_snc_cred_id` and re-mirror into `sapmap_rfc`):

**Per-node (fast path).** Right-click the source node → **🔑 Use this PSE as SNC identity** (under the Settings submenu). The item is hidden on nodes whose PSE is not in the wallet. On a box that yielded multiple PSEs the direct activate is skipped and the Configure SNC modal opens so you pick explicitly from the switcher.

**Configure SNC modal (full control).** Open *Actions* → **🔒 Configure SNC**. A new **Active SNC client identity** block shows the live SNC name, the effective path label (`native` / `cryptolib` / `unprobed`, derived from the key type and the `path_pref` override), and a *likely-reach* hint. A `Switch to looted PSE` `<select>` lists every wallet entry with its path hint — *Activate selection* switches the active identity; *Revert to operator* clears it. Note: the Active block's path label is a hint derived from the key type; the actual on-the-wire path is additionally gated by which RFC backend is active (see the table below) — so on the NW RFC SDK an RSA entry still runs through CommonCryptoLib at connection time even though the modal says `native`.

The ctx-menu refreshes on the next poll (800 ms) after a forge, so you can right-click the newly-pwned box and the item is already there.

### Path selection — saprfclib 0.2.0 native vs CommonCryptoLib

saprfclib 0.2.0 ships a **pure-Python SNC** path (`snc_pse`) that needs no CommonCryptoLib binary at all for RSA PSEs. SAPMAP selects per PSE:

| Backend active | PSE key | SAPMAP uses |
| --- | --- | --- |
| saprfclib 0.2.0 (pure Python) | **RSA** | **Native path** — `snc_pse` + `snc_pse_pin` only. No `SECUDIR`, no `libsapcrypto.so`, no sapgenpse. |
| saprfclib 0.2.0 (pure Python) | EC | CommonCryptoLib path — needs `SECUDIR` + `libsapcrypto.so` as in *Installation* above. |
| NW RFC SDK (`libsapnwrfc`) | any | CommonCryptoLib path. |

The key type is probed with saprfclib's own PSE loader the first time a cred is activated, and the verdict is persisted onto the cred (`key_is_rsa`). You can override with the `path_pref` field on the cred (`auto` / `native` / `cryptolib`).

Note: SAP **system** PSEs are commonly EC, so most *looted* PSEs route to the CommonCryptoLib path — that is `randomstr1ng/saprfclib#64`, the upstream gap for native EC. The *operator* RSA PSE still works on the no-binary native path.

### The reach hint is a hint, not an ACL verdict

The modal and the engagement report both show a *likely reach* list for the active looted identity. This is derived from the STRUSTSSO2 trust graph (`state.reach_targets_for_snc_identity(source_sid)` — targets whose STRUSTSSO2 trusts the looted PSE's issuer). **SNC acceptance also depends on `snc/permit/*` ACLs which SAPMAP does not yet model**, so treat the reach number as a prioritisation aid, not a yes/no. A target that *doesn't* appear in the reach list may still accept the identity if its SNC ACL happens to list that SNC name directly.

### Scripting

```yaml
- action: set_snc_identity
  cred_id: "S4H:SAPSYS"           # canonical: wallet key
# — or —
- action: set_snc_identity
  source_sid: S4H                  # convenience: errors on ambiguity
# — or —
- action: set_snc_identity          # empty → revert to operator posture
```

Not destructive — identity selection opens no socket.

### MCP

Three tools surface the wallet to an AI pair-up:

```
list_snc_identities()              # lists wallet + active selection (PIN never returned)
set_snc_identity(cred_id="S4H:SAPSYS")          # or source_sid="S4H"
clear_snc_identity()
```

### Engagement report

The engagement report (Markdown + HTML) grows an **SNC client identity (looted PSEs)** section that lists every looted PSE with its source SID, SNC identity, effective path, likely-reach SIDs, and loot timestamp. The PIN is **never** rendered. The section drops out cleanly when the wallet is empty.

## Constraints

* Valid targets are only ABAP application servers.
* **Pure-Python saprfclib (0.2.0+) can carry SNC on its own for RSA PSEs** — no CommonCryptoLib needed on the SAPMAP host. EC PSEs (common for system PSEs) still need `libsapnwrfc` **or** CommonCryptoLib + `SECUDIR`.
* No coexistance of SNC and non-SNC for an individual system. Either SNC exclusive or plain RFC.
* SNC covers the **RFC** path only — not the plaintext-DIAG features (client enumeration, DIAG login-screen scan). See the scope note at the top.
* The *target* server's OS (AIX, Windows, …) is irrelevant — SNC is negotiated on the wire. The host **running SAPMAP** needs either saprfclib (pure Python, cross-platform, RSA-only for the no-binary path) or SAPCRYPTOLIB + `SECUDIR` (Linux, or arm64 macOS with the extracted CommonCryptoLib).
* When establishing the connection, the flag `snc_sso=0` is set. This means that SNC only cryptographically secures the transport layer. Client authentication is left to application layer. I.e. you still need to have valid credentials to connect to the target.
* A looted PSE activates **only** as the SNC *client* identity (how SAPMAP speaks to a target). It doesn't automatically accept inbound trust or forge MYSAPSSO2 tickets — those are separate primitives (MYSAPSSO2 Ticket Forgery).
