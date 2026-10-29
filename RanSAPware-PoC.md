# RanSAPware Awareness PoC

Demonstrates that an attacker with `RFC_ABAP_INSTALL_AND_RUN` access can render business-critical table data unreadable in seconds — a ransomware-style scenario for SAP.  Purely for authorized security-awareness demonstrations: the cipher is a simple modular rotation (not AES/RSA), and the decryption key stays in the local manifest file on the operator's machine.

## How It Works

1. **Pick a table** — Select from a curated list of high-impact tables (customer master, vendor master, sales orders, HR data, materials, finance) or enter any custom table name
2. **Field discovery** — SAPMAP calls `DDIF_FIELDINFO_GET` to enumerate all character-type fields (CHAR, NUMC, DATS, TIMS, CLNT, LANG, CUKY, UNIT, SSTR), filtering out structures, table types, and reference types
3. **Business impact preview** — Sample rows are shown before encryption so the operator sees exactly what data will be affected
4. **Encrypt** — A dynamically generated ABAP program runs via `RFC_ABAP_INSTALL_AND_RUN`:
   - `SELECT ... INTO CORRESPONDING FIELDS OF TABLE @lt_data` reads all eligible rows (up to configurable max, default 5000)
   - Each character field is rotated byte-by-byte using a random 16-character key within the printable ASCII range (0x20–0x7E, 95 characters)
   - `UPDATE <table> SET ... WHERE ...` writes the ciphered values back
5. **Ransom note** — An optional `TH_POPUP` broadcast sends a message to all logged-in SAP users
6. **Manifest** — A JSON manifest is saved to `loot/<SID>/` containing the table name, encrypted fields, key, row count, and timestamp

## Cipher

Per-byte modular rotation within printable ASCII:

```
encrypt: ciphertext[i] = ((plaintext[i] - 0x20 + key[i % keylen]) MOD 95) + 0x20
decrypt: plaintext[i]  = ((ciphertext[i] - 0x20 - key[i % keylen] + 95*256) MOD 95) + 0x20
```

The cipher is length-preserving (no field overflow), stays within the printable range (no binary corruption), and is fully reversible given the key.  Non-ASCII characters are passed through untouched.

## Decryption & Recovery

- **Normal decrypt** — Select a manifest from the decrypt modal, click Decrypt.  The same ABAP program runs with the reverse rotation
- **Undo erroneous decrypt** — If a table was accidentally decrypted twice (garbling the data), the "Undo decrypt (re-encrypt with this key)" button re-applies the encryption with the manifest's key to reverse the damage
- **Delete stale manifest** — Manifests from failed runs (0 rows encrypted, or test runs) can be deleted directly from the UI

## Double-Operation Prevention

- **Encrypt guard** — The backend checks for any active (non-decrypted) manifest on the same table before allowing a new encryption.  The frontend disables the Encrypt button when an active manifest exists
- **Decrypt guard** — A manifest that has already been decrypted cannot be decrypted again.  The UI shows its status as "Restored" with no Decrypt button

## GUI Access

**Right-click a pwned ABAP node → Exploitation → RanSAPware Awareness**

The modal provides:
- Table selector with suggested tables (category + description) and a custom table input
- Field list with select/deselect all, field type indicators, and row count
- Business impact preview table showing sample data
- Max rows slider (default 5000)
- TH_POPUP toggle for the ransom note broadcast
- Encrypt / Decrypt buttons with real-time status

## Implementation

- Backend: `modules/exploitation/sap_ransapware.py` (ABAP generation, cipher, manifest I/O)
- API: `POST /api/node/<sid>/ransapware/encrypt`, `POST /api/node/<sid>/ransapware/decrypt`, `GET /api/node/<sid>/ransapware/manifests`, `POST /api/node/<sid>/ransapware/manifest/delete`
- UI: `modules/core/sapmap_html.py` — RanSAPware modal in the right-click exploitation submenu

---
