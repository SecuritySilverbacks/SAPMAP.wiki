# SAP Secure Store (RSECTAB) Decryption

SAPMAP can decrypt the SAP Secure Store to extract stored passwords for RFC destinations, database connections, CTS transport, and SMTP — enabling lateral movement via the extracted credentials.

## Decryption Chain

```
SSFS_SID.KEY ──[KEK + RSECCipher]──► SSFS master key (24 bytes)
SSFS_SID.DAT ──[RSECCipher + SSFS key]──► SECSTORE_DB/KEY record
Record[33:57] ──► RSECTAB individual key (24 bytes)
RSECTAB.DATA ──[standard 3DES + individual key]──► plaintext passwords
```

## Fallback Strategy

The SecStore download tries multiple methods in order:

1. **ABAP exec** (`RFC_ABAP_INSTALL_AND_RUN`) — reads SSFS files + RSECTAB with proper hex encoding
2. **SXPG file read** — reads SSFS KEY/DAT via `base64` (Linux) or `certutil` (Windows) OS commands
3. **SXPG database query** — reads RSECTAB via `hdbsql`/`sqlcli`/`sqlcmd`/`sqlplus`/`db2` CLI
4. **RFC_READ_TABLE** — last resort (unreliable for RAW fields)
5. **Client fallback** — discovers open clients via T000 CCCORACTIV, creates SAPMAP00 there, retries

## Entry Categories

Decrypted entries are categorised and colour-coded in the UI:

| Category | Pattern | Color |
|----------|---------|-------|
| RFC | `/RFC/S4D`, `/RFC/TMSADM@H2T.DOMAIN` | Orange |
| DB | `/DBCON/SYSTEMDB@H2T` | Blue |
| CTS | `/CTS/PWD/$T$/DOMAIN/DOMCTL` | Green |
| SMTP | `BC_SX_SMTP` | Purple |
| HMAC | `/HMAC_INDEP/...` | Grey |
| PSE | `/STRUST_PSE_PIN/...` | Grey |

---
