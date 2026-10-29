# Default Account Detection

Right-click a system → Scanning → **⚠️ Check Default Accounts**

> **WARNING**: Failed login attempts may lock SAP accounts. A confirmation dialog is shown before testing.

Tests 16 well-known default SAP credentials via DIAG protocol (dispatcher port 32XX):

| Severity | Username | Default Password | Clients |
|----------|----------|-----------------|---------|
| CRITICAL | SAP* | 06071992 | All |
| CRITICAL | SAP* | PASS | All |
| CRITICAL | DDIC | 19920706 | All |
| CRITICAL | IDEADM | admin | All |
| HIGH | EARLYWATCH | SUPPORT | 066 |
| MEDIUM | TMSADM | PASSWORD | All |
| HIGH | SMD_ADMIN | init1234 | All |
| HIGH | SOLMAN_ADMIN | init1234 | All |
| ... | *(16 combinations total)* | | |

**Safety features:**
- Sequential testing (no parallel requests) to minimize lockout risk
- Automatically stops testing a user after it's detected as locked
- Skips non-dialog users (SAP doesn't verify password for these)
- Confirmed credentials are automatically added to the system's credential list

**Result classification:**
- `SUCCESS` — Full login worked
- `PASSWORD_CHANGE` — Password correct but expired
- `NO_AUTH_LOGON` — Password correct but no dialog authorization
- `USER_LOCKED` — User is locked (skips further attempts)

---
