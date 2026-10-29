# Configuration

Key constants in `modules/core/sapmap_config.py`:

## User Creation

| Setting | Value | Description |
|---------|-------|-------------|
| `SAPMAP_USER_PREFIX` | `SAPMAP` | Username prefix (SAPMAP00–SAPMAP99) |
| `SAPMAP_PASSWORD` | `Andinyougo123!` | Password for all created users |
| `USER_TYPE` | `S` | Service user (no dialog logon restrictions) |
| `CODVN` | `G` | Password hash version (SHA-1 salted, kernel 7.x) |

## Scanning

| Setting | Default | Description |
|---------|---------|-------------|
| `DEFAULT_INSTANCE_RANGE` | `(0, 99)` | SAP instance numbers to scan |
| `DEFAULT_THREADS` | `20` | Concurrent scan threads |
| `DEFAULT_TIMEOUT` | `3` | Socket timeout in seconds |

## Supported Database Types

| Code | Database |
|------|----------|
| HDB | SAP HANA |
| ADA | MaxDB / SAP DB / ADABAS D |
| MSS | Microsoft SQL Server |
| ORA | Oracle |
| DB6 | IBM DB2 |

## Supported OS Types

Linux, Windows, AIX, HP-UX, SunOS

---
