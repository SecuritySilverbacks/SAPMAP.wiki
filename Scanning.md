# Scanning

## Fast Scan (default)

Scans dispatcher ports (32XX) and gateway ports (33XX) across the instance range 00–99:

```
Target: 10.0.0.0/24
Ports checked per host: 3200-3299 (dispatcher), 3300-3399 (gateway)
```

For each discovered system, SAPMAP automatically:
1. Probes RFC_SYSTEM_INFO (unauthenticated) to get SID, hostname, OS, DB type, kernel
2. Falls back to SAPControl SOAP API for SID, DB type, system type (ABAP/JAVA)
3. Falls back to SAPControl GetProcessList for OS type detection (.EXE = Windows)
4. Scans database ports (HANA 3XX13, MaxDB 7210, MSSQL 1433, Oracle 1521, DB2 50000)
5. Enumerates clients via DIAG protocol

![A completed fast scan](images/landscape-live.jpg)

*A completed fast scan: two S/4HANA (ABAP) systems, a HANA database node, a SAProuter, and a Cloud Connector — each fingerprinted unauthenticated (SID, host, kernel, stack). The red node is a system that failed a gateway vulnerability check. (Lab IPs/hostnames redacted.)*

## Deep Scan

Uses [SAPology](https://github.com/kloris/SAPology) for comprehensive port scanning, service fingerprinting, and vulnerability assessment including SSL/TLS checks, MS ACL testing, and CVE detection.

**SAPology is a sister project and is not bundled with SAPMAP** — you have to clone it separately.  SAPMAP looks for it as a **sibling directory** of the SAPMAP checkout (not inside it):

```
<workspace>/
├── SAPMAP/         ← this repo
└── SAPology/       ← clone side-by-side
```

Install:

```bash
cd <parent-directory-of-SAPMAP>
git clone https://github.com/kloris/SAPology.git
pip3 install -r SAPology/requirements.txt
```

**Custom SAPology location:** the default `../SAPology` sibling can be overridden — first non-empty wins:

1. `--sapology PATH` on the CLI (per-run override)
2. `$SAPMAP_SAPOLOGY_PATH` environment variable (handy in Docker)
3. `sapology_path` in `settings.local.json` (set via the GUI settings modal — live-applied)
4. Default sibling directory (no config needed)

If SAPology is missing when you launch a Deep Scan, SAPMAP prints `[!] SAPology unavailable: …` followed by the sibling directory it expected, then downgrades to the Fast Scan path — the scan still succeeds, but you lose the vulnerability assessment layer.

**Troubleshooting: `module 'SAPology' has no attribute 'discover_systems'`**

This means `import SAPology` succeeded but pulled in an empty namespace directory instead of the real project.  Almost always one of:

1. **SAPology was cloned *inside* SAPMAP** (as `SAPMAP/SAPology/`) rather than **beside** it.  Python 3.3+ treats any bare directory on `sys.path` as an empty namespace package, so the wrong `SAPology/` gets imported.  Fix by moving the clone up one level so the two repos are siblings — see the directory diagram above.
2. **GitHub ZIP download** left the folder named `SAPology-main`.  SAPMAP looks for a folder literally named `SAPology`.  Rename it: `mv SAPology-main SAPology`.
3. **Case mismatch** — `sapology/` on macOS's case-insensitive filesystem imports fine but from an unexpected location.  Keep the exact spelling `SAPology`.

SAPMAP now prints the full path it tried and where the wrong `SAPology` was loaded from, which makes the mis-location obvious in the console.

**Docker note:** the container ships with Fast Scan only.  Deep Scan inside a container needs a bind-mount of the SAPology tree; the target path can be anywhere on the container filesystem because `$SAPMAP_SAPOLOGY_PATH` tells the scanner where to look.  Simplest form:

```bash
--mount type=bind,source=/path/to/SAPology,target=/opt/SAPology,readonly \
--env SAPMAP_SAPOLOGY_PATH=/opt/SAPology
```

or as a Compose volume:

```yaml
volumes:
  - /path/to/SAPology:/opt/SAPology:ro
environment:
  - SAPMAP_SAPOLOGY_PATH=/opt/SAPology
```

SAPology's own Python deps must already be installed in the image — either add them to `requirements.txt` before build, or `pip install -r /opt/SAPology/requirements.txt` inside the running container.

---
