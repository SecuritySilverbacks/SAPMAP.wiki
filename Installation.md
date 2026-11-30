# Installation

## Requirements

- **Python 3.12+** (recommended, for the `saprfclib` backend; the rest of SAPMAP runs on 3.8+)
- The Python packages listed below (all required — see `requirements.txt`)
- **RFC backend — [`saprfclib`](https://github.com/randomstr1ng/saprfclib) is the recommended setup.** It is a pure-Python re-implementation of the RFC wire protocol with zero native dependencies: already in `requirements.txt`, so a normal install pulls it in — just pass `--pure-rfc` at startup to unlock the entire authenticated attack surface, with no SAP download and nothing to compile. Live-tested end-to-end against S/4HANA 2023 and NetWeaver 7.42; every edge-case bug surfaced during integration is fixed upstream (saprfclib ≥ 0.1.5), so `sap_rfc_pure.py` carries no workarounds.
- **SAP NetWeaver RFC SDK** — the alternative native backend, still fully supported. Use it if you already have it working or need to cross-check against the C library on an exotic kernel. See [Pure-Python RFC Backend](Pure-Python-RFC-Backend) for how the two compare

## Python packages (all required)

| Package | Minimum | Used for |
|---|---|---|
| `bottle` | 0.12 | Embedded HTTP server that powers the GUI |
| `pywebview` | 4.0 | Native desktop window (falls back to a browser tab if the platform can't spawn it) |
| `requests` | 2.28 | HTTP client for CVE checks, LPE, Java exploits, BTP token exchange |
| `urllib3` | 1.26 | TLS-warning suppression + underlying transport for `requests` |
| `pycryptodome` | 3.18 | DES/3DES + PBKDF2 for SecStore (RSECTAB) decryption on both ABAP and Java |
| `pyyaml` | 6.0 | YAML parser for scripted scenarios (`--script foo.yaml`) |

## Optional Python packages

| Package | Enables | Why it's optional |
|---|---|---|
| `pyjks` (≥ 20) | OFFLINE 3DES Java-SecStore decrypt path | Pulls in `twofish==0.3.0` (2013), which has no wheels for Python 3.12+ and fails to build cleanly on modern envs.  The JSP / server-side path works without it, so a fresh install can skip pyjks and still cover Java SecStore. |
| `hdbcli` (≥ 2.19) | DBCON direct-DB pivot to external HANA — after SecStore decrypt SAPMAP pairs `/DBCON/<name>` passwords with the DBCON table, connects to the external HANA over the wire, fingerprints whether it is SAP-shape (USR02 present) and can plant SAPMAP00 via direct SQL. | SAP's official HANA driver is a hefty native package that is only useful when the target actually has an external HANA DB defined in DBCON.  Without it the DBCON edges still show up on the map but "Test Connection" reports "hdbcli not installed".  MSSQL / Oracle / DB2 / MaxDB drivers will follow in v2 (`pyodbc`, `oracledb`, `ibm_db`, `pymaxdb`). |
| `saprfclib` (≥ 0.1.5) | **Recommended** zero-native-dependency RFC backend — a pure-Python re-implementation that replaces the proprietary SAP NW RFC SDK.  Enabled by passing `--pure-rfc` at startup.  Same authenticated attack surface as the C SDK path (BAPI calls, RFC_READ_TABLE, RFC_ABAP_INSTALL_AND_RUN, SXPG_STEP_XPG_START, ticket forgery, propagation, ...).  See [Pure-Python RFC Backend](Pure-Python-RFC-Backend). | Listed in `requirements.txt` and installed by default on Python 3.12+; shown here because it is gated on the interpreter version.  All edge cases surfaced during integration are fixed upstream as of 0.1.5, so `sap_rfc_pure.py` runs without workarounds. |

Install optional extras with `pip install pyjks hdbcli saprfclib` when you need them — or use the Docker image below, which bakes them in.

## Setup

> [!NOTE] 
> It is recommended to use a virtual Python environment to avoid any dependency conflicts with other packages already installed on your machine. 

```bash
git clone https://github.com/SecuritySilverbacks/SAPMAP.git
cd SAPMAP

# Setup a virtual Python environment
python3 -m venv .venv
source .venv/bin/activate

# Install the dependencies
pip3 install -r requirements.txt

# run SAPMAP
python3 sapmap.py
```

## Docker (recommended if you keep hitting install pain)

The container image bundles every Python dependency (including the tricky `pyjks` / `twofish` chain) so you don't have to negotiate Python 3.12 build breakage.  The SAP NW RFC SDK stays on the host (SAP EULA — cannot ship it) and gets bind-mounted at run time.

**Prerequisites (any platform):**

- Docker (or Podman aliased to `docker`) — Docker Desktop is fine on macOS / Windows; native `docker` on Linux.
- The **Linux x86-64** variant of the NW RFC SDK from SAP Software Center, extracted to a folder on your host (e.g. `~/nwrfcsdk/` or `/opt/nwrfcsdk/`).  Even on macOS and Windows hosts you need the *Linux* SDK — the container runs Linux Python and can't load a macOS `.dylib` or Windows `.dll`.

**Fastest path — pull the prebuilt image:**

```bash
docker pull --platform=linux/amd64 ghcr.io/securitysilverbacks/sapmap:latest
IMAGE=ghcr.io/securitysilverbacks/sapmap:latest \
    SDK_PATH=~/nwrfcsdk ./scripts/run-container.sh
```

`:latest` tracks the tip of `main`; a `:vX.Y.Z` tag is published for every release.  Every push to `main` also publishes an immutable `:sha-<short>` tag, useful when you need to pin to an exact commit for a repeatable engagement.  The image is `linux/amd64` only — same rationale as the SDK constraint.  Skip the pull if you want to build from source (see below).

> **Apple Silicon (macOS arm64):** the `--platform=linux/amd64` flag above is required.  Without it the pull fails with `no matching manifest for linux/arm64/v8 in the manifest list entries`.  The image then runs under Rosetta 2 — the wrapper below sets the same flag automatically at run time.

**Easiest path (from source) — use the wrapper:**

```bash
SDK_PATH=~/nwrfcsdk ./scripts/run-container.sh
```

The wrapper auto-detects Linux vs macOS, arm64 vs x86-64, sets `--platform linux/amd64` where needed, and mounts everything correctly.  Env vars: `SDK_PATH`, `IMAGE`, `LOOT_DIR`, `STATE_DIR`.  Add `DEBUG=1` to print the exact `docker run` command the wrapper is about to execute (handy for troubleshooting).

**Manual — Linux (build from source):**

First build takes ~5–10 min (the `twofish` C extension is slow to compile inside `pyjks`).  Subsequent builds are cached and take seconds.  Skip the `docker build` line if you're pulling from GHCR — replace `sapmap:latest` at the end with `ghcr.io/securitysilverbacks/sapmap:latest`.

> **Authentication is now required for the container (PR #275).** The image's entrypoint binds `--host 0.0.0.0` so the GUI is reachable from the host, which means SAPMAP would otherwise serve its full control surface unauthenticated. As of PR #275 it **fails closed** — you must append one of two trailing flags to the `docker run` command:
> - `--auth` — gate the GUI behind HTTP Basic (a random password is printed at boot if `SAPMAP_AUTH_*` is unset). Use this whenever the port is reachable beyond the host, e.g. Linux `--network host`.
> - `--insecure-no-auth` — accept the exposure *only* when you publish the port to loopback (`-p 127.0.0.1:8080:8080`), so nothing outside the host can reach it.
>
> See [Authentication](Read-Only-Mode#authentication---auth) for the full story.

```bash
docker build -t sapmap:latest .

docker run --rm -it \
    --network host \
    --mount type=bind,source=/opt/nwrfcsdk,target=/opt/nwrfcsdk,readonly \
    --env SAPMAP_HOST_SDK_PATH=/opt/nwrfcsdk \
    --mount type=bind,source=$(pwd)/loot,target=/opt/sapmap/loot \
    --mount type=bind,source=$(pwd)/states,target=/opt/sapmap/states \
    sapmap:latest --auth        # --network host is LAN-reachable → require auth
```

The image ships without `python-pam`, so `--auth` uses the static backend: it prints a generated password for user `sapmap` at boot unless you set `SAPMAP_USER` / `SAPMAP_PASSWORD`.

**Manual — macOS (Docker Desktop), including Apple Silicon:**

The SAP NW RFC SDK is Linux x86-64 only, so `--platform linux/amd64` is required at both build and run time on Apple Silicon (runs under Rosetta 2).  macOS Docker Desktop doesn't support `--network host` — use `-p 8080:8080` instead.

```bash
docker build --platform linux/amd64 -t sapmap:latest .

docker run --platform linux/amd64 --rm -it \
    -p 127.0.0.1:8080:8080 \
    --mount type=bind,source=$HOME/nwrfcsdk,target=/opt/nwrfcsdk,readonly \
    --env SAPMAP_HOST_SDK_PATH=$HOME/nwrfcsdk \
    --mount type=bind,source=$(pwd)/loot,target=/opt/sapmap/loot \
    --mount type=bind,source=$(pwd)/states,target=/opt/sapmap/states \
    sapmap:latest --insecure-no-auth   # port published to loopback only
```

`-p 127.0.0.1:8080:8080` publishes the port to the host's loopback only (not the LAN), so `--insecure-no-auth` is safe here. Drop the `127.0.0.1:` prefix and the port is reachable from your whole network — in that case use `--auth` instead of `--insecure-no-auth`. Then open `http://127.0.0.1:8080` in your host browser.

**Ephemeral vs. persistent — and why the Docker Desktop "Run" button doesn't work:**

The default `docker run --rm` deletes the container as soon as you stop it, so it never appears in the Docker Desktop "Containers" list — only the image survives.  Hitting the ▶️ button on the image in Docker Desktop then starts a brand-new container **without** the port mapping, volume mounts, or `--platform` flag that SAPMAP needs, so it either binds an unreachable port, crashes on the missing SDK bind mount, or (on Apple Silicon) fails to load the x86-64 SDK because Rosetta wasn't requested.  In short: the dashboard's "Run image" button is not the right entry point for this container.

Two fixes, pick one:

1. **Run the wrapper in persistent mode** — the container gets a fixed name, survives stop, and Docker Desktop's Start/Stop buttons on the **Containers** tab then work correctly:

    ```bash
    PERSIST=1 SDK_PATH=~/nwrfcsdk ./scripts/run-container.sh    # first run
    docker start -ai sapmap                                     # bring back up
    docker stop  sapmap                                         # clean stop
    docker rm    sapmap                                         # throw it away
    ```

    Re-running `PERSIST=1 ./scripts/run-container.sh` after a stop just re-attaches to the existing `sapmap` container (script detects state=exited and does `docker start -ai`).  Use `NAME=sapmap-dev PERSIST=1 …` to keep more than one around side-by-side.

2. **Docker Compose** — if you prefer Docker Desktop's stack UI, drop this into `docker-compose.yml` at the repo root and hit ▶️ on the stack:

    ```yaml
    services:
      sapmap:
        image: sapmap:latest
        platform: linux/amd64          # comment out on Intel/Linux hosts
        container_name: sapmap
        ports:
          - "8080:8080"
        environment:
          - SAPMAP_HOST_SDK_PATH=${HOME}/nwrfcsdk
        volumes:
          - ${HOME}/nwrfcsdk:/opt/nwrfcsdk:ro
          - ./loot:/opt/sapmap/loot
          - ./states:/opt/sapmap/states
        stdin_open: true
        tty: true
    ```

    Then `docker compose up` (or Docker Desktop → Compose stack → Start).

**Verify it's working:**

Three checks worth running in a second terminal while the container is up:

```bash
# 1. Container is running
docker ps

# 2. SDK loads under Rosetta (Apple Silicon) / natively (Intel/Linux)
docker exec <container-id> python3 -c \
    "from ctypes import CDLL; CDLL('/opt/nwrfcsdk/lib/libsapnwrfc.so'); print('SDK loads OK')"

# 3. Target reachability from inside the container (replace 192.168.x.y)
docker exec <container-id> python3 -c \
    "import socket; socket.create_connection(('192.168.x.y', 3200), timeout=3); print('reachable')"
```

**LAN reachability — tested and it works on macOS Docker Desktop.**  Contrary to the caveats often given for Docker Desktop, LAN scans against arbitrary hosts on the operator's home network *do* work end-to-end with bridge networking + `-p 8080:8080`.  Verified against a real S/4 landscape from an Apple Silicon MacBook.  You may still hit VPN / corporate-network cases where Docker Desktop's NAT isolates the container — the `docker exec … socket.create_connection` check above tells you in one line.

**Lessons from real testing:**

- **Directory names with colons break the older `-v HOST:CONTAINER` syntax.**  Docker splits `-v` values on `:`, so a working directory like `~/Research/SAPmap:SAPology/SAPMAP` reads as three colon-separated fields and Docker rejects it with `invalid mode: /opt/sapmap/loot`.  The Dockerfile examples above (and the wrapper) all use `--mount type=bind,source=…,target=…` which uses named fields and is immune to this.  If you must use `-v`, keep colons out of your working directory path.
- **Hard-reload the browser (⌘⇧R on macOS, Ctrl+F5 on Windows/Linux) after re-building or pulling GUI changes.**  SAPMAP's HTML/JS is served from the Bottle app; browsers cache it aggressively and stale JS can hide legitimate fixes.
- **In-container, the SDK modal is read-only.**  `settings.local.json` inside a `--rm` container disappears on exit, and the entrypoint sets `--sdk /opt/nwrfcsdk/lib` on every start anyway.  The modal reflects this: it shows the active container path plus the bind-mount host source, and directs you to restart with a different `SDK_PATH` env var if you want to change SDK.
- **First `pip install pyjks` layer is slow (~5 min).**  If your build hangs there, that's expected — the twofish C extension is compiling.
- **`loot/` and `states/` bind mounts survive container restart.**  Findings, reports, and `.sapmap` snapshots you save land on the host filesystem, not inside the container.

**Other notes:**

- The image runs in `--browser` mode; `pywebview` cannot spawn a desktop window from inside a container.
- The image binds to `0.0.0.0` inside the container.  With `--network host` on Linux that resolves to your real network interfaces — do **not** run this on an untrusted network. Since PR #275 this bind **fails closed**: the container refuses to start unless you append `--auth` (or `--insecure-no-auth` when the port is published to loopback only). See the note above.
- Publishing a pre-built image to a registry is a follow-up (see issue tracker).

## SAP NW RFC SDK (alternative backend)

> The recommended backend is `saprfclib` + `--pure-rfc` (see [Requirements](#requirements) above) — it covers the same authenticated surface with no native library. Follow this section only if you specifically want the C SDK path.

The NW RFC SDK is a native SAP library (not a PyPI package) that enables **most** of what makes SAPMAP useful in an authorized engagement:

- Authenticated BAPI calls — user creation, profile assignment, `BAPI_USER_GET_DETAIL`
- Full RFC destination retrieval from RFCDES / RFCTRUST / RFCSYSACL
- SecStore (RSECTAB) extraction on ABAP + Java
- Local privilege escalation (`bapi_profiles_assign`, `webgui_rsbdcos0`)
- MYSAPSSO2 ticket forgery + fanout
- dpmon virtual SAP\* activation
- OA2C profile mining for BTP token pivots
- Kernel-proxied HTTP-over-RFC for cert-authenticated destinations
- Death Star (SAL suppressor) deployment

With neither the SDK nor `saprfclib` you're limited to unauthenticated features only (port scan, gateway exploit fingerprint, SAPControl SOAP, RFC_SYSTEM_INFO leak). The recommended way to unlock the authenticated surface is `saprfclib` + `--pure-rfc`; this SDK is the native alternative for the same capabilities.

**Install:**

Instructions per OS below.  In all cases the last step is to tell SAPMAP where the SDK's `lib/` directory lives — three options, first non-empty wins:

- `--sdk <path>` on the CLI (per-run override — path is OS-specific: `/opt/nwrfcsdk/lib` on Linux/macOS, `C:\nwrfcsdk\lib` on Windows)
- **Actions → 📁 Set NW RFC SDK Path** in the GUI (persisted to `settings.local.json`, gitignored) — the recommended way to set it once and never type `--sdk` again.  Live-applied to the running session so no restart is needed after saving.
- Nothing set — SAPMAP falls back to the OS loader's search path (`LD_LIBRARY_PATH` on Linux, `DYLD_LIBRARY_PATH` on macOS, `PATH` on Windows)

### Linux

1. Download from SAP Software Center (requires S-user access — SAP does not distribute the SDK publicly).  Pick the Linux x86-64 variant.
2. Extract to e.g. `/opt/nwrfcsdk/`.
3. Point the loader at the `lib/` directory (only needed if you plan to use the LD-based fallback rather than `--sdk` / the GUI setting):
   ```bash
   export LD_LIBRARY_PATH=/opt/nwrfcsdk/lib:$LD_LIBRARY_PATH
   ```
4. Verify: `ls /opt/nwrfcsdk/lib/libsapnwrfc.so`.

### macOS

1. Download the macOS variant from SAP Software Center.
2. Extract to e.g. `/opt/nwrfcsdk/`.
3. Point the loader at the `lib/` directory:
   ```bash
   export DYLD_LIBRARY_PATH=/opt/nwrfcsdk/lib:$DYLD_LIBRARY_PATH
   ```
4. macOS quarantine may block unsigned SAP dylibs — if the RFC probe reports "cannot load library", `xattr -dr com.apple.quarantine /opt/nwrfcsdk` clears it.

### Windows

1. Download the Windows x86-64 variant from SAP Software Center (typically a `NWRFC_*.SAR` archive).  SAR files are extracted with `SAPCAR.EXE` (also on SAP Software Center):
   ```powershell
   .\SAPCAR.EXE -xvf NWRFC_75-70003216.SAR -R C:\nwrfcsdk
   ```
2. The archive contains a top-level `nwrfcsdk\` folder — you should end up with `C:\nwrfcsdk\lib\sapnwrfc.dll` (plus `libsapucum.dll`, `icuuc50.dll`, `icudt50.dll`, `icuin50.dll`).
3. Add the `lib` directory to your user or system `PATH` so the Windows loader can find the DLLs:
   ```powershell
   # PowerShell (per-user PATH, requires new shell to take effect):
   setx PATH "$env:PATH;C:\nwrfcsdk\lib"
   ```
   Or via the GUI: *System Properties → Environment Variables → PATH → Edit → New → `C:\nwrfcsdk\lib`*.
4. The SDK's DLLs are built against the **Microsoft Visual C++ 2013 Redistributable (x64)** — install it from Microsoft's download center if it isn't already present.  Missing VC++ redist manifests as a `126 (module not found)` load error even when the DLL path is correct.
5. Tell SAPMAP where the `lib` directory is — either `--sdk C:\nwrfcsdk\lib` on the CLI, or set it once via **Actions → 📁 Set NW RFC SDK Path** in the GUI (persisted to `settings.local.json`).

**Windows troubleshooting:**

| Symptom | Likely cause | Fix |
|---|---|---|
| `Cannot load library sapnwrfc.dll` on startup | `PATH` doesn't include `C:\nwrfcsdk\lib`, OR a new PowerShell wasn't opened after `setx` | Open a fresh terminal.  Verify with `where.exe sapnwrfc.dll`. |
| `Error 126: The specified module could not be found` (with sapnwrfc.dll in PATH) | Missing Visual C++ 2013 Redistributable | Install `vcredist_x64.exe` from Microsoft. |
| `Error 193: %1 is not a valid Win32 application` | 32-bit SDK on 64-bit Python (or vice-versa) | Match SDK bitness to your Python — `python -c "import struct; print(struct.calcsize('P')*8)"` reports 64 or 32. |
| RFC probe succeeds but SAPMAP's Anti-Virus scanner quarantines it | AV flags SAPMAP's exploit primitives (10KBlaze, betrusted, VisualComposer shell) | See the **Anti-Virus** section below. |

## Anti-Virus

Some AV software (especially on Windows systems) might flag SAPMAP as being malicious. This is a.o. because SAPMAP includes functionality for a reverse- or bind-shell and contains some well-known exploits. Accepting these risks might be needed to have SAPMAP properly functioning on Windows based systems.

---
