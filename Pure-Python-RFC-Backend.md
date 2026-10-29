# Pure-Python RFC Backend (`--pure-rfc`)

**[saprfclib](https://github.com/randomstr1ng/saprfclib) is the recommended RFC backend** and the simplest way to run SAPMAP's full authenticated attack surface. It is a **zero-native-dependency** pure-Python re-implementation of the RFC wire protocol: `pip install` it and go — no SAP S-user download, no native shared library to extract, no `LD_LIBRARY_PATH`, no per-platform build. Pass `--pure-rfc` to use it.

```bash
pip3 install saprfclib                                    # one-off install (Python 3.12+)
python3 sapmap.py --pure-rfc                              # GUI on the recommended backend
python3 sapmap.py --pure-rfc --no-gui --targets 10.0.0/24 # CLI scan, no C SDK required
```

`saprfclib` is already listed in `requirements.txt`, so a standard install pulls it in. On Python 3.12+ you only need the `--pure-rfc` flag.

The alternative backend is the proprietary **SAP NW RFC SDK**, driven via `ctypes`. It is a native shared library that requires an SAP S-user download, has to be extracted to a fixed lib directory, and has to match the platform (Linux / macOS / Windows). It remains fully supported — use it when you specifically need it (below) — but for most setups saprfclib is the lower-friction choice.

## Recommended for

- Any fresh install — nothing to download from SAP, nothing to compile
- macOS / ARM laptops, CI, and ephemeral containers where the ~40 MB SDK download and platform matching are painful
- Locked-down hosts where you can't drop a native `.so` / `.dll`
- Any run where the pyrfc / SDK install path is broken

## When you still want the C SDK

- You already have the SDK working and want the path that is battle-tested across every SAP kernel / codepage combo
- You hit a saprfclib edge case on an exotic kernel and want to cross-check against the native library

## Backend selection order

The current binary still tries the C SDK first **unless** you pass `--pure-rfc` — so the recommended invocation sets the flag explicitly. The Docker image bundles `saprfclib`, so `--pure-rfc` works there with no SDK bind-mount.

1. `--pure-rfc` flag set → try saprfclib first *(recommended)*
2. No flag → try the C SDK first
3. Auto-fallback → if the primary backend fails to load, try the other

You'll see the resolved backend printed at startup:

```text
[*] RFC backend: SAP NW RFC SDK (ctypes)          # default
[*] RFC backend: saprfclib (pure-Python, no C SDK) # --pure-rfc
```

## Requirements

- Python 3.12+ (`saprfclib` uses `match` statements and PEP-604 syntax)
- `pip3 install saprfclib` — or `pip3 install --upgrade --break-system-packages saprfclib`
  on Homebrew Python where PEP-668 blocks system-wide installs
- Nothing else — no SDK, no `LD_LIBRARY_PATH`, no native compile

## Known gaps

Live-tested end-to-end against S/4HANA 2023 (kernel 793) and NetWeaver
7.42.  Julian (the saprfclib author) turned around every issue surfaced
during integration ([#7](https://github.com/randomstr1ng/saprfclib/issues/7)–[#12](https://github.com/randomstr1ng/saprfclib/issues/12),
plus [#24](https://github.com/randomstr1ng/saprfclib/issues/24) unknown-kwarg
parity and [#30](https://github.com/randomstr1ng/saprfclib/issues/30) the
64 KB TLV frame footer).  As of **saprfclib 0.1.5** all of them are fixed
upstream, so `modules/protocols/sap_rfc_pure.py` now wraps the library's
public interface directly with **no workarounds**.

`pip3 install --upgrade saprfclib` (add `--break-system-packages` on
Homebrew Python) pulls the newest fixes.

---
