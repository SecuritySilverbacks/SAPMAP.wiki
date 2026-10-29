# Vendored Tools

SAPMAP ships several third-party exploit/post-exploitation binaries and sources under `tools/` and `modules/postex/vendor/`. Each keeps its own README in the repo with build steps, provenance, and license. This page is an index; the authoritative docs live next to the code.

| Tool | Purpose | README |
|------|---------|--------|
| MiniPlasma | Windows LPE gadget | [`tools/miniplasma/README.md`](https://github.com/SecuritySilverbacks/SAPMAP/blob/master/tools/miniplasma/README.md) |
| EfsPotato | Windows LPE (EFSRPC coercion) | [`tools/efspotato/README.md`](https://github.com/SecuritySilverbacks/SAPMAP/blob/master/tools/efspotato/README.md) |
| GodPotato | Windows LPE (DCOM/RPC) | [`tools/godpotato/README.md`](https://github.com/SecuritySilverbacks/SAPMAP/blob/master/tools/godpotato/README.md) |
| pedit-COW | Linux LPE (Dirty COW family, upstream-unmodified) | [`tools/peditcow/README.md`](https://github.com/SecuritySilverbacks/SAPMAP/blob/master/tools/peditcow/README.md) |
| Dirty Frag | Linux LPE (vendored fork) | [`tools/dirtyfrag/README.md`](https://github.com/SecuritySilverbacks/SAPMAP/blob/master/tools/dirtyfrag/README.md) |
| sap_decompress | SAP LZC/LZH decompression helper | [`tools/sap_decompress/README.md`](https://github.com/SecuritySilverbacks/SAPMAP/blob/master/tools/sap_decompress/README.md) |
| BTP SSH Bridge | CF app to mint BTP tokens over SSH | [`tools/btp_ssh_bridge/README.md`](https://github.com/SecuritySilverbacks/SAPMAP/blob/master/tools/btp_ssh_bridge/README.md) |
| Virtual SAP Death Star | ptrace-based SAL audit-log suppressor (`sap_audit_hook.c`) | [`modules/postex/vendor/README.md`](https://github.com/SecuritySilverbacks/SAPMAP/blob/master/modules/postex/vendor/README.md) |
| Transports | ABAP transport payloads | [`scripts/transports/README.md`](https://github.com/SecuritySilverbacks/SAPMAP/blob/master/scripts/transports/README.md) |

See also [[Standalone Tools|Standalone-Tools]] for the Python standalone exploit scripts shipped in `modules/`.
