# Testing

SAPMAP includes a unit test suite (2220 tests across 50+ files) that validates core logic without network access:

```bash
python3 -m pytest tests/ -v
```

`tests/conftest.py` registers the `modules/*` subpackages on `sys.path` so test files can keep their flat-import style.  All tests run in ~17 seconds.

| Test File | Tests | Coverage |
|-----------|-------|----------|
| `test_ms_betrusted.py` | 114 | MS header build/parse, LOGIN/LOGOUT/MOD_STATE, ADM records, DP info, NILIST reply, opcode parsing |
| `test_10kblaze_extended.py` | 57 | MS_CHANGE_IP, MS_SET_LOGON, GWMON reply, old NILIST body, NI framing, GW sub-structures |
| `test_scc_modules.py` | 48 | CVE buckets, SCC mapping normalisation, backup-zip parsing, users.xml multi-user / attribute-order, probe_mapping, Windows multi-drive discovery, \usr\scc layout |
| `test_10kblaze.py` | 42 | P1 lu_name fix, app-server name derivation, DP versions, NILIST IP reply, hostname extraction |
| `test_p3_features.py` | 30 | CopyFail kernel detection, check_copyfail early-exit branches, SCC fingerprint probe ladder, execute_local_command dest reuse |
| `test_recent_features.py` | 29 | format_rfc_exception extractor, ensure_loot_dir + LOOT_* constants, download_password_hashes 5-method fallback chain, categorise_entry / classify_entry |
| `test_secstore_decrypt.py` | 25 | RSECTAB decryption, keyprime derivation, IDENT categorisation, SSFS key extraction |
| `test_report.py` | 25 | Engagement report Markdown + HTML — KPIs, finding cards, structural recommendations, SVG landscape map, password masking, HTML escape, SCCs folded into inventory |
| `test_extracted_modules.py` | 23 | Smoke + import-shape tests for the 5 Tier-2 extracted modules: every public name resolves, AST scan for unresolved free names, signature drift, lazy-proxy hot-swap |
| `test_diff.py` | 19 | Diff between .sapmap snapshots — added/removed/changed nodes, new/remediated findings, trust-chain delta, summary roll-up, Markdown + HTML rendering invariants |
| `test_gw_protocol.py` | 12 | P1/P2 packet building, parse_response, hexdump, TLV encoding, SAPRFXPG |
| `test_rsec_cipher.py` | 11 | RSECCipher encode/decode roundtrip, rsec_decrypt, rsec_decrypt_key |
| `test_models.py` | 9 | Data model serialization, risk_level, best_credentials, state management |
| `test_config.py` | 8 | Username generation, DB type normalization, SQL generators |
| `test_evasion_tier3_foundation.py` | 83 | Tier 3 evasion: baseline capture/restore, legacy SAL read/write, stealth slot disable, RSAU API probe, dynamic profile dump, arm-gate enforcement |
| `test_chain.py`, `test_impact.py`, `test_java_*.py`, `test_router_*.py`, `test_saprouter.py`, `test_shell.py`, `test_cve_2020_6287.py`, `test_additions_today.py`, `test_java_secstore_offline.py` | ~380 | RFC trust chains, business impact engine, Java CTC/Telnet deploy helpers, SAProuter NI tunnel, router info, SAP shell builders, CVE-2020-6287 user creation, miscellaneous additions |

---
