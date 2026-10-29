# State Management

## Saving & Loading

SAPMAP sessions are saved as `.sapmap` JSON files containing all nodes, connections, created users, and map positions. State is auto-saved on exit.

```bash
# Save via GUI: Ctrl+S or File menu
# Load via CLI:
python3 sapmap.py --load states/landscape_2026-03-11.sapmap
```

## Persistent Caches

Separate from session state, these persist across sessions:
- **RFC check cache** (`.sapmap_rfc_cache.json`) — Cached destination test results
- **Created destinations** (`.sapmap_created_destinations.json`) — Log of TCP/IP destinations created

---
