# SSH Lateral Movement

SAPMAP can pivot through SSH to reach systems beyond the SAP RFC trust graph. The three-phase flow (harvest → test → exploit) runs from the right-click Exploitation menu.

## Phase 1 — Key Harvest
Exfiltrates SSH private keys and `known_hosts` from each `~<sid>adm/.ssh/` directory on a compromised host. Keys are detected by **file content** (first 64 bytes checked for `PRIVATE KEY` header), not filename — catches non-standard names like `my_id`. Root-owned keys are filtered when running as sidadm; bare hostnames without dots are dropped from target lists.

## Phase 2 — Lateral Movement (Test Keys)
Tests every (key, user, target) combination discovered in Phase 1 via `ssh -o BatchMode=yes ... id`. On success the target node is marked **pwned** (red border + lightning bolt) and `ssh_access` metadata is stored on the node for Phase 3.

## Phase 3 — Exploitation via SSH
Nodes pwned via SSH gain three new capabilities in the Exploitation menu:
- **OS Console** — Execute arbitrary commands through the source node's SAPXPG → SSH chain.  Commands are base64-encoded on the source, piped through `echo B64|base64 -d|sh` on the remote
- **Reverse Shell** — Deliver a reverse-connect shell to the SSH-pwned target
- **Bind Shell** — Open a listening port on the target and connect to it

Shell payloads use a multi-interpreter wrapper that auto-detects `python3` → `python` → `perl` → `bash /dev/tcp` on the remote, supporting both modern and legacy Linux hosts.

---
