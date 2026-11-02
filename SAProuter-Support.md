# SAProuter Support

SAPMAP can reach SAP systems behind a SAP Router proxy. The SAProuter uses the NI (Network Interface) protocol to create TCP tunnels.

![A SAProuter node on the map](images/landscape-live.jpg)

*A SAProuter node (`RD1`) discovered on the landscape alongside the SAP systems it fronts. (Lab IPs/hostnames redacted.)*

## Configuration

Set a SAProuter route string when adding a system manually, or right-click an existing system → Settings → Set SAProuter:

```
/H/<router_ip>/S/<router_port>/W/<password>
```

Example: `/H/198.51.100.53/S/3299/W/my_password`

## What Routes Through SAProuter

When a system has a SAProuter string configured, **all operations** route through it:

| Operation | Mechanism |
|-----------|-----------|
| RFC connections | NW RFC SDK native `saprouter` parameter |
| RFC System Info | `probe_sap_system()` via `connect_via_saprouter()` TCP tunnel |
| GW vulnerability check | `_gw_connect()` via SAProuter NI_ROUTE tunnel |
| GW exploit (user creation) | All P1→P2→P3→P4 packets via tunnel |
| Port scanning | `_scan_port()` via SAProuter tunnel |
| SecStore download | Both ABAP exec and SXPG fallbacks use RFC/SXPG which route through SAProuter |

## SAProuter Inheritance

When propagating from system A (with SAProuter) to system B (discovered via RFC connections), system B automatically inherits A's SAProuter string. This ensures newly discovered systems behind the router are also reachable.

---
