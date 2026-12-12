# Open vSwitch

Mwan uses a running Open vSwitch (OVS) installation to manage bridges, ports,
and OpenFlow forwarding rules.

## Prerequisites

Mwan requires these runtime services, sockets, and tools before it can
configure an OVS bridge:

| Component | Requirement |
|---|---|
| OVS daemons | Run both `ovsdb-server` and `ovs-vswitchd`. |
| OVSDB access | Grant mwan access to the OVSDB Unix socket. |
| OpenFlow rules | Enable OpenFlow 1.5 and grant mwan access to the bridge management socket. |
| Fixed OpenFlow port numbers | Supply an unused `ofport-request` number from 1 to 65,279 when creating a port. Mwan rejects live renumbering. |
| Live MTU changes with OpenFlow | Provide `ovs-appctl`, place the `ovs-vswitchd` control socket in the `openflow.socket` directory, and use a single OVS datapath. |

BlueField-2 hardware offload requires these additional OVS and devlink
settings before mwan accepts a bridge with DOCA or DPDK ports:

| Setting | Required value |
|---|---|
| `doca-init` | `true` |
| `hw-offload` | `true` |
| `hw-offload-ct-unidir-udp-enabled` | `false` or unset |
| `esw_multiport` | `true` in devlink runtime mode |
