# Open vSwitch

Open vSwitch (OVS) is the network switch software that forwards packets when mwan runs in OVS mode. Mwan creates the OVS bridge, ports, and forwarding rules from the network configuration.

Related guides:

- [BlueField-2 one-time host setup](bluefield-setup.md) for preparing a new card.
- [BlueField-2 update guide](bluefield-update.md) for binary updates, rollbacks, and reloads.
- [Open vSwitch packet traps](packet-traps.md) for exception packet handling such as ICMPv6 error translation.
- [Single-ISP VLAN example](one-isp-vlan-dhcp.jsonc) for a commented OVS configuration.

## Prerequisites

Start the OVS services and grant socket access before starting mwan. Follow the host setup guide above for card installation commands.

Required runtime components:

| Component | Requirement |
|---|---|
| OVS daemons | Run `ovsdb-server` and `ovs-vswitchd`. |
| OVSDB socket | Grant mwan access to the OVSDB Unix socket. |
| OpenFlow 1.5 | Enable OpenFlow 1.5 and grant mwan access to the bridge management socket. |

To pin a fixed OpenFlow port number when creating a port, set `ofport-request` according to the [steering YANG schema](../../daemon/yangpub/schema/goodkind-mwan-steering.yang). Mwan rejects changing that number on an existing port.

To match DPDK receive queues to the host `pmd-cpu-mask` setting (for example `n_rxq=2` with `pmd-cpu-mask=0xc0`), add an `options` entry with `name` set to `n_rxq` and `value` set to the queue count on each physical port in `network.json`. Host-level OVS settings (`max-idle`, `pmd-cpu-mask`, and `gpr-mode`) belong in one-time card setup in [BlueField-2 one-time host setup](bluefield-setup.md).

When the configuration enables DOCA hardware offload, mwan verifies required host settings at startup using [multiport_linux.go](../../daemon/internal/controller/modules/ovs/multiport_linux.go) and OVSDB checks.

Required DOCA offload settings:

| Setting | Required value |
|---|---|
| `doca-init` | `true` |
| `hw-offload` | `true` |
| `hw-offload-ct-ipv6-enabled` | `true` |
| `esw_multiport` | `true` in devlink runtime mode |

On DOCA 3.6.0 or newer, set `other_config:hw-offload-ct-unidir-udp-enabled=true` to offload one-way reverse IPv4 UDP downloads to hardware. Mwan accepts `hw-offload-ct-unidir-udp-enabled` whether it is `true`, `false`, or unset.

## Known NVIDIA OVS-DOCA bugs

BlueField-2 hardware tests identified defects in stock NVIDIA OVS-DOCA `3.6.0038` (DOCA `3.6.0085`) and `3.6.1000-1` (DOCA `3.6.1`). Mwan patches or mitigates each defect. Vendor reporting tracks upstream defects under `MWAN-690`, DOCA upgrades track under `MWAN-882`, and the in-repo OVS-DOCA patch collection tracks under `MWAN-887` in [manifest.json](../../patches/manifest.json).

| Bug | Ticket | What goes wrong | How mwan handles it | Source |
|---|---|---|---|---|
| Stuck tunnel neighbor drop | `MWAN-883` | OVS can cache a drop rule before learning a tunnel peer hardware address and leave that drop rule active after the neighbor resolves. | Patch 0002 restores tunnel forwarding when OVS learns a missing neighbor. Mwan retains its table-0 neighbor refresh in `mwan-daemon`. | [0002-tunnel-neighbor-miss.patch](../../patches/doca-openvswitch/0002-tunnel-neighbor-miss.patch), [apply.go](../../daemon/internal/controller/modules/ovs/apply.go), [tunnel_neighbors.go](../../daemon/internal/dataplane/ovs/ovsreport/tunnel_neighbors.go) |
| IPv6 tracking hardware ceiling | `MWAN-884` | Stock OVS `3.6.0038` (DOCA `3.6.0085`) restarted near 2,554 tracked IPv6 destinations. On DOCA `3.6.1` (`3.6.1000-1`), BlueField-2 offloaded 130,304 distinct IPv6 destinations in both directions at MTU 1,500 and MTU 1,600, then logged `Error: 7 (Memory allocation failure)` at destination 130,305 and fell back cleanly with 0 restarts. | Resolved on DOCA `3.6.1`. Mwan retains OpenFlow reconnect recovery permanently for general switch restarts. | [monitor.go](../../daemon/internal/controller/modules/ovs/monitor.go) |
| Multiport manager port state | `MWAN-885` | Physical port `p0` keeps reporting live inside OVS after a Linux admin-down command. | Patch 0003 makes OVS honor Linux administrative port state. Mwan retains active ISP health checks and [BGP BFD](../bgp/peering.md). | [0003-manager-link-state.patch](../../patches/doca-openvswitch/0003-manager-link-state.patch), [bfd.go](../../daemon/internal/controller/modules/ovs/bfd.go) |
| Userspace `ct/nat` flags ignored | `MWAN-886` | Stock NVIDIA OVS-DOCA `3.6.0038-1` and `3.6.1000-1` ignore `persistent` and `random` NAT flags, reshuffling public NAT addresses after every restart and skipping randomized port selection. | Patch 0001 completes upstream Open vSwitch `3.4.0` NAT flag handling in `doca-openvswitch`. | [0001-conntrack-nat-persistent-random.patch](../../patches/doca-openvswitch/0001-conntrack-nat-persistent-random.patch) |
| Missing OpenFlow and DOCA Flow NAT64 action | `MWAN-891` | Stock Open vSwitch and NVIDIA `doca-openvswitch` support same-family `ct(nat)` only and omit an OpenFlow NAT64 action for `64:ff9b::/96` translation. | Patch 0006 adds a typed `nat64` OpenFlow action for stateless SIIT, dynamic per-client IPv4 pools, and stateful RFC 6146 BIB bindings with `dpif-netdev` software execution and `DOCA_FLOW_ORDERED_LIST_ELEMENT_NAT64` hardware offload. | [0006-nat64-doca-flow.patch](../../patches/doca-openvswitch/0006-nat64-doca-flow.patch) |
| Revalidator stat-reset underflow | `MWAN-896` | Resetting revalidator flow statistics subtracts a larger cached packet count from a smaller fresh count, saturating `ovs_vswitchd_datapath_offloaded_packets_total` near `UINT64_MAX`. | Patch 0007 clamps non-wrap stat-reset packet and byte deltas to `0`, and `promparse` guards against saturated counters. | [0007-revalidator-clamp-stat-reset.patch](../../patches/doca-openvswitch/0007-revalidator-clamp-stat-reset.patch) |
