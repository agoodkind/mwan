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

When the configuration enables DOCA hardware offload, mwan verifies four host settings at startup using [multiport_linux.go](../../daemon/internal/controller/modules/ovs/multiport_linux.go) and OVSDB checks.

Required DOCA offload settings:

| Setting | Required value |
|---|---|
| `doca-init` | `true` |
| `hw-offload` | `true` |
| `hw-offload-ct-unidir-udp-enabled` | `false` or unset |
| `esw_multiport` | `true` in devlink runtime mode |

## Known NVIDIA OVS-DOCA bugs

BlueField-2 hardware tests found four bugs in stock NVIDIA OVS `3.6.0038` with DOCA `3.6.0085`. Mwan handles each bug automatically.

| Bug | What goes wrong | How mwan handles it | Source |
|---|---|---|---|
| Stuck tunnel neighbor drop | OVS can cache a drop rule before learning a tunnel peer's hardware address, and then leave that drop rule active. | For configurations with tunnel ports, mwan reads OVS tunnel neighbors and refreshes one table-0 rule when a peer's hardware address changes. | [apply.go](../../daemon/internal/controller/modules/ovs/apply.go), [tunnel_neighbors.go](../../daemon/internal/dataplane/ovs/ovsreport/tunnel_neighbors.go) |
| Unidirectional UDP freeze | The stock card image enables `hw-offload-ct-unidir-udp-enabled`, which froze a BlueField-2 packet core for 16 seconds under UDP bursts. | Startup checks stop with an error when this setting is `true`. | [bridge.go](../../daemon/internal/controller/modules/ovs/bridge.go) |
| IPv6 tracking overflow | More than 2,550 active tracked connections to distinct IPv6 destinations overflow an internal DOCA table and restart `ovs-vswitchd`. | Mwan detects the disconnect and reinstalls all OVS rules after `ovs-vswitchd` restarts. | [monitor.go](../../daemon/internal/controller/modules/ovs/monitor.go) |
| Multiport manager port state | Physical port `p0` keeps reporting live inside OVS after a Linux admin-down command. | Mwan fails over using active ISP health checks and [BGP BFD](../bgp/peering.md) instead of OVS port state alone. | [bfd.go](../../daemon/internal/controller/modules/ovs/bfd.go) |
