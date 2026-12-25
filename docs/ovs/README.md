# Open vSwitch

Mwan uses a running Open vSwitch (OVS) installation to manage bridges, ports,
and OpenFlow forwarding rules. For fresh card provisioning, follow the
[BlueField-2 one-time host setup guide](bluefield-setup.md). For binary updates,
rollbacks, and configuration reloads on a running card, follow the
[BlueField-2 update guide](bluefield-update.md). For a commented single-ISP VLAN
configuration using DHCPv4, SLAAC, DHCPv6-PD, and live next-hop MAC
placeholders, read [one-isp-vlan-dhcp.jsonc](one-isp-vlan-dhcp.jsonc).

## Prerequisites

Mwan requires these runtime services, sockets, and tools before it can
configure an OVS bridge:

| Component | Requirement |
|---|---|
| OVS daemons | Run both `ovsdb-server` and `ovs-vswitchd`. |
| OVSDB access | Grant mwan access to the OVSDB Unix socket. |
| OpenFlow rules | Enable OpenFlow 1.5 and grant mwan access to the bridge management socket. |
| OpenFlow port numbers | Field `ofport-request` is optional on port creation. When omitted, OVS assigns an OpenFlow port number automatically. To pin a fixed number, supply an unused value from 1 to 65,279 on port creation. Mwan rejects live renumbering of an existing port. |

Mwan runs hardware offload readiness checks when `datapath-type` equals `doca`.
Mwan also runs those readiness checks when `offload` equals `doca`. Those
checks require these OVS and devlink settings before mwan configures a bridge:

| Setting | Required value |
|---|---|
| `doca-init` | `true` |
| `hw-offload` | `true` |
| `hw-offload-ct-unidir-udp-enabled` | `false` or unset |
| `esw_multiport` | `true` in devlink runtime mode |

## Known NVIDIA OVS-DOCA bugs and mwan workarounds

Hardware tests on BlueField-2 uncovered four defects in stock NVIDIA OVS
`3.6.0038`. Those tests ran with DOCA `3.6.0085`. Mwan includes startup checks
and runtime workarounds for each defect.

| Bug | Real-world effect | Mwan workaround |
|---|---|---|
| Stuck tunnel neighbor drop entry | An ARP packet can match an explicit tunnel output rule before OVS learns the peer address. NVIDIA OVS caches a drop entry and leaves it valid after the peer address arrives. | After a failed ISP health check, mwan reads OVS tunnel neighbor state from ovs-vswitchd. When OVS learned a tunnel far-end hardware address again, mwan deletes and adds one owned table-0 rule in one atomic bundle to clear the stuck drop entry. |
| Unidirectional UDP offload freeze | For `hw-offload-ct-unidir-udp-enabled`, the DOCA 3.6.0 manual lists a default of `false` when omitted. The stock BlueField-2 image overrides that default and pre-sets `true` in OVSDB. Under UDP burst traffic, that setting froze a BlueField-2 packet core for 16 seconds. | During DOCA readiness checks, mwan inspects this setting in OVSDB. Mwan accepts `false` or an omitted key, and it stops with an error when the value is `true`. |
| IPv6 tracking table overflow | Opening more than 2,550 simultaneous tracked connections to distinct IPv6 destinations overflows an internal DOCA prefix table. That overflow restarts the OVS daemon `ovs-vswitchd`. | A background monitor in mwan detects the disconnect and automatically reinstalls all OVS rules after the daemon restarts. |
| Multiport manager port live state | In NVIDIA multiport mode, physical network port `p0` manages the shared hardware switch. That port keeps reporting live inside OVS after a Linux admin-down command. | For provider failover, mwan uses active ISP health checks and BFD sessions instead of relying on OVS port live state alone. |
