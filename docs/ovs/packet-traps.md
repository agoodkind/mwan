# Open vSwitch packet traps

A packet trap sends a small class of exception packets from Open vSwitch (OVS) to Linux on the BlueField-2 card. Linux runs a dedicated handler on those packets and returns them to OVS for forwarding.

## Why packet traps exist

When a gateway translates IPv6 prefixes (NPTv6), an internet router can send back an ICMPv6 error such as Packet Too Big. For example, a laptop sends a 1,500-byte IPv6 packet across a link that accepts only 1,420 bytes. The router drops the packet and returns an ICMPv6 Packet Too Big error telling the laptop to shrink future packets.

An ICMPv6 error contains two IPv6 headers:

- An outer header addressed to the ISP's public prefix.
- A quoted copy of the original packet that caused the error.

OVS translates the outer header on the hardware chip, but OpenFlow rules cannot rewrite the quoted header inside the error payload. If the laptop receives an error quoting the public address instead of its own internal address, the laptop ignores the error and the connection stalls.

## When a packet trap runs

A packet trap runs only when an ICMPv6 error (types 1 to 4) matches a translated IPv6 prefix in either direction.

1. OVS applies an OpenFlow meter to rate-limit incoming error packets.
2. OVS forwards matching error packets to a Linux trap interface on the card.
3. The Linux eBPF translator in [ovs_trap_linux.go](../../daemon/internal/controller/modules/npt/bpf/ovs_trap_linux.go) rewrites both the outer header and the quoted header.
4. OVS receives the translated error packet and forwards it to its destination port.

Ordinary TCP, UDP, and ICMPv6 echo traffic does not hit the trap and stays on the OVS fast path. Trapped packets keep working when `mwan-daemon` stops because OVS and Linux eBPF handle them without userspace Go code.

## Active traps

The trap registry in [trap.go](../../daemon/internal/dataplane/packettrap/trap.go) declares each active trap.

| Trap | Trigger | Handler | Rate limit |
| --- | --- | --- | --- |
| `nptv6-icmpv6-error` | ICMPv6 types 1 to 4 on translated prefixes in both directions | Existing eBPF NPTv6 translator | `rate-limit-pps` in packets per second |

## Configuration

Configure `packet-trap` under `ovs` in `network.json` using the fields defined in the [steering YANG schema](../../daemon/yangpub/schema/goodkind-mwan-steering.yang).

- `rate-limit-pps` sets the OpenFlow meter drop rate in packets per second.
- Each `port` entry pairs a WAN `connection` with its Linux `egress-port` and `ingress-port` trap interfaces.

When a trap handler or meter fails to install, `mwan-daemon` raises an `ovs_packet_trap` alert and drops matching exception packets instead of forwarding untranslated headers.
