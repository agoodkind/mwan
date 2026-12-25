# BGP-Driven Routing and ISP Steering

This guide explains how trusted internal BGP routers interact with `mwan` for NAT44, NPTv6, return routing, and per-ISP steering without editing `network.json` each time a router or subnet changes.

## Current behavior and planned extensions

| Capability | Open vSwitch (`ovs`) | Linux kernel (`kernel`) |
| --- | --- | --- |
| Broad outbound NAT44 and NPTv6 rules in `network.json` | Works today | Works today |
| Dynamic internal BGP peers (`dynamic_neighbors`) | Works today | Works today |
| Per-flow steering by DSCP (`ip-dscp`) or VLAN (`vlan-id`) | Works today | Planned |
| Switch-level return MAC learning (OpenFlow `learn`) | Works today | Not applicable |
| Automatic return routing from learned iBGP routes | Planned | Works today |
| Automatic ISP pinning from standard BGP communities (RFC 1997 / RFC 8092) | Planned | Planned |

## Design rules

Every routing and steering policy lives in `network.json`. Go code does not hardcode router addresses, ISP names, BGP community numbers, DSCP values, or VLAN IDs. Both the Open vSwitch dataplane and the Linux kernel dataplane consume the same live state and reload through the same `SIGHUP` path.

## 1. Shared live BGP route state (planned)

When the embedded internal GoBGP speaker learns or withdraws a best path from any trusted internal BGP router, `mwan-daemon` publishes that route into `wanstate.Store`. Each route record contains:

- Address family (`ipv4` or `ipv6`).
- Announced prefix (for example, `10.20.0.0/24` or `fd00:20::/48`).
- BGP next-hop address on the internal link.
- Standard BGP communities (RFC 1997) and large BGP communities (RFC 8092).

Any change in the learned route list triggers a controller reconcile pass on the active dataplane.

## 2. Automatic return routing from iBGP

On a Linux kernel gateway, `mwan-daemon` already installs learned iBGP routes into the kernel routing tables automatically.

On an Open vSwitch gateway, operators have two options that avoid per-router edits to `network.json`:

- OpenFlow `learn` (works today): A rule in `network.json` uses the OpenFlow `learn` action so the switch records each router's MAC address from outbound packets and installs return flows automatically.
- BGP route-template rules (planned): An operator writes one IPv4 template rule and one IPv6 template rule in `network.json`. Each template expands once per learned iBGP route using `${route-prefix}` for the destination match and `${route-next-hop-mac}` for the destination MAC rewrite, committed in one atomic OpenFlow bundle. When a router withdraws a subnet or disconnects, `mwan-daemon` removes the expanded rule in the next bundle.

## 3. Automatic ISP pinning with standard BGP communities (planned)

Trusted internal routers can pin a subnet or prefix to a specific ISP by attaching a standard BGP community (RFC 1997, such as `65000:1`) or large BGP community (RFC 8092) to the BGP announcement. Untagged announcements use the default load-balancing policy.

Operators define what each community means once in `network.json`:

- On Open vSwitch, a higher-priority route-template rule filters learned routes by community, matches `ipv4-src` or `ipv6-src` against `${route-prefix}`, and sends matching packets to the chosen ISP or failover group. A lower-priority rule sends untagged traffic to the load-balancing group.
- On Linux kernel routing, steering rules in `network.json` accept the same community filter and generate nftables source-prefix mark rules from the matching routes in `wanstate.Store`.

If a pinned ISP fails health checks, the configured rule in `network.json` decides whether matching traffic drops (strict pin) or fails over to another healthy ISP (failover group).

## 4. Per-flow steering by DSCP or VLAN

When an internal router wants to steer individual connections inside the same subnet, it can mark packets with a standard DSCP value or send them on a dedicated VLAN (for example, one VLAN per ISP and one VLAN for load balancing).

- On Open vSwitch, `network.json` already supports `ip-dscp`, `vlan-id`, `push-vlan`, and `strip-vlan`.
- On Linux kernel routing, steering rules can expose the same DSCP and VLAN matching so both dataplanes accept identical policy intent.
