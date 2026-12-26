# BGP-Driven Routing and ISP Steering

This guide explains how trusted internal BGP routers interact with `mwan` for NAT44, NPTv6, return routing, and per-ISP steering without editing `network.json` each time a router or subnet changes.

## Current behavior and planned extensions

| Capability | Open vSwitch (`ovs`) | Linux kernel (`kernel`) |
| --- | --- | --- |
| Broad outbound NAT44 and NPTv6 rules in `network.json` | Works today | Works today |
| Dynamic internal BGP peers (`dynamic_neighbors`) | Works today | Works today |
| Per-flow steering by DSCP (`ip-dscp` / `dscp`) or VLAN (`vlan-id` / `in-interface`) | Works today | Works today |
| Switch-level return MAC learning (OpenFlow `learn`) | Works today | Not applicable |
| Automatic return routing from learned iBGP routes | Works today | Works today |
| Automatic ISP pinning from standard BGP communities (RFC 1997 / RFC 8092) | Works today | Works today |

## Design rules

Every routing and steering policy lives in `network.json`. Go code does not hardcode router addresses, ISP names, BGP community numbers, DSCP values, or VLAN IDs. Both the Open vSwitch dataplane and the Linux kernel dataplane consume the same live state and reload through the same `SIGHUP` path.

## 1. Shared live BGP route state

When the embedded internal GoBGP speaker learns or withdraws a best path from any trusted internal BGP router, `mwan-daemon` publishes that route into `wanstate.Store`. Each route record contains:

- Address family (`ipv4` or `ipv6`).
- Announced prefix (for example, `10.20.0.0/24` or `fd00:20::/48`).
- BGP peer address (`Peer`).
- BGP next-hop address on the internal link.
- Standard BGP communities (RFC 1997) and large BGP communities (RFC 8092).

Any change in the learned route list triggers a controller reconcile pass on the active dataplane.

## 2. Automatic return routing from iBGP

On a Linux kernel gateway, `mwan-daemon` already installs learned iBGP routes into the kernel routing tables automatically.

On an Open vSwitch gateway, operators have two options that avoid per-router edits to `network.json`:

- OpenFlow `learn` (works today): A rule in `network.json` uses the OpenFlow `learn` action so the switch records each router's MAC address from outbound packets and installs return flows automatically.
- BGP route-template rules (works today): An operator writes one IPv4 template rule and one IPv6 template rule in `network.json`. Each template expands once per learned iBGP route using `${route-prefix}` for the destination match and `${route-next-hop-mac}` for the destination MAC rewrite, committed in one atomic OpenFlow bundle. When a router withdraws a subnet or disconnects, `mwan-daemon` removes the expanded rule in the next bundle.

## 3. Automatic ISP pinning with standard BGP communities

Trusted internal routers can pin a subnet or prefix to a specific ISP by attaching a standard BGP community (RFC 1997, such as `65000:1`) or large BGP community (RFC 8092) to the BGP announcement. Untagged announcements use the default load-balancing policy.

Operators define what each community means once in `network.json`:

- On Open vSwitch, a higher-priority route-template rule filters learned routes by community, matches `ipv4-src` or `ipv6-src` against `${route-prefix}`, and sends matching packets to the chosen ISP or failover group. A lower-priority rule sends untagged traffic to the load-balancing group.
- On Linux kernel routing, steering rules in `network.json` accept the same community filter and generate nftables source-prefix mark rules from the matching routes in `wanstate.Store`.

If a pinned ISP fails health checks, the configured rule in `network.json` decides whether matching traffic drops (strict pin) or fails over to another healthy ISP (failover group).

## 4. Per-flow steering by DSCP or VLAN

When an internal router wants to steer individual connections inside the same subnet, it can mark packets with a standard DSCP value or send them on a dedicated VLAN (for example, one VLAN per ISP and one VLAN for load balancing).

- On Open vSwitch, `network.json` already supports `ip-dscp`, `vlan-id`, `push-vlan`, and `strip-vlan`.
- On Linux kernel routing, `steering-group` policies in `network.json` accept `dscp` and `in-interface` so both dataplanes accept identical policy intent.

## End-to-end example: wiring a downstream router

Suppose a downstream router serves two IPv4 subnets, three IPv6 prefixes, and three `/32` hosts that need dedicated public IPv4 addresses on `isp-b`:

| Example | Prefix | Desired behavior | How the router signals it |
| --- | --- | --- | --- |
| [Example 1](#example-1-load-balance-ipv4-and-ipv6-prefixes-across-healthy-isps) | `10.20.0.0/24`, `fd00:20::/48` | Load balance across healthy ISPs (NAT44 and NPTv6) | Announce over iBGP without a community tag |
| [Example 2](#example-2-automatic-return-routing-from-learned-ibgp-routes) | All announced prefixes | Send replies back to the router that announced them | Announce over iBGP (automatic return rule) |
| [Example 3](#example-3-pin-ipv4-and-ipv6-prefixes-to-isp-a-with-community-650001) | `10.21.0.0/24`, `fd00:21::/48` | Pin to `isp-a` | Announce over iBGP with community `65000:1` |
| [Example 4](#example-4-pin-an-ipv6-prefix-to-isp-b-with-community-650002) | `fd00:22::/48` | Pin to `isp-b` | Announce over iBGP with community `65000:2` |
| [Example 5](#example-5-pin-one-connection-inside-a-load-balanced-subnet-with-dscp-10) | One flow inside `10.20.0.0/24` | Pin to `isp-a` without moving the whole subnet | Mark packets with DSCP `10` |
| [Example 6](#example-6-map-three-private-32-ipv4-hosts-11-to-three-public-ipv4s-on-isp-b) | `10.20.0.11/32` to `.13/32` | Map 1:1 to `198.51.100.11` to `.13` on `isp-b` | Announce `/32` routes with `65000:211`, `65000:212`, `65000:213` |

All examples below share the same BIRD iBGP sessions to `mwan` (`10.0.0.1` and `fd00:10::1`, ASN `65000`, with `graceful restart aware`).

### Example 1: Load balance IPv4 and IPv6 prefixes across healthy ISPs

Works today. Untagged subnets fall through to the lower-priority default load-balancing rules (priority `200`).

BIRD on the downstream router:

```bird
protocol static lan_v4 {
  ipv4;
  route 10.20.0.0/24 unreachable;  # no community -> matches load-balance-v4 (priority 200)
}

protocol static lan_v6 {
  ipv6;
  route fd00:20::/48 unreachable;  # no community -> matches load-balance-v6 (priority 200)
}
```

Matching `network.json` on `mwan`:

```jsonc
{
  "openflow": {
    "flow": [
      {
        "name": "load-balance-v4",
        "table": 0,
        "priority": 200,
        "match": {
          "in-port": "p1",
          "protocol": "ip",
          "ipv4-src": "10.0.0.0/8" // covers untagged 10.20.0.0/24 from BIRD
        },
        "action": [
          { "id": 1, "group": 1 }
        ]
      },
      {
        "name": "load-balance-v6",
        "table": 0,
        "priority": 200,
        "match": {
          "in-port": "p1",
          "protocol": "ipv6",
          "ipv6-src": "fd00::/8" // covers untagged fd00:20::/48 from BIRD
        },
        "action": [
          { "id": 1, "group": 2 }
        ]
      }
    ]
  }
}
```

### Example 2: Automatic return routing from learned iBGP routes

Works today. `mwan` expands one return rule per learned IPv4 or IPv6 route using the router's resolved MAC address.

BIRD on the downstream router:

```bird
protocol bgp mwan_v4 {
  local 10.0.0.2 as 65000;      # next hop resolved by ${route-next-hop-mac} in network.json
  neighbor 10.0.0.1 as 65000;
  direct;
  graceful restart aware;
  ipv4 { import all; export where proto = "lan_v4"; };
}

protocol bgp mwan_v6 {
  local fd00:10::2 as 65000;    # next hop resolved by ${route-next-hop-mac} in network.json
  neighbor fd00:10::1 as 65000;
  direct;
  graceful restart aware;
  ipv6 { import all; export where proto = "lan_v6"; };
}
```

Matching `network.json` on `mwan`:

```jsonc
{
  "openflow": {
    "flow": [
      {
        "name": "return-v4-from-ibgp",
        "table": 23,
        "priority": 100,
        "for-each-route": {
          "family": "ipv4" // matches every IPv4 prefix announced by BIRD
        },
        "match": {
          "protocol": "ip",
          "ipv4-dst": "${route-prefix}"
        },
        "action": [
          { "id": 1, "dec-ttl": {} },
          { "id": 2, "set-eth-src": "00:00:5e:00:53:fe" },
          { "id": 3, "set-eth-dst": "${route-next-hop-mac}" }, // MAC of BIRD peer 10.0.0.2
          { "id": 4, "output": "p1" }
        ]
      },
      {
        "name": "return-v6-from-ibgp",
        "table": 23,
        "priority": 100,
        "for-each-route": {
          "family": "ipv6" // matches every IPv6 prefix announced by BIRD
        },
        "match": {
          "protocol": "ipv6",
          "ipv6-dst": "${route-prefix}"
        },
        "action": [
          { "id": 1, "dec-ttl": {} },
          { "id": 2, "set-eth-src": "00:00:5e:00:53:fe" },
          { "id": 3, "set-eth-dst": "${route-next-hop-mac}" }, // MAC of BIRD peer fd00:10::2
          { "id": 4, "output": "p1" }
        ]
      }
    ]
  }
}
```

### Example 3: Pin IPv4 and IPv6 prefixes to `isp-a` with community `65000:1`

Works today. Priority `250` overrides the default load-balancing rule at priority `200`.

BIRD on the downstream router:

```bird
protocol static lan_v4 {
  ipv4;
  route 10.21.0.0/24 unreachable { bgp_community.add((65000, 1)); }; # pairs with community "65000:1"
}

protocol static lan_v6 {
  ipv6;
  route fd00:21::/48 unreachable { bgp_community.add((65000, 1)); }; # pairs with community "65000:1"
}
```

Matching `network.json` on `mwan`:

```jsonc
{
  "openflow": {
    "flow": [
      {
        "name": "pin-v4-isp-a",
        "table": 0,
        "priority": 250,
        "condition": { "healthy-connection": "isp-a", "family": "ipv4" },
        "for-each-route": {
          "family": "ipv4",
          "community": "65000:1" // pairs with BIRD bgp_community.add((65000, 1))
        },
        "match": {
          "in-port": "p1",
          "protocol": "ip",
          "ipv4-src": "${route-prefix}"
        },
        "action": [
          { "id": 1, "group": 10 }
        ]
      },
      {
        "name": "pin-v6-isp-a",
        "table": 0,
        "priority": 250,
        "connection": "isp-a",
        "for-each-route": {
          "family": "ipv6",
          "community": "65000:1" // pairs with BIRD bgp_community.add((65000, 1))
        },
        "match": {
          "in-port": "p1",
          "protocol": "ipv6",
          "ipv6-src": "${route-prefix}"
        },
        "action": [
          { "id": 1, "group": 11 }
        ]
      }
    ]
  }
}
```

### Example 4: Pin an IPv6 prefix to `isp-b` with community `65000:2`

Works today. `fd00:22::/48` uses `isp-b` and translates to `isp-b`'s public IPv6 prefix.

BIRD on the downstream router:

```bird
protocol static lan_v6 {
  ipv6;
  route fd00:22::/48 unreachable { bgp_community.add((65000, 2)); }; # pairs with community "65000:2"
}
```

Matching `network.json` on `mwan`:

```jsonc
{
  "openflow": {
    "flow": [
      {
        "name": "pin-v6-isp-b",
        "table": 0,
        "priority": 250,
        "connection": "isp-b",
        "for-each-route": {
          "family": "ipv6",
          "community": "65000:2" // pairs with BIRD bgp_community.add((65000, 2))
        },
        "match": {
          "in-port": "p1",
          "protocol": "ipv6",
          "ipv6-src": "${route-prefix}"
        },
        "action": [
          { "id": 1, "group": 21 }
        ]
      }
    ]
  }
}
```

### Example 5: Pin one connection inside a load-balanced subnet with DSCP `10`

Works today. Priority `260` beats both subnet pin rules (`250`) and default load balancing (`200`). The router marks the selected packets with DSCP `10` in its own firewall without changing BGP.

Router firewall rule (for example, `nftables`):

```nft
ip saddr 10.20.0.0/24 tcp dport 443 ip dscp set 10 # pairs with ip-dscp 10 in network.json
```

Matching `network.json` on `mwan`:

```jsonc
{
  "openflow": {
    "flow": [
      {
        "name": "dscp-pin-isp-a",
        "table": 0,
        "priority": 260,
        "condition": { "healthy-connection": "isp-a", "family": "ipv4" },
        "match": {
          "in-port": "p1",
          "protocol": "ip",
          "ip-dscp": 10 // pairs with router firewall DSCP 10 mark
        },
        "action": [
          { "id": 1, "group": 10 }
        ]
      }
    ]
  }
}
```

### Example 6: Map three private `/32` IPv4 hosts 1:1 to three public IPv4s on `isp-b`

Works today. `isp-b` provides `198.51.100.11`, `198.51.100.12`, and `198.51.100.13`, and downstream routers agree that at most one router claims each community tag at a time. If two routes claim the same 1:1 inbound tag at once, `mwan` alerts instead of installing conflicting rules.

BIRD on the downstream router:

```bird
protocol static static_nat_v4 {
  ipv4;
  route 10.20.0.11/32 unreachable { bgp_community.add((65000, 211)); }; # pairs with 65000:211 -> 198.51.100.11
  route 10.20.0.12/32 unreachable { bgp_community.add((65000, 212)); }; # pairs with 65000:212 -> 198.51.100.12
  route 10.20.0.13/32 unreachable { bgp_community.add((65000, 213)); }; # pairs with 65000:213 -> 198.51.100.13
}
```

Matching `network.json` on `mwan` (repeat the same pair for `65000:212` and `65000:213`):

```jsonc
{
  "openflow": {
    "flow": [
      {
        "name": "snat-isp-b-11",
        "table": 0,
        "priority": 255,
        "condition": { "healthy-connection": "isp-b", "family": "ipv4" },
        "for-each-route": {
          "family": "ipv4",
          "community": "65000:211" // pairs with BIRD bgp_community.add((65000, 211))
        },
        "match": {
          "in-port": "p1",
          "protocol": "ip",
          "ipv4-src": "${route-prefix}"
        },
        "action": [
          { "id": 1, "ct": { "commit": true, "zone": 5, "nat": { "direction": "src", "address": "198.51.100.11" } } },
          { "id": 2, "dec-ttl": {} },
          { "id": 3, "set-eth-dst": "${ipv4-next-hop-mac:isp-b}" },
          { "id": 4, "output": "p0" }
        ]
      },
      {
        "name": "dnat-isp-b-11",
        "table": 0,
        "priority": 255,
        "condition": { "healthy-connection": "isp-b", "family": "ipv4" },
        "for-each-route": {
          "family": "ipv4",
          "community": "65000:211" // pairs with BIRD bgp_community.add((65000, 211))
        },
        "match": {
          "in-port": "p0",
          "protocol": "ip",
          "ipv4-dst": "198.51.100.11/32"
        },
        "action": [
          { "id": 1, "ct": { "commit": true, "zone": 5, "nat": { "direction": "dst", "address": "${route-addr}" } } },
          { "id": 2, "dec-ttl": {} },
          { "id": 3, "set-eth-src": "00:00:5e:00:53:fe" },
          { "id": 4, "set-eth-dst": "${route-next-hop-mac}" },
          { "id": 5, "output": "p1" }
        ]
      }
    ]
  }
}
```
