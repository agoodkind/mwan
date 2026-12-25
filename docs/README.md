# MWAN documentation

This guide links the gateway specifications and operator guides.

## Architecture and configuration

Read the [architecture guide](architecture.md) for the five-module repository
layout, `mwan-daemon` startup path, gRPC boundary, and OVS execution pipeline.
Read the [gateway overview](mwan.md) for routing and provider behavior.
For OVS forwarding, read [Open vSwitch](ovs/README.md) and the
[BlueField-2 one-time host setup guide](ovs/setup.md).
The [WANCONFIG model](wanconfig/model.md) defines the provider model,
interface ownership, and read-only RESTCONF surface. The
[translation specification](wanconfig/translation.md) defines typed IPv4 and
IPv6 translation behavior. The
[firewall specification](firewall.md) defines daemon ownership of firewall
policy. The [interface ownership specification](interfaces.md) defines daemon
ownership of links, addresses, DHCP leases, and routes.
The [internal router design](multirouter/spec.md)
defines the BGP relationship with internal peers.
Read [BGP-driven routing and ISP steering](multirouter/bgp-driven-steering.md)
for how dynamic internal routers combine iBGP routes, BGP communities, DSCP,
and VLANs across OVS and kernel dataplanes.
The [network planning contract](networkplan/spec.md) requires native
plan-time validation and stable configured interface, route, policy-rule, and
firewall projections from `network.json`.

## Operations

Read the [operations guide](ops/README.md) for gateway inspection and failover
procedures. Read the [packet diagnosis guide](ops/mwan/dataplane.md) for
dataplane inspection and traffic checks.
