# MWAN documentation

This guide links the gateway specifications and operator guides.

## Overview and architecture

Read the [architecture guide](architecture.md) for the repository layout,
`mwan-daemon` startup path, gRPC boundary, and OVS execution pipeline.
Read the [gateway overview](overview.md) for routing and provider behavior.
Read the [packet flow example](packet-flow.md) for translation and provider
selection with illustrative addresses.
Read the [forwarding performance guide](performance.md) for dataplane
attachment paths and hardware offload behavior.

## Configuration and specifications

The [WANCONFIG model](config/model.md) defines the provider model,
interface ownership, and read-only RESTCONF surface. The
[translation specification](config/translation.md) defines typed IPv4 and
IPv6 translation behavior. The
[firewall specification](config/firewall.md) defines daemon ownership of
firewall policy. The [interface ownership specification](config/interfaces.md)
defines daemon ownership of links, addresses, DHCP leases, and routes.
The [OpenTofu network planning contract](config/opentofu-plan.md) requires
native plan-time validation and stable configured interface, route,
policy-rule, and firewall projections from `network.json`.

## BGP and Open vSwitch

The [internal BGP peering design](bgp/peering.md) defines the BGP relationship
with internal peers. Read [BGP-driven routing and ISP steering](bgp/steering.md)
for how dynamic internal routers combine iBGP routes, BGP communities, DSCP,
and VLANs across OVS and kernel dataplanes.
For OVS forwarding, read [Open vSwitch](ovs/README.md), the
[BlueField-2 one-time host setup guide](ovs/bluefield-setup.md), and the
[BlueField-2 update guide](ovs/bluefield-update.md).

## Operations

Read the [monitoring guide](monitoring.md) for the `mwan-monitoring` agent
architecture and platform deployment profiles.
Read the [packet diagnosis guide](ops/dataplane.md) for dataplane inspection
and traffic checks. Read the [failover and graceful restart guide](ops/failover.md)
for BGP route control and failover procedures.
