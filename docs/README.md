# MWAN documentation

This guide links the gateway specifications, implementation plans, and
operator guides.

## Repository context

The [Configs repository](https://github.com/agoodkind/configs) contains MWAN
deployment code, inventory, and OpenTofu configuration. Run deployment
commands from that checkout.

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
policy. The [interface ownership specification](interfaces.md) defines the
MWAN-305 migration from networkd and its shared contracts with MWAN-507.
The [internal router design](multirouter/spec.md)
defines the BGP relationship with internal peers.
The [public address specification](downstream.md) defines untranslated
IPv6 use by internal BGP peers alongside synthetic-address clients.
The [network planning contract](networkplan/spec.md) requires native
plan-time validation and stable configured interface, route, policy-rule, and
firewall projections from `network.json`.

## Implementation plans

Read the [daemon, CLI, and proto split plan](plans/2026-12-20-daemon-cli-proto-split.md)
and its [execution ledger](plans/2026-12-20-daemon-cli-proto-ledger.md) for
the active repository reorganization.

## Operation and testbed

Use the [operations guide](ops/README.md) for release installation and
verification. The [packet diagnosis guide](ops/mwan/dataplane.md) covers
traffic checks.
