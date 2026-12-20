# mwan

`mwan` is a rules-based Linux multi-WAN load balancer and gateway. Operators define external providers, health checks, routing policy, and packet steering rules in a YANG-validated network document rather than relying on hardcoded topology or fixed router behavior. Presenting one gateway path lets internal routers keep ordinary single-WAN firewall rules instead of managing multi-WAN gateway groups.

This repository contains five top-level Go modules:

- `proto/` (`goodkind.io/mwan/proto`): Protobuf definitions and generated gRPC code for the `MwanDaemon` service.
- `install/` (`goodkind.io/mwan/install`): Embedded static systemd units, sysctl settings, and sysrepo access control policy.
- `cli/` (`goodkind.io/mwan/cli`): The pure-Go `mwan-cli` operator binary that communicates with `mwan-daemon` over gRPC.
- `daemon/` (`goodkind.io/mwan/daemon`): The Linux `mwan-daemon` binary that reconciles interfaces, dataplanes, BGP sessions, `wanconfig` state publishing, and the gRPC API.
- `provider/` (`goodkind.io/mwan/provider`): The OpenTofu provider for declarative host provisioning and gateway configuration.

Read [AGENTS.md](AGENTS.md) for engineering, build, and testing standards. Read [docs/architecture.md](docs/architecture.md) for module boundaries, startup flow, and dataplane architecture.

## Example capabilities

Each deployment chooses which gateway behaviors to enable through configuration.

| Capability | Example behavior |
| --- | --- |
| WAN health checks | Probes each external provider over IPv4 and IPv6 independently using configured ping targets and HTTP URLs. |
| Load balancing | Distributes new connections across healthy external providers according to configured preference tiers and weights. |
| Policy steering | Honors Differentiated Services Code Point (DSCP) marks from internal peers to route specific traffic over a chosen external provider. |
| Automatic failover | Stops assigning traffic to unhealthy external providers and withdraws BGP routes when the gateway cannot forward traffic. |
| Address translation | Applies IPv4 NAT (NAT44) and IPv6 Network Prefix Translation (NPTv6) for each chosen external provider. |
| Dynamic routing | Exchanges routes with internal peers over internal BGP (iBGP) so LAN routers forward traffic without static per-provider rules. |
| Configuration management | Validates `/etc/mwan/network.json` against a YANG schema, supports runtime reload, and publishes live state through `wanconfig` and sysrepo. |

## Background

`mwan` began as a dedicated Linux gateway that separates external provider management from LAN firewall policy. Multi-WAN gateway groups on LAN firewalls tie provider membership directly into firewall rules and require explicit gateway selections on rules that would otherwise use a default route. Small rule changes could interrupt internet access and create outages that were hard to diagnose.

Moving multi-WAN routing, health monitoring, failover, and address translation onto a Linux gateway lets internal peers use one gateway path and keep ordinary single-WAN firewall rules. Adding or removing an external provider changes only `mwan` configuration.

Current development covers YANG-validated runtime configuration, both Open vSwitch (OVS) and Linux kernel dataplanes, hardware offloading, and gRPC management through `mwan-cli`.

## Documentation

Read [docs/architecture.md](docs/architecture.md) for the five-module layout, `mwan-daemon` startup path, forwarding readiness, gRPC boundary, and OVS execution pipeline. Read [docs/mwan.md](docs/mwan.md) for provider selection, routing, and gateway operations. Read [install/README.md](install/README.md) for manual and OpenTofu host provisioning. Browse [docs/README.md](docs/README.md) for specifications, plans, and operator guides.

## Binaries and configuration

`mwan-daemon` runs on the Linux gateway host. It reads TOML application settings from `/etc/mwan/config.toml` (or the path passed via `--config` or `MWAN_CONFIG`) and reads network intent from `/etc/mwan/network.json`. Key TOML tables include `[daemon]` for controller settings, `[api]` for the gRPC Unix socket and TCP listener, `[bgp]` for the embedded GoBGP speaker, `[notify]` for alert cadence, and `[wanconfig]` for sysrepo publishing.

`mwan-cli` is a pure-Go operator tool that runs on macOS or Linux without cgo dependencies. It connects to `mwan-daemon` over `/run/mwan-daemon.sock` by default or over a TCP address via `--addr`.

```sh
mwan-cli status
mwan-cli forwarding
mwan-cli bgp status
mwan-cli ovs-rules
mwan-cli watch
```

Pass `--output-format text` or `--output-format json` to control formatting. Pass `--help` to any subcommand to print its flags and usage.

## Host provisioning

Static systemd units (`mwan-daemon.service`, `mwan-link-setup.service`, `rousette.service`, and `nghttpx-wanconfig.service`), kernel sysctl settings, and sysrepo NACM policy live in `install/`. `mwan-daemon` does not self-install host files. Provision hosts manually or through the OpenTofu provider by following [install/README.md](install/README.md).

## Build and test

Each top-level module provides its own Makefile.

```sh
make -C proto test
make -C install test
make -C cli build
make -C cli test
make -C provider build
make -C provider test
```

Daemon Make targets run inside Docker Compose containers so macOS (Darwin) hosts can compile and test Linux-only `libyang` and `libsysrepo` bindings without a local Linux toolchain. Run `make -C daemon help` to list every daemon target.

```sh
make -C daemon build-check
make -C daemon test
make -C daemon build
```
