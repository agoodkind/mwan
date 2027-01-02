# mwan

`mwan` is a Linux multi-WAN gateway. It monitors external internet providers, balances outbound traffic, handles failover, and translates IPv4 and IPv6 addresses from one YANG-validated config file (`/etc/mwan/network.json`). Downstream routers forward traffic to one gateway instead of managing multi-WAN firewall groups.

## Repository layout

| Directory | Purpose |
| --- | --- |
| [core/](core/) | Shared pure-Go gateway logic for reconciliation, BGP, DHCP, health, metrics, API, RESTCONF, and forwarding state |
| [daemon/](daemon/) | Linux `mwan-daemon` binary for interfaces, dataplanes, BGP, sysrepo state, and gRPC |
| [cli/](cli/) | Pure-Go `mwan-cli` operator tool for macOS and Linux |
| [proto/](proto/) | Protobuf definitions and generated gRPC code for `MwanDaemon` |
| [install/](install/) | Static systemd units, sysctl settings, and sysrepo access policy |
| [provider/](provider/) | OpenTofu provider for host provisioning and gateway configuration |
| [fieldtest/](fieldtest/) | `mwan-fieldtest` binary for hardware and integration tests |
| [monitoring/](monitoring/) | Rust `mwan-monitoring` agent for multi-WAN probing, RRD history, traffic accounting, and reports |

## Where to start reading

1. Startup and service lifecycle: [daemon/main.go](daemon/main.go), [daemon/daemon.go](daemon/daemon.go), [daemon/internal/runtime/cli.go](daemon/internal/runtime/cli.go), [daemon/internal/runtime/start.go](daemon/internal/runtime/start.go), [daemon/internal/runtime/setup.go](daemon/internal/runtime/setup.go), and [daemon/internal/runtime/services.go](daemon/internal/runtime/services.go)
2. Reconciliation loop: [core/controller/loop.go](core/controller/loop.go)
3. Dataplanes: [core/dataplane/dataplane.go](core/dataplane/dataplane.go), [daemon/internal/dataplane/kernel/kernel.go](daemon/internal/dataplane/kernel/kernel.go), and [daemon/internal/dataplane/ovs/ovs.go](daemon/internal/dataplane/ovs/ovs.go)
4. OVS packet traps: [daemon/internal/dataplane/packettrap/trap.go](daemon/internal/dataplane/packettrap/trap.go) and [daemon/internal/dataplane/packettrap/openflow.go](daemon/internal/dataplane/packettrap/openflow.go)
5. BGP peering and BFD: [core/bgp/session.go](core/bgp/session.go), [core/bgp/speaker.go](core/bgp/speaker.go), and [core/bgp/ebgp/](core/bgp/ebgp/)
6. DHCP and address acquisition: [core/kernel/addresses/addresses.go](core/kernel/addresses/addresses.go), [core/prefixdelegation/](core/prefixdelegation/), and [core/dhcp/](core/dhcp/)
7. Operator CLI: [cli/cmd/mwan-cli/main.go](cli/cmd/mwan-cli/main.go)

## Build and test

Each top-level module has its own Makefile. Daemon targets run inside Docker Compose so macOS hosts can build and test Linux `libyang` and `libsysrepo` bindings.

```sh
make -C daemon build
make -C daemon test
make -C cli build
make -C cli test
make -C monitoring build
make -C monitoring test
```

Run `make -C daemon help` or `make -C monitoring help` to list every target, or run `make -C <module> test` for `proto`, `install`, `provider`, or `fieldtest`.

## Operator CLI

`mwan-cli` connects to `mwan-daemon` over `/run/mwan-daemon.sock` by default, or over TCP with `--addr`.

```sh
mwan-cli status
mwan-cli forwarding
mwan-cli bgp status
mwan-cli ovs-rules
mwan-cli watch
```

## Documentation

- [docs/overview.md](docs/overview.md): provider selection, routing, and gateway operations
- [docs/architecture.md](docs/architecture.md): module boundaries, startup flow, and dataplanes
- [install/README.md](install/README.md): manual and OpenTofu host provisioning
- [docs/README.md](docs/README.md): full index of specifications and operator guides
- [AGENTS.md](AGENTS.md): engineering, build, and testing rules
