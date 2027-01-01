# MWAN Architecture

This document explains the module layout, daemon startup sequence, forwarding status contract, gRPC boundary, and Open vSwitch (OVS) execution pipeline for `mwan`.

## Repository layout

This layout splits `mwan` into independent Go modules so pure-Go clients and static provisioning assets do not depend on Linux cgo libraries.

Repository modules:

| Directory | Go module | Role |
| --- | --- | --- |
| `proto/` | `goodkind.io/mwan/proto` | Defines the `mwan.v1.MwanDaemon` Protobuf service in `proto/mwan/v1/mwan.proto` and generates Go gRPC stubs with `buf`. |
| `install/` | `goodkind.io/mwan/install` | Embeds static systemd units, sysctl settings, and sysrepo NACM policy with zero external dependencies for OpenTofu and integration tests. |
| `cli/` | `goodkind.io/mwan/cli` | Builds the pure-Go `mwan-cli` binary for Linux and macOS operators, calling `mwan-daemon` over gRPC. |
| `daemon/` | `goodkind.io/mwan/daemon` | Builds the Linux `mwan-daemon` binary with cgo bindings for `libyang` and `libsysrepo`, owning interface reconciliation, dataplanes, BGP, `wanconfig`, and the gRPC server. |
| `provider/` | `goodkind.io/mwan/provider` | Builds `terraform-provider-mwan`, the OpenTofu provider that imports `install/` and validates gateway configuration. |
| `fieldtest/` | `goodkind.io/mwan/fieldtest` | Builds `mwan-fieldtest` for hardware and integration field testing. |

## Daemon startup path

`mwan-daemon` unifies the interface controller, WAN health prober, `wanconfig` publisher, embedded internal GoBGP speaker, card metrics collector, and gRPC API server in one Linux process.

```mermaid
flowchart TD
  entry["daemon/ (main.go, daemon.go)"] --> rt["daemon/internal/runtime"]
  rt --> store["wanstate.Store"]
  rt --> watch["internal/watch (netlink)"]
  rt --> health["internal/health (WAN probes)"]
  rt --> restconf["internal/restconf (sysrepo)"]
  rt --> bgp["internal/bgp (ibgp + ebgp)"]
  rt --> card_metrics["internal/cardmetrics (OVS counters)"]
  rt --> api["internal/api (gRPC Unix + TCP)"]
  rt --> ctrl["internal/controller (loop.go)"]
  ctrl --> dp["internal/dataplane (kernel / ovs)"]
  ctrl --> store
  health --> store
  ctrl -->|"OnForwardingStatus"| api
  api -->|"ReconcileForwarding"| bgp
  store --> restconf
  store --> api
  card_metrics --> api
```

1. `daemon/main.go` and `daemon/daemon.go` build the startup manifest and forward process arguments to `daemon/internal/runtime`. That package parses the CLI subcommands (`run`, `link-setup`, `version`, and validation check commands) and runs seven ordered top-level services: `watch`, `health`, `restconf`, `bgp`, `card-metrics`, `api`, and `controller`.
2. `daemon/internal/runtime` loads TOML settings from `[daemon]`, `[api]`, `[bgp]`, `[notify]`, and `[wanconfig]` through `daemon/internal/config`, then validates and loads `/etc/mwan/network.json`.
3. `daemon/internal/runtime` creates one shared `wanstate.Store` to store live reconciled snapshots from every active controller module and the `health` service.
4. `daemon/internal/runtime` starts `watch` for netlink events and `health` for standalone WAN probing and recurring observations.
5. `daemon/internal/runtime` starts the optional `restconf` sysrepo publisher when `[wanconfig] publish = true` applies, exposing validated configuration and live operational state to RESTCONF readers (`rousette.service` and `nghttpx-wanconfig.service`).
6. `daemon/internal/runtime` starts the `bgp` service with the embedded internal GoBGP speaker when `[bgp] enabled = true` applies. GoBGP peers with internal routers and waits for forwarding status before advertising default routes.
7. `daemon/internal/runtime` starts `card-metrics` for OVS and switch counters, then starts `api.Server` on the `[api]` Unix domain socket (`/run/mwan-daemon.sock` by default) and optional TCP listener. `api.Server` serves live snapshots from `wanstate.Store`, card metrics from `card-metrics`, and forwarding status from the controller.
8. `daemon/internal/runtime` starts `controller` for the configured role and wires `OnForwardingStatus` so every forwarding status change updates the API server and BGP speaker in memory. `controller.Controller.runLoop` runs periodic and event-driven reconciliation passes across the role's modules, handling netlink events, module reconcile requests, and reload signals until shutdown.

## Forwarding status and internal BGP gating

Per-family forwarding status stays in process inside `mwan-daemon` through `daemon/internal/forwarding`.

`forwarding.FamilyStatus` pairs an IPv4 `forwarding.Status` and an IPv6 `forwarding.Status`. Each family has one of three states:

- `forwarding.StatusUnknown`: Startup checks or initial dataplane application have not produced a definitive result for that family.
- `forwarding.StatusUp`: Dataplane rules, firewall policy, internal link state, and external provider health checks succeeded for that family.
- `forwarding.StatusDown`: A required dataplane, firewall, internal link, or external provider health check failed for that family.

After each reconciliation pass, `controller.Controller` computes the new `forwarding.FamilyStatus` and invokes `OnForwardingStatus`. That callback calls `api.Server.UpdateForwardingStatus`, which caches the latest status and calls `ibgp.Speaker.ReconcileForwarding` unless an operator manually withdrew routes through `WithdrawRoutes`.

When the GoBGP speaker starts with forwarding gating enabled, it skips `StartBgp` and `AddPeer` while both families are `StatusUnknown`. Once a family transitions to `StatusUp` or `StatusDown`, the speaker starts GoBGP, populates the routing table for up families before adding peers so announced prefixes precede the End-of-RIB marker, and withdraws prefixes when a family transitions to `StatusDown`.

### Operator requirements for internal BGP peers

`mwan-daemon` runs the controller and the internal GoBGP speaker in one process. Configure BGP Graceful Restart (RFC 4724) on internal BGP peers:

- During a clean stop, `mwan-daemon` preserves kernel and OVS forwarding rules and leaves routes intact when `[bgp.graceful_restart]` is active (the default). Internal peers with BGP Graceful Restart enabled retain the gateway's default routes across the brief TCP reconnect without dropping traffic.
- BFD is optional on static and dynamic internal BGP peers (`bfd` and `dynamic_bfd`). See [docs/bgp/peering.md](bgp/peering.md) for failover behavior and BIRD examples.

## Configuration ownership

`mwan-daemon` reads two configuration files. Each file owns a distinct set of sections so settings do not duplicate across formats.

Configuration file ownership:

| File | Owned settings |
| --- | --- |
| `/etc/mwan/network.json` | YANG-validated network tree: providers, routing numbers, translation prefixes, IPv4 source pins, health probes, link identity, delegation client identity, group-wide translation values, internal-link values, and probe timeouts. |
| `/etc/mwan/config.toml` | Non-network runtime settings: notify cadence, API server, internal peer settings, embedded BGP speaker, publish gate, and controller settings. |

Do not store secrets in `/etc/mwan/network.json`. Delegation client identity is a public identifier.

The daemon validates `/etc/mwan/network.json` against the embedded YANG schema modules at startup before programming kernel or switch state. Deployment tooling validates rendered bytes against the same schema modules before copying the file onto a host. A missing required value fails at load time instead of applying a default.

## gRPC boundary between daemon and CLI

`mwan-cli` does not link Linux kernel, netlink, or cgo code. Every operational command except `version` opens an insecure gRPC channel to `mwan-daemon` over the Unix socket (`/run/mwan-daemon.sock`) or a configured TCP address (`--addr`).

Service `mwan.v1.MwanDaemon` in [proto/mwan/v1/mwan.proto](../proto/mwan/v1/mwan.proto) defines twelve RPCs.

Service RPCs:

| RPC | Behavior |
| --- | --- |
| `GetStatus` | Returns gateway role, dataplane mode, forwarding state, external provider status, BGP status, and health summary. |
| `GetForwardingStatus` | Returns current IPv4 and IPv6 `ForwardingState` values (`UNKNOWN`, `UP`, `DOWN`). |
| `GetHealth` | Returns per-family health booleans, external provider link and status checks, failed systemd units, and BGP summary. |
| `GetBGPStatus` | Returns announcement state per address family and per-peer session status. |
| `AnnounceRoutes` | Clears manual withdrawal and resumes BGP default route announcements when forwarding status allows. |
| `WithdrawRoutes` | Withdraws BGP default routes and records manual withdrawal state. |
| `GetOVSRules` | Returns OVS bridge configuration and per-rule packet and hardware offload counters. |
| `GetCardMetrics` | Returns card and switch metrics, active alerts, and the structured metrics JSON snapshot. |
| `Ping` | Runs a ping probe from the gateway host, optionally bound to one interface. |
| `GetConfigState` | Returns the configuration hash, last change timestamp, and per-file SHA-256 manifest. |
| `GetSystemInfo` | Returns hostname, uptime, load average, memory usage, and disk usage. |
| `WatchEvents` | Streams `ConfigChangedEvent` and `HealthTransitionEvent` messages from the daemon. |

## OVS module execution pipeline

When `/etc/mwan/network.json` configures an OVS dataplane, `Dataplane.ModuleNames` in `daemon/internal/dataplane/ovs/ovs.go` extends the shared host module list (`links`, `autoconfiguration`, `addresses`, `resolver`, `firewall`, `bgp_sessions`). It omits Linux-kernel-only steering modules (`npt`, `wan.routes`, `steering`) and inserts the `ovs` module immediately after `resolver`.

```mermaid
flowchart LR
  roles["dataplane/ovs/ovs.go (Dataplane.ModuleNames)"] --> resolver["resolver module"]
  resolver --> ovsmod["controller/modules/ovs"]
  ovsmod -->|"OVSDB transactions"| ovsdb["ovsdb-server"]
  ovsmod -->|"OpenFlow 1.5 atomic bundles"| vswitchd["ovs-vswitchd"]
  vswitchd -->|"bridge/dump-flows counters"| report["daemon/internal/dataplane/ovs/ovsreport"]
  report --> rpc["api.Server.GetOVSRules"]
```

1. `daemon/internal/controller/modules/ovs` loads OVS configuration from the network document, clones the config, and binds dynamic DHCP lease values and current external provider health verdicts from `wanstate.Store`.
2. A dedicated background worker serializes bridge and flow reconciliation requests so slow switch operations do not block the main controller loop.
3. The OVS module reconciles bridges, ports, tunnel parameters, and BFD settings against `ovsdb-server` and waits for `ovs-vswitchd` to assign OpenFlow port numbers (`ofport`).
4. After `ovs-vswitchd` assigns port numbers, `daemon/internal/controller/modules/ovs/openflow.go` compiles conditional flows and group buckets using only healthy external provider connections, verifies the bridge datapath ID on the OpenFlow socket, and commits all mwan-owned groups and flows in one OpenFlow 1.5 atomic bundle to `ovs-vswitchd`. Rules owned by other controllers remain unchanged, and a failed bundle rolls back without leaving partial flow state.
5. For live status inspection, `daemon/internal/dataplane/ovs/ovsreport` queries `ovs-vswitchd` over its control socket (`bridge/dump-flows --offload-stats`), matches installed flows to configured rule names by OpenFlow cookie, and returns total packet counts alongside hardware offload packet counts to `api.Server.GetOVSRules` and `mwan-cli ovs-rules`.
6. Periodic card monitoring reads switch totals. Each collector gets a separate deadline. After a timeout, mwan skips progressively more polls for that collector until it responds. Mwan estimates hardware packet share from physical port counters and packets that software processes.

Switch totals cannot distinguish individual offloaded flows, stuck drops, learned rules, or distinct IPv6 destinations in a nonempty connection table. A snapshot marks those measurements as unavailable. If an operator configures an alert for distinct IPv6 destinations, a snapshot warning explains why mwan cannot evaluate that threshold. Hardware tests that need exact flow counts inspect individual flows once after traffic stops.
