# Monitoring agent

`mwan-monitoring` is a Rust monitoring agent that probes WAN links, records host and interface counters in RRD files, tracks per-client traffic from Linux conntrack, and delivers incident and daily summary emails. One shared engine runs on Debian gateways with `mwan-daemon`, on standalone Debian or Ubuntu Linux hosts, and on OpenWrt routers without gRPC. The package also exposes `mwan_monitoring` as a reusable Rust library crate, which downstream binaries can depend on with `--no-default-features` to omit gRPC dependencies.

## Shared engine and platform traits

Shared probing, RRD storage, traffic accounting, and report builders depend on port traits defined in [monitoring/src/core/hooks.rs](../monitoring/src/core/hooks.rs). Startup code in `mwan-monitoring` reads one TOML configuration file and wires concrete backends under `monitoring/src/backends/` once before launching worker threads.

Platform trait boundaries:

| Trait | Role | Implementations |
| --- | --- | --- |
| `WanSource` | Returns active WAN providers and their Linux interface names | `MwanDaemonSource` (gRPC), `StaticWanSource` (TOML) |
| `TelemetrySource` | Polls gateway forwarding, BGP, OVS, card, and host snapshots | `MwanTelemetry` (gRPC), omitted in static mode |
| `CgroupManager` | Confines process memory and limits per-worker CPU budgets | `SystemdCgroupManager`, `ProcdCgroupManager`, `NoopCgroupManager` |
| `ClientIdentitySource` | Reads LAN prefixes, router addresses, and client IP-to-MAC bindings | `NetlinkIdentitySource`, `DnsmasqIdentitySource` |

The `monitoring-ffi` crate isolates C library bindings from the main crate. At runtime, `Rrd::open` loads `librrd.so.8` (reentrant API on Debian and Ubuntu) or falls back to `librrd.so.0` (OpenWrt API) through `libloading`. Run `mwan-monitoring --check-libraries` to verify which shared library the host loads.

## CLI commands

`mwan-monitoring` reads `/etc/mwan/monitoring.toml` by default. Pass `--config PATH` or set `MWAN_MONITORING_CONFIG` to load a different file.

Available commands:

| Command | Purpose |
| --- | --- |
| `mwan-monitoring watch` | Runs continuous probing, host sampling, reporting, and traffic supervision |
| `mwan-monitoring summary-email [ADDRESS]` | Renders and sends a summary report from saved RRD, usage, and traffic data |
| `mwan-monitoring diagnostic-report` | Prints host, WAN, worker, and telemetry diagnostics |
| `mwan-monitoring traffic watch` | Runs the supervised conntrack traffic collector |
| `mwan-monitoring traffic restart` | Restarts the traffic collector via `pidfd` without interrupting probing |
| `mwan-monitoring usage` | Prints per-WAN hourly, daily, and monthly usage totals |
| `mwan-monitoring --check-libraries` | Verifies runtime shared library loading such as `librrd` |
| `mwan-monitoring --version` | Prints the compiled revision string |

## BlueField-2 with OVS-DOCA

On BlueField-2 gateways running `mwan-daemon`, `mwan-monitoring` pairs the `mwan` gRPC backend with the `debian` platform backend and `mwan/telemetry`. The agent polls `mwan-daemon` over `/run/mwan-daemon.sock` for active providers, forwarding state, BGP sessions, Open vSwitch flow rules, and hardware offload card counters.

The systemd unit in [install/mwan-monitoring.service](../install/mwan-monitoring.service) sets `Delegate=yes` and `ProtectControlGroups=false` so `SystemdCgroupManager` creates per-worker cgroup v2 subgroups (`loss-watch`, `reports`, and `traffic`) and confines worker CPU budgets off OVS poll-mode driver (PMD) cores. The unit also sets `OOMScoreAdjust=1000` so the Linux out-of-memory killer terminates monitoring before `mwan-daemon` or OVS.

Debian BlueField-2 hosts provide `librrd.so.8`. Hardware-offloaded flows bypass kernel software conntrack updates after offload takes effect, so per-client traffic tables under OVS-DOCA represent partial conntrack attribution rather than full wire volume. Interface byte and packet totals read from `/proc/net/dev` reflect complete hardware port counters and remain authoritative for WAN throughput and monthly usage totals.

Complete example: [monitoring.bf2-ovs.toml.example](../monitoring/examples/monitoring.bf2-ovs.toml.example).

```toml
[platform]
cgroup_mode = "systemd"
identity_mode = "netlink"

[source]
mode = "mwan-daemon"
socket_path = "/run/mwan-daemon.sock"
poll_interval_secs = 5

[traffic]
enabled = true
internal_interfaces = ["pf0hpf"]
sample_interval_secs = 5
max_link_mbps = 10000
offload_delay_secs = 30
```

## General Debian and Ubuntu Linux

Standard Debian and Ubuntu routers run the `debian` platform backend with `librrd.so.8` and `SystemdCgroupManager`. Set `source.mode = "mwan-daemon"` when `mwan-daemon` manages the host, or set `source.mode = "static"` with explicit `[[source.wans]]` entries on standalone Linux routers.

Without OVS hardware flow offload, every forwarded connection passes through Linux kernel conntrack. Per-client byte accounting in the traffic collector therefore attributes full routed LAN traffic to client MAC addresses resolved from Netlink neighbor tables.

Complete example: [monitoring.debian.toml.example](../monitoring/examples/monitoring.debian.toml.example).

```toml
[platform]
cgroup_mode = "systemd"
identity_mode = "netlink"

[source]
mode = "static"
poll_interval_secs = 5

[[source.wans]]
name = "isp1"
interface = "eth0"

[[source.wans]]
name = "isp2"
interface = "eth2"

[traffic]
enabled = true
internal_interfaces = ["eth1"]
sample_interval_secs = 5
max_link_mbps = 1000
offload_delay_secs = 30
```

## OpenWrt

OpenWrt routers run the `aarch64-unknown-linux-musl` binary built with `--no-default-features`. Disabling the default `grpc` feature removes `tonic`, `prost`, and `tokio` from the binary. Release builds link dynamically against `/lib/ld-musl-aarch64.so.1` (`-C target-feature=-crt-static`) so `libloading` can open `librrd.so.0` at runtime.

OpenWrt hosts use `cgroup_mode = "procd"` to write cgroup v2 limits inside the `procd` service hierarchy and `identity_mode = "dnsmasq"` to read client hostnames and MAC bindings from `/tmp/dhcp.leases`. Configuring a single `[[source.wans]]` entry produces single-WAN daily and incident reports without multi-WAN comparison sections or daemon telemetry panels.

Complete example: [monitoring.openwrt.toml.example](../monitoring/examples/monitoring.openwrt.toml.example).

```toml
[platform]
cgroup_mode = "procd"
identity_mode = "dnsmasq"

[source]
mode = "static"
poll_interval_secs = 5

[[source.wans]]
name = "sonic"
interface = "eth0"

[traffic]
enabled = true
internal_interfaces = ["eth1"]
sample_interval_secs = 5
max_link_mbps = 1000
offload_delay_secs = 15
dhcp_leases_path = "/tmp/dhcp.leases"
```
