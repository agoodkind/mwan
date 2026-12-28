# Engineering standards for monitoring

The `mwan-monitoring` workspace implements a Rust monitoring agent that runs on Debian Linux gateways with `mwan-daemon` and on OpenWrt routers without gRPC. Read [AGENTS.md](../AGENTS.md) for repository rules that apply across all modules.

## Isolate unsafe FFI in monitoring-ffi

The main `mwan-monitoring` crate sets `unsafe_code = "forbid"` in [Cargo.toml](Cargo.toml). Do not relax this lint or add `unsafe` blocks to the main crate.

Place all `unsafe` Rust code inside [ffi/](ffi), which compiles as the `monitoring-ffi` library crate. Keep every `unsafe` block minimal and document its safety invariants directly above the block.

The `monitoring-ffi` crate isolates C library and syscall ABI differences behind safe Rust types:

- `librrd::Rrd` selects `librrd.so.8` (reentrant API in `ffi/src/librrd/v8.rs`) or `librrd.so.0` (OpenWrt API in `ffi/src/librrd/v0.rs`) at runtime through `libloading`. Callers in the main crate use `Rrd` without checking which shared library `Rrd::open` selected.
- `ethtool` and `system` wrap Linux `ioctl` and `sysinfo` calls behind safe functions.

## Enforce generic platform boundaries

Shared monitoring logic must depend only on the four traits defined in [platform/mod.rs](src/platform/mod.rs). Do not branch on platform strings, operating system names, or concrete backend types outside startup wiring.

| Trait | Responsibility |
| --- | --- |
| `WanSource` | Returns active WAN providers and their interface names. |
| `TelemetrySource` | Polls gateway daemon snapshots such as forwarding, BGP, OVS, card metrics, and host info. |
| `CgroupManager` | Confines the process memory budget, joins worker subgroups, and applies per-thread CPU limits. |
| `ClientIdentitySource` | Reads LAN prefixes, router addresses, and client IP-to-MAC-to-hostname bindings. |

Wire concrete implementations in one startup location inside [main.rs](src/main.rs) after loading the validated configuration through [config.rs](src/config.rs). Pass trait objects or generic parameters into workers and collectors.

## Keep platform code inside its owning directory

Place code that belongs to a single platform inside its subdirectory under `src/platform/`. Keep code shared by multiple platforms outside those subdirectories.

- `src/platform/mwan/` owns the `grpc`-gated `mwan-daemon` client that implements `WanSource` and `TelemetrySource`.
- `src/platform/debian/` owns `SystemdCgroupManager` and `NetlinkIdentitySource`.
- `src/platform/openwrt/` owns `StaticWanSource`, `ProcdCgroupManager`, and `DnsmasqIdentitySource`.

The `grpc` Cargo feature enables `tonic`, `prost`, and `tokio` for `src/platform/mwan/`. Builds with `--no-default-features` must compile cleanly without gRPC dependencies so OpenWrt musl binaries remain small and self-contained.

## Load all settings through config.rs

Load all runtime configuration through `config::Config::load` or `config::Config::load_default`. Do not read `MWAN_MONITORING_CONFIG` or parse TOML files inside individual workers or platform backends.

Reject missing required fields, zero intervals, zero timeouts, zero rates, and invalid feature combinations at load time. Never substitute silent defaults for missing host paths or endpoints.

## Add new metrics or platforms

Follow these steps when extending the monitoring agent:

1. To add a new metric from an existing source, extend the shared snapshot struct in `src/platform/mod.rs` and populate it in the owning backend.
2. To add a new platform backend, create a new subdirectory under `src/platform/`, implement the required traits, and select the backend in `src/main.rs` from a typed configuration enum.
3. Add unit tests for every new parser, validator, and backend using temporary directories or narrow fakes without requiring live daemons or kernel privileges.

## Run verification gates

Run all quality checks through Make targets from the repository root:

| Command | Purpose |
| --- | --- |
| `make -C monitoring fmt` | Format all Rust files with `rustfmt`. |
| `make -C monitoring lint` | Check formatting and run `clippy -D warnings` with default features and with `--no-default-features`. |
| `make -C monitoring test` | Run workspace unit tests with default features and with `--no-default-features`. |
| `make -C monitoring build` | Build the default release binary with gRPC enabled. |
| `make -C monitoring build-musl` | Build the static `aarch64-unknown-linux-musl` binary without gRPC. |
| `make -C monitoring test-netns` | Run privileged Linux network namespace integration tests. |

On macOS, `make -C monitoring <target>` runs inside the Linux builder container defined in `compose.build.yaml`. Fix every compiler and clippy warning directly in code before committing.
