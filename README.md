# mwan

`mwan` is a generic, rules-based Linux multi-WAN load balancer and gateway. Operators define uplinks, health checks, routing policy, and packet steering rules in a YANG-validated network document rather than relying on hardcoded topology or fixed router behavior. Presenting one upstream path lets downstream routers keep ordinary single-WAN firewall rules instead of managing multi-WAN gateway groups. This repository contains `mwan` (in `gateway/`) and its OpenTofu provider (in `provider/`). Read [AGENTS.md](AGENTS.md) for code, build, and testing standards.

## Example capabilities

Because `mwan` applies operator-defined rules, each deployment chooses which behaviors to enable.

Examples of configurable capabilities:

| Capability | Example behavior |
| --- | --- |
| WAN health checks | Probes each ISP uplink over IPv4 and IPv6 independently using configured ping targets and HTTP URLs. |
| Load balancing | Distributes new connections across healthy uplinks according to configured preference tiers and weights. |
| Policy steering | Honors Differentiated Services Code Point (DSCP) marks from downstream routers to route specific traffic over a chosen ISP. |
| Automatic failover | Stops assigning traffic to unhealthy uplinks and withdraws BGP routes when a gateway speaker cannot forward traffic. |
| Address translation | Applies IPv4 NAT (NAT44) and IPv6 Network Prefix Translation (NPTv6) for each chosen ISP uplink. |
| Dynamic routing | Exchanges routes with downstream routers over internal BGP (iBGP) so LAN routers forward traffic without static per-ISP rules. |
| Configuration management | Validates `/etc/mwan/network.json` against a YANG schema, supports runtime reload, and publishes live state through sysrepo. |

## Background

`mwan` started as a way to replace OPNsense multi-WAN gateway groups. OPNsense gateway groups tie WAN membership directly into firewall rules and require explicit gateway selections on rules that would otherwise use a default route. Small changes to a gateway group or firewall rule could interrupt internet access, and outages looked like silent blackholes that were hard to diagnose.

Moving multi-WAN routing, health monitoring, failover, and address translation onto a dedicated Linux gateway separated ISP management from LAN firewall policy. Downstream routers such as OPNsense see one upstream path and keep ordinary single-WAN firewall rules, so adding or removing an ISP changes only `mwan` configuration.

Since that starting point, `mwan` has grown into a broader, rules-based Linux gateway and load balancer. Current work extends beyond single-router failover to cover YANG-validated runtime configuration, both Open vSwitch (OVS) and Linux kernel dataplanes, and hardware offloading.

## Documentation

Read [docs/mwan.md](docs/mwan.md) for provider selection, routing, and gateway operations. Browse [docs/README.md](docs/README.md) for gateway specifications, implementation plans, and operator guides.

## View command help

Run `mwan` without arguments to list available subcommands. Pass `--help` to any subcommand to print its arguments, flags, defaults, and examples:

```sh
mwan ifmgr --help
mwan help health
```

Help commands do not read configuration files or start gateway operations. Subcommands that read TOML configuration accept `--config`, and a supplied path overrides `MWAN_CONFIG`.

`gateway-status` and debug inspection or probe views accept `--output-format text` or `--output-format json`. `gateway-status` defaults to JSON, while debug views default to text. Finite JSON output produces one JSON object or one JSON array. Pass `--verbose` to write diagnostic logs to standard error.

## Check WAN health

Run `mwan health` to probe each enabled WAN using ping targets, attempt counts, HTTP URLs, and timeouts from its WANCONFIG network document. Linux requires raw socket permission for ICMP probes. Pass `--config` to supply TOML application settings. Health probes do not load optional observation files or write daemon health state.

```sh
mwan health --config /etc/mwan/config.toml
mwan health --watch --output-format json
```

`mwan health` checks every configured target in one complete sweep and sends its configured number of ping attempts to each target. Each address family with ping targets also sends one HTTP request to each configured URL. Empty address families and disabled policies do not trigger probes.

By default, `mwan health` prints text output and exits after one complete sweep. Finite JSON mode outputs one array of raw probe records. With `--watch`, each WAN runs independently and waits for its configured interval after finishing its previous sweep, emitting one JSON record per line as attempts complete. Interrupting `mwan health` cancels active probes and waits for workers to stop.

Each probe record contains these fields:

- WAN identity
- Network interface
- Address family
- Target address or URL
- Attempt number
- Timestamp
- Returned measurements
- Probe errors

Completed failed probes remain part of probe results. Argument, configuration, and output errors return a nonzero exit code. Pass `--network` and `--schema-dir` to choose a WANCONFIG document and validation models, and pass `--verbose` to print diagnostic logs to standard error.

## Install host files

`mwan` embeds its systemd units, drop-in files, YANG schema, and read-only RESTCONF access policy. Run `mwan install` to write those files to a host:

```sh
mwan install                             # Print help
mwan install --role wan --apply          # Install every file for role wan
mwan install --print-schema /tmp/schema  # Write YANG modules for validation
```

For role `wan`, `mwan install` performs these actions:

- `mwan install` writes systemd units and drop-in files, then re-enables each unit to update its `WantedBy` links.
- `mwan install` installs or updates YANG modules in sysrepo and imports read-only NACM policy into startup and running datastores when those datastores do not already store it.

`mwan install` does not render templates or read site-specific values, so every file it writes contains identical bytes on every host. [configs](https://github.com/agoodkind/configs) renders files that require site-specific values.

Running `--apply` a second time does not report any changes and leaves every file timestamp unchanged. Passing `--root <dir>` writes files under that directory, creates a separate sysrepo repository below that root, and does not enable host systemd units. `mwan install` does not restart `mwan`, leaving restart timing to its caller.

## Build and test

Gateway Make targets run inside Docker Compose containers, which lets macOS (Darwin) hosts compile and test Linux-only `libyang` and `libsysrepo` bindings without a local Linux toolchain. Run `make -C gateway help` to list every gateway target.

```sh
make -C gateway build-check
make -C gateway test
make -C gateway build
```

Run OpenTofu provider targets in `provider/`:

```sh
make -C provider build
make -C provider test
```
