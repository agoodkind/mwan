# MWAN

MWAN is Linux gateway software that configures interfaces, addresses, routes,
firewall policy, NAT44, NPTv6, WAN health, and provider selection. An internal
router remains the LAN firewall.

This overview explains how the gateway manages external provider paths and
exposes local status and control.

## Why it was built

Multi-WAN gateway groups on a LAN firewall require explicit gateway choices in
firewall rules that otherwise use the default route. Small rule or group
changes can then interrupt internet access. Gateway group failures were also
difficult to diagnose.

MWAN moves external provider selection to Linux. The internal router keeps its
ordinary single-WAN firewall rules. MWAN uses Linux networking interfaces,
nftables, or Open vSwitch to manage external provider paths.

## How it works today

The gateway can use multiple external providers. These ISP labels are examples.

```mermaid
flowchart LR
  isp1[ISP-1] --> gateway[Linux gateway running mwan-daemon]
  isp2[ISP-2] --> gateway
  isp3[ISP-3] --> gateway
  gateway --> router[Internal router]
  router --> lan[LAN]
```

## Components

- [Configuration and interfaces](#configuration-and-interfaces)
- [Provider health and steering](#provider-health-and-steering)
- [Firewall and translation](#firewall-and-translation)
- [BGP and the gateway API](#bgp-and-the-gateway-api)
- [Management and diagnostics](#management-and-diagnostics)

## Configuration and interfaces

The interface manager reads the network document from `/etc/mwan/network.json`.
Each provider sets:

- Its link and addresses define the network attachment.
- Its translation and health checks define usable paths.
- Its preference tier and weight control provider selection.

The interface manager validates the JSON against its YANG schema, then
reconciles interfaces, routes, and packet policy. The network document defines
providers and sets their health, translation, and routing policy.

The model uses [RFC 8343 for interfaces](https://www.rfc-editor.org/rfc/rfc8343),
[RFC 8344 for IP addresses](https://www.rfc-editor.org/rfc/rfc8344),
[RFC 8349 for routing](https://www.rfc-editor.org/rfc/rfc8349), and
[RFC 8512 for translation](https://www.rfc-editor.org/rfc/rfc8512).
The [local steering model](wanconfig/model.md) adds provider
settings. BGP peers and credentials still use TOML.

## Provider health and steering

The interface manager checks each provider's IPv4 and IPv6 paths against
configured failure and recovery thresholds. The gateway assigns new
connections in the first available preference tier only when health, routing,
and translation are ready for that family. IPv4 failure does not disable a
working IPv6 path, or vice versa.

An internal peer can mark a packet with a Differentiated Services Code Point (DSCP)
to request a specific external provider. MWAN maps that value to a routing table. A
connection keeps its provider choice.

## Firewall and translation

The interface manager installs a protective firewall baseline before it
loads the rest of the gateway configuration. It reconciles filtering, IPv4
translation, and IPv6 prefix translation with nftables.

| Family | Translation |
| --- | --- |
| IPv4 | MWAN preserves, masquerades, or statically maps source addresses. |
| IPv6 | MWAN preserves or translates source prefixes. |

The current Network Prefix Translation (NPTv6) implementation accepts
canonical prefixes no longer than /64. When a provider uses delegated NPTv6,
a missing delegation disables that provider's IPv6 path.
The [packet example](mwan-example.md) shows translation and provider
selection with illustrative addresses.

## BGP and the gateway API

The unified `mwan-daemon` process runs Border Gateway Protocol (BGP) sessions
and serves the `MwanDaemon` gRPC API alongside interface and dataplane
reconciliation. The embedded BGP speaker installs learned internal routes and
advertises configured prefixes to internal BGP peers, gated directly in memory
by per-family forwarding status (`StatusUnknown`, `StatusUp`, `StatusDown`).

Because `mwan-daemon` runs both the controller and the internal BGP speaker in
one process, configure BGP Graceful Restart (RFC 4724) on internal BGP peers.
With `[bgp.graceful_restart]` enabled by default, `mwan-daemon` stops cleanly
without withdrawing its default route immediately so internal peers keep
forwarding during upgrades. BGP session timers handle failover after a sudden
process crash or host outage.

## Management and diagnostics

`mwan-daemon` can publish configuration and live state through a read-only YANG
management surface (`[wanconfig] publish = true`). Its gRPC server listens on
the configured `[api]` Unix socket (`/run/mwan-daemon.sock` by default) and
optional TCP address (`[api].tcp_addr`). Operators query live status and
control BGP routes using `mwan-cli` over the `mwan.v1.MwanDaemon` service:

| RPC | Operation |
| --- | --- |
| `GetStatus` | Reports gateway role, dataplane mode, forwarding status, external providers, BGP status, and health. |
| `GetForwardingStatus` | Reports current IPv4 and IPv6 forwarding status (`UNKNOWN`, `UP`, `DOWN`). |
| `GetOVSRules` | Reports OVS bridge rule definitions and packet/offload counters. |
| `GetCardMetrics` | Reports card and switch metrics, active alerts, and the structured metrics JSON snapshot. |
| `GetHealth` | Reports live gateway health from `wanstate.Store` and BGP state. |
| `Ping` | Runs a probe from the gateway host. |
| `GetConfigState` | Reports configuration hashes and the file manifest. |
| `GetSystemInfo` | Reports local system information. |
| `WatchEvents` | Streams configuration and health events. |
| `GetBGPStatus` | Reports local BGP status per family and peer. |
| `AnnounceRoutes` | Resumes route announcements when forwarding status allows. |
| `WithdrawRoutes` | Withdraws routes and records the manual withdrawal state. |

`mwan-daemon` writes structured logs to standard output and the systemd
journal. Its configured `[daemon].log_file` and `[daemon].json_log_file` paths
provide additional local copies.
