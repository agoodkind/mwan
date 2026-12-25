# MWAN data plane

The `mwan-daemon.service` unit runs the gateway controller, the standalone
`health` runtime service, and the embedded BGP speaker in one process. Its
firewall module owns `table inet mwan_filter`, `table ip mwan_nat`, and
`table inet mwan_mangle` for input, forwarding, IPv4 translation, and marking
rules. The `npt` module owns `table ip6 mwan_npt` and the IPv6 prefix
translator. The `wan.routes` module owns `ip rule` and the per-WAN routing
tables. The top-level `health` service produces WAN health verdicts. The
`steering` module assigns new connections to eligible providers. A health
transition requests an immediate reconcile that updates routing before the
next periodic tick.

## Shared per-WAN foundation

`wan.routes` and `npt` read one WAN list from the gateway's network
configuration. The daemon reads the local firewall settings first and installs
protective rules before it validates the full document or writes network
files. Each WAN entry identifies its interface, provider, and policy-routing
settings. The internal prefix and edge addresses apply to all WAN entries.

## wan.routes controller module

The `wan.routes` module owns policy routing. It watches each WAN interface
over netlink and reconciles the per-WAN tables and the `ip rule` set on every
default-route change plus a periodic tick, so it does not miss a late
RA-learned default route. It owns fixed catch-all priority `50` plus each
WAN's configured `fwmark` and `from` rule priorities from `network.json`.

## npt controller module

The `npt` module creates and maintains `table ip6 mwan_npt`. It runs after the
firewall module. The `npt` module reads the installed IPv4 firewall rules to
determine IPv4 translation readiness. It disables itself when the network
configuration does not list any WANs.

For delegated NPT, the module derives each configured external prefix from
the live DHCPv6-PD delegation on that WAN's interface. It does not substitute
a static prefix when a delegation is missing. It skips that WAN for the
current reconcile.

The module alerts when a provider configured for delegated translation loses
its delegation. It clears the alert when the delegation returns. The module
does not raise this alert for a provider without delegated translation.

The module creates the IPv6 NAT table and its `prerouting` and `postrouting`
chains. It replaces both chains' rules in one kernel transaction. Its nftables
watcher requests reconciliation when the table or either chain is deleted.
The firewall and steering modules repair their own deleted structures.

Stopping `mwan-daemon.service` preserves its installed rules in the kernel. A
restart reapplies the policy. A deleted table or chain does not enforce its
policy until the next successful reconcile.

## Health state and alert warmup

The top-level `health` service publishes per-provider and per-family verdicts into the live in-memory state store (`wanstate.Store`). The `wan.routes`, `steering`, and `ovs` modules read those verdicts directly from the store on every reconcile. Inspect live verdicts through `mwan-cli status`.

Every daemon start puts each configured provider at `unknown` and probes it from
scratch, so a verdict rests on the probes of the run that reports it. The
daemon does not save verdicts across a restart.

The warmup state decides the first alert after a restart. A provider that comes
back healthy transitions `unknown -> healthy`, which does not have an earlier
alert to resolve and does not send an alert. A provider that is broken at
startup transitions `unknown -> unhealthy` and raises its alert immediately,
rather than staying silent until it has been healthy once.

Failure modes worth knowing:

- A missing or empty `table ip6 mwan_npt` indicates that IPv6 edge-rule
  programming did not complete or the rules were deleted. Check the
  `mwan-daemon.service` logs for the NPT reconcile result. The module creates
  missing structures on its next reconcile.
- PCI and virtio devices can appear after the daemon starts. The daemon
  re-evaluates those interfaces on interface events and periodic ticks.

For terminology, prefer **healthy / unhealthy / unknown** for WAN state. Avoid
**up / down** for health, because that conflicts with `ip link` administrative
state.

## Tracing

The `mwan-daemon` process writes structured JSON logs to its configured journal
or log sink. Each record includes a trace ID for grouping related events.

Inspect the live daemon state through `mwan-cli`:

```bash
mwan-cli status
mwan-cli forwarding
mwan-cli bgp status
mwan-cli watch
```

## Inspect the data plane

The gateway service reports readiness after it installs and inspects
protective rules and writes required network files. It does not wait for
working ISP links. Gateway provisioning masks `nftables.service` because
`mwan-daemon` manages the nftables ruleset directly. A stopped
`nftables.service` unit does not indicate a firewall failure.

Inspect the current kernel policy on MWAN:

```bash
mwan-daemon inspect-firewall /etc/mwan/network.json /usr/local/share/wanconfig/yang
mwan-cli status
```

The `inspect-firewall` subcommand compares the configured firewall policy with
the current network namespace. It does not change the kernel and exits
unsuccessfully when rules or chain properties differ.

Inspect Open vSwitch rules when the gateway uses the `ovs` dataplane:

```bash
mwan-cli ovs-rules
```

IPv6 sanity checks for the `kernel` dataplane:

```bash
ip -6 route show table 100
ip -6 route show table 200
ip -6 rule show
nft -a list chain ip6 mwan_npt postrouting
nft -a list chain ip6 mwan_npt prerouting
```
