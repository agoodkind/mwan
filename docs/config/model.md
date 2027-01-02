# WANCONFIG model

The gateway uses one interface list for provider, tunnel, internal, and
management links. The [MWAN steering module](../../daemon/yangpub/schema/goodkind-mwan-steering.yang)
extends the IETF models with provider selection, interface ownership, link
configuration, and operational state.

## IETF models

- RFC 8343 defines the interface list. Each entry has an interface name,
  type, enabled setting, and operational status.
- RFC 8344 adds IPv4 and IPv6 settings to each interface. Each family has
  its own addresses, neighbors, and forwarding setting. IPv6 also has
  router discovery and address autoconfiguration settings.
- RFC 8349 defines control plane protocols and routing tables.
- RFC 8512 defines typed NAT instances, including NAT44, NAPT44, and NPTv6.
  NAPT44 translates IPv4 addresses and ports, and NPTv6 translates IPv6
  prefixes. The NAT model provides a mapping table for static entries and
  prefix pairs for NPTv6.

## Provider selection

The `steering` container marks an interface as a member. The `tier` leaf sets
its preference. The `weight` leaf assigns its relative share within a tier
and accepts only positive values. Each group uses `hash-mode` to choose
random assignment, source address hashing, or source and destination address
hashing.

The `enabled` setting controls whether a member participates in selection.
Disabling selection does not stop address acquisition, translation, or
interface ownership. The `probe-policy` leaf identifies the member's health
policy in the published model. The daemon combines probe results into a
member health verdict and retains evidence for each address family. Health
probe targets, URLs, timers, and thresholds reload at runtime on `SIGHUP`
while preserving verdicts for unchanged members.

Steering checks route and translation readiness separately for IPv4 and
IPv6. For each family, it uses the lowest numbered tier with an eligible
member. It assigns new connections among that tier's eligible members using
their weights. Connections that already have a mark can keep it while the
path remains eligible.

The gateway requires unique provider routing tables, firewall marks, and
policy rule priorities. It rejects provider routing tables that Linux reserves
and tables that the network document lists in `reserved-tables`.

## Interface ownership and acquisition

The `connection-id` leaf identifies a connection independently of its
provider name or BGP autonomous system number. The `owner` leaf identifies
the component that configures the interface. Its values are `mwan` and
`external`.

The link model includes device matching, VLAN parent and tag, and tunnel
endpoints.

The address family model defines DHCP settings, resolver settings, and
routes. The IPv6 model also defines router discovery and delegated prefix
settings. Operational ownership state reports the observed device, address
and route assignments, lease storage results, the last apply result, and
readiness. A stored lease does not establish forwarding readiness.

The `route` list accepts one entry per destination for each connection and
address family. Omitting a next hop creates an on-link route. Configured
routes use the Linux main table. The address family's gateway and metric
settings also provide default route shorthand. A connection cannot define
a default in both forms. The loader checks IPv6 metric collisions using
Linux's effective metric of 1024 when the configured metric is zero.

## Direct connections and tunnels

A WAN can use configured routes or BGP sessions. A session can use a
physical connection or a tunnel. The peer address family and the route
family are separate settings. WANCONFIG provider BGP sessions exchange
IPv6 unicast routes. An independent IPv4 path can remain eligible when
an IPv6 session loses its routes.

The tunnel model supports 6in4, which transports IPv6 packets within IPv4,
and VXLAN, which transports Ethernet frames over UDP and IPv4. The
`underlay` leaf identifies the connection that forwards the outer packets.
When the underlay has an IPv4 gateway, MWAN installs the tunnel endpoint
route in the underlay's provider table. A BGP peer across the tunnel can
be the tunnel endpoint or a router farther along the path.

Each provider BGP session has local and remote autonomous system numbers.
Sessions can share a number. The import policy matches IPv6 prefixes and
length ranges. The export policy sets the prefixes and attributes for a
session, including communities and path preference values. An export in
`backup` mode lists the connections it backs up. MWAN advertises that
prefix when the local IPv6 path is ready and the listed connections do not
have a ready IPv6 path.

The operational model reports the session state and any kernel route
prefixes that MWAN retains during a negotiated graceful restart. The
restarted session refreshes those routes as it receives new announcements
and removes routes the peer does not announce again. Without negotiated
graceful restart, MWAN removes the session's routes during shutdown.

### Bidirectional Forwarding Detection

Bidirectional Forwarding Detection (BFD) checks the path to a peer. Both
endpoints must run BFD. If the ISP loses Internet access beyond a VXLAN
endpoint, BFD can stay up. A WAN probe can detect that outage when its
target lies beyond the failure.

| WANCONFIG setting | What mwan checks | What happens on failure |
|---|---|---|
| `bfd` on a WAN `bgp-session` | GoBGP monitors the provider peer at the tunnel endpoint or at a router beyond it. | When an established BFD session expires, GoBGP closes the BGP session. The existing withdrawal and restart rules apply to its IPv6 routes. |
| `bfd` on an OVS `port` | OVS monitors the port's peer. The `connection` field identifies a WAN with an active health probe. | Mwan treats that WAN as unhealthy for OpenFlow conditions and forwarding readiness when BFD stops forwarding, even if the WAN probe succeeds. |

For example, `"bfd": {}` enables BFD on a provider session with GoBGP's
defaults. GoBGP can establish or resume BGP before BFD comes up. Only one
BGP session per interface can use BFD. GoBGP and the WAN firewall use UDP
port 3784 for a direct peer and 4784 when `multihop-ttl` exceeds one.

On an OVS port, `"bfd": {"connection": "isp-a"}` adds a check to the
existing probe for `isp-a`. A peer can also signal an upstream failure
with `cpath_down` while the BFD session stays up. A positive BFD result
cannot override a failed WAN probe. Only flows and buckets with health
conditions react to that verdict.

Both settings accept `min-tx-millis`, `min-rx-millis`, and `multiplier`.
The peers negotiate the timing. Provider BGP session changes and combined
OVS port and MTU changes apply at runtime on `SIGHUP`. Removing `bfd` from a
port clears the session that mwan configured. Mwan preserves BFD settings from
other controllers and rejects requests to take them over.

## Translation

Each address family can use native routing, which preserves packet
addresses. IPv4 supports NAPT44 masquerade. IPv4 static mappings take
precedence over NAPT44 masquerade and specify whether the external
address is local to the gateway or routed to it. IPv6 supports masquerade
and NPTv6.

NPTv6 uses an internal prefix and a configured or delegated external
prefix. On the `kernel` dataplane, the BPF translator replaces the address
prefix and adjusts an address word to preserve the transport checksum. On
the `ovs` dataplane, OpenFlow rules perform the same prefix translation and
checksum adjustment. When prefix lengths differ, the translator uses the
longer length and only translates the corresponding portion of the shorter
prefix. An external delegation must have enough space for the required
prefix. A path that requires NPTv6 needs usable translation state before
steering can use it for IPv6.

## Network configuration storage backend

By default, `mwan-daemon` reads the YANG-validated network document from
`/etc/mwan/network.json` using the `file` storage backend. Operators can choose
a backend in `config.toml` under `[network_store]`:

```toml
[network_store]
backend = "sqlite"
path = "/var/lib/mwan/network.db"
```

| Field | Values | Behavior |
| --- | --- | --- |
| `backend` | `"file"` (default), `"sqlite"` | Selects the storage adapter. Omitting `[network_store]` keeps the default `file` backend. |
| `path` | File or SQLite database path | Overrides `--network` when set. Required when `backend = "sqlite"`. |

Both backends run the exact same JSONC canonicalization, `libyang` YANG
validation, semantic decoding, commit, and rollback path. When `backend = "sqlite"`
points to a missing or corrupt database file, `mwan-daemon` fails startup with
an explicit error instead of creating an empty fallback database.

## Read-only RESTCONF and sysrepo surface

`libyang` validates the YANG models and network documents. `sysrepo` provides
the datastore. `rousette` serves read-only RESTCONF JSON requests on the
management interface only.

Setting `[wanconfig] publish = true` enables two startup actions in
`mwan-daemon`:

- Configuration publish: after validating `/etc/mwan/network.json` and before
  programming the dataplane, `mwan-daemon` replaces its owned subtrees in one
  transaction using the typed in-memory configuration. Editing the file on disk
  without restarting or reloading the daemon does not change the served tree.
- Operational provider registration: `mwan-daemon` registers callbacks for its
  owned operational subtrees and reads live snapshots maintained by its modules.
  Callbacks finish within a bounded timeout without taking reconcile locks or
  probing interfaces on demand.

`mwan-daemon` registers a read-only change subscription for the modules it
publishes so one operational read returns both configuration and live state.
If the datastore is unreachable or rejects a publish, `mwan-daemon` logs the
error and continues running without blocking startup.

Operational state nodes exposed by the steering module:

| Subtree or leaf | Source in `mwan-daemon` |
| --- | --- |
| Delegated prefix | Prefix tracking state under each member interface's `ipv6` container; omitted when a member does not have a delegation. |
| Health and probe results | Health service snapshot with verdict, per-family last result, consecutive failures, and last transition time. |
| Active tier and carrier | Routing module's last reconciled decision. |
| Translation realization | Local steering augmentation on each NAT instance indicating whether the last reconcile found its rules in the kernel. |
| BGP session state | Short-lived cache refreshed outside the callback; reports an explicit stale marker when session state cannot refresh. |
| Intended firewall ruleset | Text rendering of the last reconciled desired firewall ruleset. |

## Operational notifications

The `health-transition` notification identifies the interface and gives
the old and new combined health verdicts after the configured thresholds
confirm a change. The `tier-change` notification gives the old and new
published active tier. The notifier uses a bounded queue with a five-second
send timeout and drops notifications when the queue is full so reconcile passes
do not block.
