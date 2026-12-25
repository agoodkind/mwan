# Gateway firewall ownership

The gateway daemon installs and maintains firewall rules from the configured
network document and local firewall settings.

## Current behavior

The firewall module installs filtering, IPv4 address translation, packet
marking, and destination-set definitions. The NPT module creates IPv6 NAT
chains, installs edge-address exceptions, and translates IPv6 prefixes. The
steering module maintains its own table.

`mwan-link-setup.service` runs before `systemd-udev-trigger.service` and
`systemd-networkd.service`. `mwan-daemon.service` runs after
`mwan-link-setup.service` and `local-fs.target`, and before
`systemd-networkd.service`. The daemon installs and inspects protective rules
before writing network configuration, and reports readiness after that
inspection and the required network-file writes. Working ISP links are not
required for readiness.

## Rule ownership

Each table has one rule writer within the gateway daemon:

| Component | Responsibility |
| --- | --- |
| The firewall module | It maintains `table inet mwan_filter` for input and forwarding policy, `table ip mwan_nat` for IPv4 address translation, and `table inet mwan_mangle` for packet marking and destination-set definitions. |
| The translation module | It maintains IPv6 edge-address exceptions and the existing kernel prefix translator. |
| The steering module | It assigns providers to connections and excludes paths that cannot serve an address family. |

Each component creates the tables and chains it needs. It replaces only its
own rules. The modules share typed translation configuration without combining
their tables.

The firewall module reconciles named destination sets and their configured
elements directly from `network.json`. The daemon creates missing sets and
reconciles their elements during each pass. Set definitions support address
ranges and automatic merging of overlapping ranges.

## Startup and failure behavior

The daemon installs protective rules before it writes or reloads network
configuration. These rules allow management access, loopback, established
connections, address acquisition, and internal routing messages. Unmatched
input and forwarded traffic are dropped. The existing outbound policy is
preserved.

The protective rules depend only on validated local configuration. They must
not wait for an interface to appear, a DHCP lease, a routing session, a
tunnel, or the management datastore.

The daemon first validates the configuration needed for those rules. It
then installs them and validates the remaining configuration before applying
the full policy. If that remaining configuration is invalid, startup fails
with the protective rules still installed. Invalid JSON or invalid management
settings cannot supply trustworthy protective rules; that case leaves the
existing kernel rules unchanged and reports the configuration error.

Service readiness requires successful application and inspection of the
protective rules and completion of the required link-file writes. It does
not require working ISP connections. `mwan-link-setup.service` runs before
`systemd-udev-trigger.service` and `systemd-networkd.service`.
`mwan-daemon.service` runs after `mwan-link-setup.service` and
`local-fs.target`, and before `systemd-networkd.service`.

Kernel modules required by the firewall load before the daemon. The daemon
retains its existing restriction against loading kernel modules itself.

Stopping the daemon preserves its installed rules. If the binary cannot run,
it cannot install protective rules.

## Rule updates and repair

Each rule writer applies a complete update to its chains in one kernel
transaction. Ordinary reconciliation creates missing structures without
deleting existing tables or clearing entire tables.

A change to a chain's hook, priority, or type requires an explicit migration.
An existing, tested atomic migration may replace that owned chain. Otherwise
the update fails without partially changing the rules and reports the
incompatible chain and required action.

Deleting an owned table or chain requests reconciliation. The daemon recreates
the missing structures, destination sets, and rules without restarting.
Deleting an individual rule is repaired by periodic reconciliation. Rule
replacement and destination-set updates must not trigger a continuous
reconciliation loop.

Drift detection watches the authoritative daemon configuration. Reconciliation
replaces temporary manual rule changes. A configured firewall change persists
after deployment of the updated network configuration.

## Packet behavior

The cutover preserves the existing providers' filtering, inbound access,
translation, and connection affinity. Static IPv4 mappings retain precedence
over masquerade. Native routing preserves addresses. IPv6 edge exceptions,
including the published edge address, retain their existing behavior.

The existing translation policy also governs physical and logical interfaces.
The [translation specification](translation.md) defines that policy and its
packet requirements. Firewall ownership preserves the translator's kernel
attachments and packet metadata, including internal clients communicating
through their external IPv6 addresses.

Steering continues to consume the shared result for each connection and
address family. The firewall does not create a second health decision.

## BGP and tunnel firewall permits

The [shared routing model](model.md) defines direct BGP sessions and
tunnel links. BGP exchanges route announcements between routers. A tunnel
encapsulates packets between endpoints.

The firewall accepts typed `TransportPermit` entries for permitted local
protocol traffic and `ForwardingPath` entries for forwarded traffic between
internal and external links. A connection's identity does not depend on its
ISP name or autonomous system number. Rules match configured interfaces,
address families, source and destination prefixes, protocols, and ports.

Local protocol permits restrict BGP traffic to the configured interface and
peer. Tunnel permits restrict outer packets to the configured physical
interface, endpoints, and protocol, such as UDP for VXLAN or protocol 41 for
6in4. Forwarded IPv6 traffic through a tunnel uses its own `ForwardingPath`
entry. The address family of the outer packet does not control the address
family of the enclosed packet.

The daemon installs protocol permits before a session or tunnel becomes ready.
Shared routing and steering state control traffic eligibility. Losing an IPv6
path leaves working IPv4 forwarding available.
