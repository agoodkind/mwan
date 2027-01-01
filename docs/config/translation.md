# Typed address translation

Each address family on each provider interface declares a typed translation
mode in `/etc/mwan/network.json`. The [WANCONFIG model](model.md) defines the
schema for these translation containers.

## Per-family translation modes

Each provider declares an independent translation mode for IPv4 and IPv6. The
loader rejects a provider family that omits its `translation` container or uses
an unsupported mode.

Supported translation modes:

| Family | Mode | Behavior |
| --- | --- | --- |
| IPv4 | `native` | Forwards IPv4 packets without rewriting source or destination addresses. |
| IPv4 | `napt44` | Translates internal IPv4 source addresses to the outgoing interface address using masquerade and optional static mappings. |
| IPv6 | `native` | Forwards IPv6 packets without rewriting source or destination addresses. |
| IPv6 | `masquerade` | Translates internal IPv6 source addresses to the outgoing interface address. |
| IPv6 | `nptv6` | Applies stateless RFC 6296 prefix translation between an internal IPv6 prefix and an external IPv6 prefix. |

On the OVS dataplane, OpenFlow flow rules also support a typed `nat64` action for `/96` prefixes such as `64:ff9b::/96`. Operators select one of three modes: `siit` for stateless RFC 7915 and RFC 7757 mapping, `pool` for dynamic per-client IPv4 allocation feeding IPv4 `ct(nat)`, or `bib` for stateful RFC 6146 5-tuple bindings.

IPv4 static one-to-one mappings appear inside a provider's `napt44`
configuration rather than as a separate mode. A matching static mapping takes
precedence over masquerade because the firewall compiler places static SNAT
rules before masquerade rules. The loader rejects static mappings on `native`
IPv4 interfaces and rejects IPv4 static mappings on IPv6 interfaces.

A provider using `native` mode routes that address family without translation
and does not raise missing-delegation alerts. Only a provider using `nptv6`
with `external-source` set to `delegated` requires a DHCPv6 prefix delegation.

## Physical and tunnel interfaces

The same translation modes apply to physical interfaces and tunnel interfaces.
An IPv6 prefix routed to the gateway can use `native` mode whether static
routes or BGP sessions install the route. BGP exchanges route announcements
between routers and does not allocate a prefix through DHCPv6.

## RFC 6296 prefix translation

The `nptv6` mode implements stateless RFC 6296 prefix translation. Each prefix
pair requires canonical IPv6 global unicast prefixes with length `/64` or
shorter. The `external-source` field specifies either `configured` with an
explicit `external-prefix` or `delegated` with a live DHCPv6 prefix delegation.

When the internal and external prefix lengths differ, the translator extends
the shorter prefix with zeroes to match the longer prefix length, then extends
both to `/64`. It computes the one's-complement checksum difference, replaces
the prefix, and applies the adjustment to the RFC 6296 correction word so
transport pseudo-header checksums stay valid:

- For prefixes of `/48` or shorter, the translator adjusts bits 48 through 63.
- For prefixes longer than `/48`, the translator inspects the four 16-bit
  interface identifier words in order and adjusts the first word that does not
  equal `0xffff`.

Because translation is stateless, an inbound packet reverses the address
mapping without a prior outbound packet or connection-tracking entry. The
validator rejects non-canonical prefixes, prefixes longer than `/64`,
addresses that use the RFC 6296 excluded zero interface identifier, and
addresses that lack a usable correction word.

Internal clients can communicate through their external IPv6 addresses. The
translator maps the internal source address to its external address and maps
the external destination address to the peer's internal address before
forwarding the packet internally. Configured `address-mapping` entries and
local WAN interface addresses register as source and destination exceptions up
to 16 entries per direction.

## Interface-scoped source translation

Source translation rules match the outgoing interface and internal source
address rather than a firewall mark. Matching on the outgoing interface lets
translation succeed even when failover steering forwards a packet with an
older mark through a fallback provider.

## Translation readiness and steering

The `npt` module verifies installed IPv4 firewall rules, IPv6 nftables rules,
and BPF translator attachments on every reconciliation pass and publishes
per-family readiness to `wanstate.Store`. Steering reads that readiness state
and excludes any provider family when its required translation does not verify.

- A provider using `native` IPv6 reports ready only after the daemon verifies
  that stale translation rules and BPF attachments do not remain on that
  interface.
- A provider using delegated `nptv6` reports not ready when its DHCPv6
  delegation does not exist, and the daemon raises an alert until the
  delegation returns.
- A provider using `napt44` or `masquerade` translates outbound traffic only
  unless explicit static mappings configure inbound delivery.
