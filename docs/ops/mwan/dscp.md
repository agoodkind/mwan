> Read the [repository context](../../README.md) before using copied commands or historical plans.

# Pinning a device or app to one WAN via DSCP

Status: the mwan half ships as the per-provider forced DSCP value, with AT&T on
CS1. The internal router tagging half is not deployed. Captured 2026-06-15.

## Why this exists

Hulu shows a "location changed" notification when its flows load-balance across
WANs, because each WAN egresses a different ISP IP (AT&T `104.57.226.x`, Webpass
`136.25.91.x`, Monkeybrains `158.247.70.x`) and Hulu reads the account as hopping
networks. The first fix was destination-IP pinning via the `att_pinned_v4/v6`
nftables sets. A live capture on 2026-06-15
showed that approach loses to Hulu's CDN: Hulu sprays video segments across
Akamai, Fastly, and CloudFront `/24`s (and v6 `/64`s) faster than the 6h refresh
can track, so new rotated IPs keep leaking to the load-balanced WAN.

DSCP lets the internal router classify traffic using device and DNS information. The
gateway uses that value to select a provider after routing.

## What mwan can and cannot see (verified live)

Checked against `/proc/net/nf_conntrack` and `conntrack -L` on the gateway:

- IPv4: the gateway sees `src=10.250.250.2` for every LAN flow. The internal router source-NATs all
  IPv4 LAN clients to its `10.250.250.2` edge before handing traffic to mwan
  (consistent with the masquerade rule matching only `ip saddr 10.250.250.0/29`).
  So the gateway cannot tell IPv4 devices apart by source, and an IPv4 source pin
  would pin all LAN v4 traffic.
- IPv6: the gateway sees the real client `/128` (e.g. `3d06:bad:b01:2:9121:f8:be06:8f4a`)
  because the internal `3d06:bad:b01::/60` is routed end to end with no NAT. A v6
  source pin at the gateway works, though SLAAC privacy addresses rotate, so pin a
  device `/64` (its own VLAN) rather than a single `/128`.

This split is why internal-router tagging is required for v4: the internal router is the only
node that sees the real `10.250.2.x` client.

## How to set DSCP on the internal router

Configure a pre-NAT normalization or packet-marking rule on the internal router
that matches the real IPv4 or IPv6 client source and sets the DSCP field to
`cs1` before outbound NAT runs. The router must preserve those DSCP bits when
it applies outbound NAT.

## Design

Chosen codepoint: CS1 (DSCP 8, ToS byte `0x20`), a scavenger-class value nothing
else here uses. nft accepts `ip dscp cs1`.

### Internal router half (set DSCP)

One rule per family (or one rule with an alias holding both addresses): match
the streaming device source and set TOS/DSCP to `cs1`. Config shape of the
marking rule:

```
interface = lan
proto     = any
src       = <streaming-device-ip-or-alias>
dst       = any
set-tos   = cs1
descr     = Tag streaming device for AT&T pin
```

### MWAN half (forced DSCP)

The AT&T provider's `forced-dscp` value in the typed network configuration is
8. The gateway daemon installs IPv4 and IPv6 marking rules in the internal
interface's `inet mangle` prerouting chain. New CS1-tagged connections receive
AT&T's firewall mark before load balancing. Connection tracking stores that
mark for later packets. The daemon maintains the rules, including after a
missing table or chain is recreated.

Do not edit the retired gateway nftables template or add a durable rule with
`nft`. Change the provider's `forced-dscp` configuration and deploy it to
change this policy. No other provider may use the same DSCP value.

## Test internal router tagging

This procedure verifies that internal router CS1 tagging causes MWAN to assign
`mark=1` to new connections.

1. Identify the streaming device LAN addresses. On the gateway during playback,
   the device's IPv6 address appears as the conntrack source for Hulu flows (for
   example `3d06:bad:b01:2:9121:f8:be06:8f4a`); its IPv4 address is its DHCP
   lease on the internal router.
2. On the internal router, create an optional host alias named `streaming_device`
   containing the device IPv4 and IPv6 addresses.
3. On the internal router, add a pre-NAT packet-marking rule on the device LAN
   matching source `streaming_device` (any protocol, any destination) and
   setting TOS / DSCP to `cs1`. Apply changes.
4. Inspect the installed MWAN policy without changing kernel state:
   ```bash
   mwan debug inspect-firewall /etc/mwan/network.json /usr/local/share/wanconfig/yang
   ```
5. Restart Hulu on the device to create new connections. Check `conntrack -L`
   on the gateway for `mark=1` across the changing CDN destinations. Confirm that
   untagged traffic still load-balances.

Keep the successful marking rule in the router configuration.

## Verification

- Confirm `conntrack -L` on the gateway shows `mark=1` for Hulu flows. Untagged
  traffic should still use the normal provider selection.
- Confirm the device egresses AT&T: its public IP as seen by an IP-echo service
  while streaming should be in the AT&T `104.57.226.x` range.
- Confirm no collateral: only the tagged device should change WAN; other LAN
  traffic still load-balances.

## Caveats

- Verify nothing else re-normalizes ToS to 0 between the internal router and mwan (a quick
  live capture settles this).
- Pick a codepoint not otherwise in use. CS1 (`0x20`) is the assumed free value
  here; confirm no Traffic Shaper or other consumer keys on it.
- This pins the whole device, which is the intended "blunt" behavior. For
  app-only granularity on a shared device, the internal router would still need a per-app
  classifier, which inherits the same shared-CDN problem.
