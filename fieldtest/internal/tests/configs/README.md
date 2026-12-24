# Load-host setup for `bf2-clean-restart`

This reference documents the load-host (`xr11`) namespaces, MAC addresses, IP addresses, routes, and BIRD settings required to match [clean_restart_network.json](clean_restart_network.json).

## Namespaces and interfaces

`xr11` isolates the two test ports into separate network namespaces so packets traverse the BlueField-2 card rather than Linux loopback routing.

Load-host interfaces:

| Namespace | Interface | Connected gateway port | Required MAC address | MTU |
| --- | --- | --- | --- | --- |
| `probe` | `nic0` | BlueField-2 `p1` | `00:00:5e:00:53:01` | `1500` or `1600` (set per run) |
| `isp` | `nic1` | BlueField-2 `p0` | Hardware MAC (resolved via ARP and NDP) | `1500` or `1600` (set per run) |
| Root | `ens1f1` | BlueField-2 `oob_net0` | Hardware MAC | `1500` |

OpenFlow return rules (`shared-return-est`, `shared-return-rel`, and `prefix-return`) rewrite the destination Ethernet address to `00:00:5e:00:53:01`. Set that exact MAC address on `nic0` in namespace `probe`.

## Addresses and routes

Assign the peer addresses and loopback endpoints inside each namespace before running `mwan-fieldtest`.

Namespace addresses and routes:

| Namespace | Interface | Addresses | Routes |
| --- | --- | --- | --- |
| `probe` | `nic0` | `10.0.0.2/24`, `fd00:10::2/64` | Default routes `0.0.0.0/0` via `10.0.0.1` and `::/0` via `fd00:10::1` learned from BIRD |
| `isp` | `nic1` | `203.0.113.1/24`, `2001:db8:10::ffff/64` | Static route `2001:db8:10::/48` via `2001:db8:10::1` |
| `isp` | `lo` | `198.51.100.2/32`, `2001:db8:20::2/128` | Local delivery for test destinations and health pings |

`enp3s0f0s12` on the gateway uses `203.0.113.1` as its IPv4 gateway and `2001:db8:10::ffff` as its IPv6 gateway so `${ipv4-next-hop-mac:isp}` and `${ipv6-next-hop-mac:isp}` resolve to `nic1`.

## BIRD iBGP configuration in namespace `probe`

Run BIRD inside namespace `probe` with internal BGP (iBGP) sessions to `10.0.0.1` and `fd00:10::1` on the gateway's `enp3s0f1s0` interface.

1. Enable BGP Graceful Restart (RFC 4724) on both the IPv4 and IPv6 BGP protocols so BIRD retains `0.0.0.0/0` and `::/0` in namespace `probe` while `mwan-daemon` restarts.
2. Export received BGP default routes to the Linux kernel routing table inside namespace `probe` with `graceful restart aware` enabled on the kernel protocol.
3. Do not configure static fallback default routes in namespace `probe` so `WatchRoute` detects any unexpected route withdrawal during the restart.
