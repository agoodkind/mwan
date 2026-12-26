// Package netif provides Linux networking operations for the interface manager.
//
// The package reconciles addresses, routes, and policy rules. It also monitors
// kernel events and provides DHCPv4, Router Solicitation, sysctl, and ICMPv6
// operations.
//
// The systemd unit needs CAP_NET_ADMIN for address, route, and policy-rule
// changes. It needs CAP_NET_RAW for ICMPv6 probes and Neighbor Discovery.
// Sysctl writes require access to the relevant /proc/sys paths or disabled
// kernel-tunable protection.
//
// Example:
//
//	During interface bring-up on enwan0, netif brings the link up via netlink,
//	waits for the IPv6 link-local address to clear DAD, and installs the
//	configured static routes and policy rules.
package netif
