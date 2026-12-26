package packettrap

// Firewall derivation generates nftables host transport permits for every
// active packet trap interface directly from the declarative Trap list so the
// host firewall does not drop trapped ICMPv6 packets.
//
// Example:
//
//	Trap on pc-trap48-e / pc-trap48-i emits two IPv6 icmpv6 TransportPermits
//	and registers both interfaces in KnownInterfaces.

import (
	"net/netip"
	"slices"

	"goodkind.io/mwan/daemon/firewall"
)

const (
	firewallProtocolICMPv6 = "icmpv6"
	trapPortsPerConnection = 2
)

// FirewallPermits returns the nftables TransportPermit entries required for
// the active packet traps.
//
// Example:
//
//	Input:  one active ICMPv6 error trap on pc-trap48-e and pc-trap48-i
//	Output: two IPv6 icmpv6 permits, one per trap interface
func FirewallPermits(traps []Trap) []firewall.TransportPermit {
	if len(traps) == 0 {
		return nil
	}

	ifaces := TrapInterfaces(traps)
	permits := make([]firewall.TransportPermit, 0, len(ifaces))

	for _, iface := range ifaces {
		permits = append(
			permits,
			firewall.TransportPermit{
				InputInterface:  iface,
				Family:          firewall.IPv6,
				Source:          netip.Prefix{},
				Destination:     netip.Prefix{},
				Protocol:        firewallProtocolICMPv6,
				SourcePort:      0,
				DestinationPort: 0,
			},
		)
	}

	return permits
}

// TrapInterfaces returns the sorted unique Linux interface names used by
// traps.
//
// Example:
//
//	Input:  trap with pc-trap48-e and pc-trap48-i
//	Output: ["pc-trap48-e", "pc-trap48-i"]
func TrapInterfaces(traps []Trap) []string {
	if len(traps) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(traps)*trapPortsPerConnection)

	ifaces := make([]string, 0, len(traps)*trapPortsPerConnection)
	for _, trap := range traps {
		for _, name := range []string{trap.Handler.EgressPort, trap.Handler.IngressPort} {
			if name == "" {
				continue
			}

			if _, exists := seen[name]; exists {
				continue
			}

			seen[name] = struct{}{}
			ifaces = append(ifaces, name)
		}
	}

	slices.Sort(ifaces)

	return ifaces
}

// ApplyBaselinePermits adds active packet trap interfaces and ICMPv6 permits
// to a host firewall BaselineConfig without duplicating existing entries.
//
// Example:
//
//	Called by networkjson and firewall module when OVS packet traps are active.
func ApplyBaselinePermits(baseline *firewall.BaselineConfig, traps []Trap) {
	if baseline == nil || len(traps) == 0 {
		return
	}

	for _, iface := range TrapInterfaces(traps) {
		if !slices.Contains(baseline.KnownInterfaces, iface) {
			baseline.KnownInterfaces = append(baseline.KnownInterfaces, iface)
		}
	}

	for _, permit := range FirewallPermits(traps) {
		if !slices.Contains(baseline.LocalPermits, permit) {
			baseline.LocalPermits = append(baseline.LocalPermits, permit)
		}
	}
}

// ApplyConfigPermits adds active packet trap interfaces and ICMPv6 permits to
// a firewall.Config (and its HostBaseline when present).
//
// Example:
//
//	Called by firewall.Module before compiling the active nftables ruleset.
func ApplyConfigPermits(cfg *firewall.Config, traps []Trap) {
	if cfg == nil || len(traps) == 0 {
		return
	}

	if cfg.HostBaseline != nil {
		ApplyBaselinePermits(cfg.HostBaseline, traps)
	}

	for _, iface := range TrapInterfaces(traps) {
		if !slices.Contains(cfg.KnownInterfaces, iface) {
			cfg.KnownInterfaces = append(cfg.KnownInterfaces, iface)
		}
	}

	for _, permit := range FirewallPermits(traps) {
		if !slices.Contains(cfg.LocalPermits, permit) {
			cfg.LocalPermits = append(cfg.LocalPermits, permit)
		}
	}
}
