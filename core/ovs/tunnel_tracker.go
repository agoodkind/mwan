package ovs

import (
	"maps"
	"net/netip"
)

// NeighborEvent represents one kernel neighbor state change relevant to OVS
// tunnel underlay MAC resolution.
type NeighborEvent struct {
	IP    netip.Addr
	MAC   string
	Valid bool
}

// IsTunnelPortType reports whether an OVS interface type uses tunnel underlay
// neighbor resolution.
//
// Example:
//
//	Input:  "vxlan"
//	Output: true
func IsTunnelPortType(portType string) bool {
	return portType == "vxlan" ||
		portType == "geneve" ||
		portType == "gre" ||
		portType == "ip6gre"
}

// FilterTunnelNeighborEntries returns entries restricted to targets unless
// watchAll is true.
//
// Example:
//
//	Input:  entries map, target set containing 198.51.100.1, watchAll false
//	Output: filtered map containing only 198.51.100.1
func FilterTunnelNeighborEntries(
	entries map[netip.Addr]string,
	targets map[netip.Addr]struct{},
	watchAll bool,
) map[netip.Addr]string {
	if watchAll {
		return maps.Clone(entries)
	}

	filtered := make(map[netip.Addr]string, len(targets))

	for ip, mac := range entries {
		if _, ok := targets[ip]; ok {
			filtered[ip] = mac
		}
	}

	return filtered
}

// TunnelNeighborsLearned reports whether curr contains a new or changed
// neighbor MAC relative to prev.
//
// Example:
//
//	Input:  prev empty, curr {198.51.100.1: "02:00:00:00:00:01"}
//	Output: true
func TunnelNeighborsLearned(
	prev map[netip.Addr]string,
	curr map[netip.Addr]string,
) bool {
	for ip, mac := range curr {
		prevMAC, known := prev[ip]
		if !known || prevMAC != mac {
			return true
		}
	}

	return false
}
