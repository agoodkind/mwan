package wanstate

// Neighbor tracking compares observed kernel neighbor tables and routes so
// subscribers wake immediately when a link comes up, a default route changes,
// or an upstream gateway hardware address resolves, changes, or fails.
//
// Example:
//
//	neighbor 192.0.2.1 transitions from absent to 00:00:5e:00:53:01 -> wakes OVS

import (
	"maps"
	"slices"

	"goodkind.io/mwan/core/netstate"
)

const failedNeighborMarker = "failed"

func appendOrReplaceNeighbor(
	neighbors []netstate.CurrentNeighbor,
	value netstate.CurrentNeighbor,
) []netstate.CurrentNeighbor {
	for index := range neighbors {
		if neighbors[index].IP == value.IP {
			neighbors[index] = value

			return neighbors
		}
	}

	return append(neighbors, value)
}

func removeNeighbor(
	neighbors []netstate.CurrentNeighbor,
	address string,
) []netstate.CurrentNeighbor {
	return slices.DeleteFunc(
		neighbors,
		func(entry netstate.CurrentNeighbor) bool { return entry.IP == address },
	)
}

func connectionObservationChanged(previous ConnectionState, current ConnectionState) bool {
	if previous.LinkState != current.LinkState ||
		previous.ActualName != current.ActualName ||
		previous.IfIndex != current.IfIndex {
		return true
	}

	if !sameRouteSlice(previous.IPv4.Routes, current.IPv4.Routes) ||
		!sameRouteSlice(previous.IPv6.Routes, current.IPv6.Routes) {
		return true
	}

	if !sameResolvedNeighbors(previous.IPv4.Neighbors, current.IPv4.Neighbors) ||
		!sameResolvedNeighbors(previous.IPv6.Neighbors, current.IPv6.Neighbors) {
		return true
	}

	return false
}

func sameRouteSlice(left []netstate.CurrentRoute, right []netstate.CurrentRoute) bool {
	if len(left) != len(right) {
		return false
	}

	for _, route := range left {
		if !slices.ContainsFunc(
			right,
			func(candidate netstate.CurrentRoute) bool { return sameRoute(candidate, route) },
		) {
			return false
		}
	}

	return true
}

func sameResolvedNeighbors(left []netstate.CurrentNeighbor, right []netstate.CurrentNeighbor) bool {
	return maps.Equal(resolvedNeighborMap(left), resolvedNeighborMap(right))
}

func resolvedNeighborMap(neighbors []netstate.CurrentNeighbor) map[string]string {
	resolved := make(map[string]string, len(neighbors))
	for _, entry := range neighbors {
		if entry.HardwareAddr != "" && netstate.IsResolvedNeighborState(entry.State) {
			resolved[entry.IP] = entry.HardwareAddr

			continue
		}

		if entry.State&netstate.NUDFailed != 0 {
			resolved[entry.IP] = failedNeighborMarker
		}
	}

	return resolved
}
