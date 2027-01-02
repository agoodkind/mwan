// Package forwarding defines in-memory IPv4 and IPv6 forwarding status values
// shared between the controller and BGP speaker inside one daemon process.
package forwarding

// Status classifies whether one address family can currently forward
// downstream traffic through the gateway dataplane.
type Status string

const (
	// StatusUnknown marks an address family before startup checks or initial
	// dataplane application produce a definitive forwarding result.
	StatusUnknown Status = "unknown"
	// StatusUp marks an address family that has passed dataplane, firewall,
	// internal link, and health checks for forwarding traffic.
	StatusUp Status = "up"
	// StatusDown marks an address family that cannot currently forward traffic
	// because a required path, firewall, link, or health check failed.
	StatusDown Status = "down"
)

// State summarizes per-family forwarding availability as booleans for callers
// that only distinguish forwarding-ready families from unavailable or
// undetermined ones.
type State struct {
	IPv4 bool
	IPv6 bool
}

// FamilyStatus pairs the current IPv4 and IPv6 forwarding status values
// reported by a controller reconciliation pass.
type FamilyStatus struct {
	IPv4 Status
	IPv6 Status
}

// State projects per-family forwarding readiness to booleans for the BGP
// speaker and API status handlers inside the daemon process.
//
// Each family maps to true only when its status equals StatusUp; StatusDown,
// StatusUnknown, and any unrecognized string map to false. Calling State has
// no side effects and does not mutate the receiver.
//
// Example:
//
//	Input:  IPv4 StatusUp and IPv6 StatusDown on gateway reconcile
//	Output: State with IPv4 true and IPv6 false for BGP announcements.
func (s FamilyStatus) State() State {
	return State{
		IPv4: s.IPv4 == StatusUp,
		IPv6: s.IPv6 == StatusUp,
	}
}
