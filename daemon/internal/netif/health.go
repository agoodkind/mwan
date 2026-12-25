package netif

const (
	// HealthStateHealthy is the state recorded for a WAN that passed probes.
	HealthStateHealthy = "healthy"
	// HealthStateUnhealthy is the state recorded for a WAN that failed probes.
	HealthStateUnhealthy = "unhealthy"
	// HealthStateUnknown is the fallback when no state is recorded for a WAN.
	HealthStateUnknown = "unknown"
)

// HealthStates maps WAN connection IDs to health verdict strings.
type HealthStates map[string]string

// State looks up the recorded health verdict for wanName in a HealthStates map.
//
// When wanName is absent from the map, State returns HealthStateUnknown
// without mutating the receiver.
//
// Example:
//
//	Input:  lookup "wan-backup" absent from HealthStates
//	Output: "unknown" returned without mutating HealthStates.
func (s HealthStates) State(wanName string) string {
	state, ok := s[wanName]
	if !ok {
		return HealthStateUnknown
	}

	return state
}

// HealthIsHealthy reports whether a health state string allows routing
// traffic over a WAN interface.
//
// Both HealthStateHealthy and HealthStateUnknown return true so unprobed
// interfaces are not prematurely drained; only HealthStateUnhealthy returns
// false.
//
// Example:
//
//	Input:  health verdict "unhealthy" for enwan0
//	Output: false so wanroutes drains flows away from enwan0.
func HealthIsHealthy(state string) bool {
	return state != HealthStateUnhealthy
}
