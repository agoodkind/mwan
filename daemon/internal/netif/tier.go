package netif

// TierMember is one steering member's tier membership: the name the health
// state file records a verdict under, and the tier the inventory puts it in.
type TierMember struct {
	Name string
	Tier uint8
}

// ActiveTier selects the lowest-numbered steering tier with at least one
// usable WAN member during routing and flow-steering reconciliation.
//
// Unknown verdicts count as usable so providers serve traffic before the
// health module writes its first verdict. Returns (tier, true) when a usable
// member exists, or (0, false) when every member is unhealthy.
//
// Example:
//
//	Input:  tier 1 enatt0 unhealthy and tier 2 enatt1 healthy
//	Output: tier 2 and ok=true so new flows fail over to enatt1.
func ActiveTier(members []TierMember, health HealthStates) (uint8, bool) {
	active := uint8(0)
	found := false

	for _, member := range members {
		if !HealthIsHealthy(health.State(member.Name)) {
			continue
		}

		if !found || member.Tier < active {
			active = member.Tier
			found = true
		}
	}

	return active, found
}
