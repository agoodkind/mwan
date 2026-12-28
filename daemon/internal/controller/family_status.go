package controller

import (
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func (c *Controller) evaluateAndPublishReadiness(
	snapshot wanstate.Snapshot,
	routingChanged bool,
	routingFailure error,
	failed forwarding.State,
) (forwarding.State, forwarding.State) {
	if c.cfg.Dataplane == nil {
		return forwarding.State{IPv4: false, IPv6: false},
			forwarding.State{IPv4: false, IPv6: false}
	}

	handles := make([]dataplane.ModuleHandle, len(c.modules))
	for i, mod := range c.modules {
		handles[i] = mod
	}

	internal := c.internalForwardingReadiness(forwarding.State{
		IPv4: true,
		IPv6: true,
	})
	result := c.cfg.Dataplane.EvaluateReadiness(dataplane.ReadinessInput{
		Connections:    c.cfg.Connections,
		Snapshot:       snapshot,
		RoutingChanged: routingChanged,
		RoutingFailure: routingFailure,
		InternalReady:  internal,
		ModuleFailed:   failed,
		Modules:        handles,
	})

	var starting forwarding.State

	for _, provider := range result.Providers {
		if provider.HasIPv4 {
			c.cfg.LiveState.SetFamilyReadiness(
				provider.ConnectionID,
				familyNameIPv4,
				readinessVerdict(provider.IPv4.Ready),
				provider.IPv4.Verdict,
			)
			if provider.IPv4.Verdict.State == wanstate.PathStarting {
				starting.IPv4 = true
			}
		}

		if provider.HasIPv6 {
			c.cfg.LiveState.SetFamilyReadiness(
				provider.ConnectionID,
				familyNameIPv6,
				readinessVerdict(provider.IPv6.Ready),
				provider.IPv6.Verdict,
			)
			if provider.IPv6.Verdict.State == wanstate.PathStarting {
				starting.IPv6 = true
			}
		}
	}

	for _, internalConn := range result.Internals {
		if internalConn.HasIPv4 {
			c.cfg.LiveState.SetReadiness(
				internalConn.ConnectionID,
				familyNameIPv4,
				readinessVerdict(internalConn.IPv4Ready),
			)
		}

		if internalConn.HasIPv6 {
			c.cfg.LiveState.SetReadiness(
				internalConn.ConnectionID,
				familyNameIPv6,
				readinessVerdict(internalConn.IPv6Ready),
			)
		}
	}

	return result.Aggregate, starting
}

func readinessVerdict(ready bool) string {
	if ready {
		return "ready"
	}

	return "not-ready"
}
