package controller

import (
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func (state probeState) permitsForwarding() bool {
	return state == probeNotConfigured || state == probePassed
}

func memberProbeStates(health wanstate.MemberHealth, known bool) (ipv4, ipv6 probeState) {
	return familyProbeState(known, health.Verdict, health.V4, health.V4Verdict),
		familyProbeState(known, health.Verdict, health.V6, health.V6Verdict)
}

func memberForwardingReadiness(
	routing wanstate.MemberRouting,
	health wanstate.MemberHealth,
	known bool,
) forwarding.State {
	ipv4, ipv6 := memberProbeStates(health, known)

	return forwarding.State{
		IPv4: routing.V4Ready && ipv4.permitsForwarding(),
		IPv6: routing.V6Ready && ipv6.permitsForwarding(),
	}
}

type familyEvaluation struct {
	name          string
	enabled       bool
	forwarding    bool
	firewall      string
	routing       []wanstate.DependencyResult
	probe         probeState
	internalReady bool
	moduleFailed  bool
}

func (family familyEvaluation) ready(dataplane wanstate.DependencyResult) bool {
	return family.forwarding && dataplane.State == wanstate.DependencyMet &&
		family.internalReady &&
		!family.moduleFailed &&
		family.firewall == firewallReady &&
		family.enabled
}

func (family familyEvaluation) dependencies(
	dataplane wanstate.DependencyResult,
) []wanstate.DependencyResult {
	results := []wanstate.DependencyResult{enabledResult(family.enabled), dataplane}
	results = append(results, family.routing...)

	return append(
		results,
		probeResult(family.probe),
		firewallResult(family.firewall),
		flagResult(pathDependencyInternalLink, pathReasonInternalLink, family.internalReady),
		flagResult(pathDependencyReconcile, pathReasonReconcileFailed, !family.moduleFailed),
	)
}

func (c *Controller) publishFamilyReadiness(
	snapshot wanstate.Snapshot,
	evaluation routingEvaluation,
	failed forwarding.State,
	apply *dataplane.OpenFlowApply,
) forwarding.State {
	var aggregate forwarding.State

	internal := c.internalForwardingReadiness(forwarding.State{
		IPv4: true,
		IPv6: true,
	})

	for _, connection := range c.cfg.Connections {
		if connection.Roles&interfaceintent.RoleProvider == 0 {
			continue
		}

		member := c.publishProviderReadiness(
			connection,
			snapshot,
			evaluation,
			apply,
			internal,
			failed,
		)
		aggregate.IPv4 = aggregate.IPv4 || member.IPv4
		aggregate.IPv6 = aggregate.IPv6 || member.IPv6
	}

	ready := aggregate
	if apply == nil {
		ready = forwardingReadiness(snapshot)
		if evaluation.state != routingPublished {
			ready = forwarding.State{IPv4: false, IPv6: false}
		}
	}

	for _, connection := range c.cfg.Connections {
		if connection.Roles&interfaceintent.RoleProvider != 0 ||
			connection.Roles&interfaceintent.RoleInternal == 0 || connection.Owner != interfaceintent.OwnerMWAN {
			continue
		}

		connID := connection.ID.String()
		state := snapshot.Connections[connID]
		if connection.IPv4 != nil {
			available := ready.IPv4 && internal.IPv4 && !failed.IPv4 &&
				state.IPv4.Firewall == firewallReady &&
				forwardingFamilyEnabled(connection, connection.IPv4.Family)
			c.cfg.LiveState.SetReadiness(connID, familyNameIPv4, readinessVerdict(available))
		}

		if connection.IPv6 != nil {
			available := ready.IPv6 && internal.IPv6 && !failed.IPv6 &&
				state.IPv6.Firewall == firewallReady &&
				forwardingFamilyEnabled(connection, connection.IPv6.Family)
			c.cfg.LiveState.SetReadiness(connID, familyNameIPv6, readinessVerdict(available))
		}
	}

	return aggregate
}

func (c *Controller) publishProviderReadiness(
	connection interfaceintent.Connection,
	snapshot wanstate.Snapshot,
	evaluation routingEvaluation,
	apply *dataplane.OpenFlowApply,
	internal forwarding.State,
	failed forwarding.State,
) forwarding.State {
	var result forwarding.State
	connID := connection.ID.String()
	routing, published := snapshot.Routing[connID]
	health, configured := snapshot.Health[connID]
	probeV4, probeV6 := memberProbeStates(health, configured)
	dataplaneResult := routingResult(evaluation.forMember(published))
	ready := forwarding.State{IPv4: routing.V4Ready, IPv6: routing.V6Ready}
	if apply != nil {
		dataplaneResult = flagResult("openflow", "OpenFlow update not confirmed", apply.Success)
		prior, known := apply.Health[connID]
		appliedV4, appliedV6 := memberProbeStates(prior, known)
		probeV4 = appliedProbeState(probeV4, appliedV4)
		probeV6 = appliedProbeState(probeV6, appliedV6)
		ready = forwarding.State{IPv4: apply.Success, IPv6: apply.Success}
		routing.V4Dependencies = nil
		routing.V6Dependencies = nil
	}

	ready.IPv4 = ready.IPv4 && probeV4.permitsForwarding()
	ready.IPv6 = ready.IPv6 && probeV6.permitsForwarding()
	state := snapshot.Connections[connID]
	publish := func(family familyEvaluation) bool {
		familyReady := family.ready(dataplaneResult)
		c.cfg.LiveState.SetFamilyReadiness(
			connID,
			family.name,
			readinessVerdict(familyReady),
			pathVerdict(familyReady, family.dependencies(dataplaneResult)),
		)

		return familyReady
	}

	if connection.IPv4 != nil {
		result.IPv4 = publish(familyEvaluation{
			name:          familyNameIPv4,
			enabled:       forwardingFamilyEnabled(connection, connection.IPv4.Family),
			forwarding:    ready.IPv4,
			firewall:      state.IPv4.Firewall,
			routing:       routing.V4Dependencies,
			probe:         probeV4,
			internalReady: internal.IPv4,
			moduleFailed:  failed.IPv4,
		})
	}

	if connection.IPv6 != nil {
		result.IPv6 = publish(familyEvaluation{
			name:          familyNameIPv6,
			enabled:       forwardingFamilyEnabled(connection, connection.IPv6.Family),
			forwarding:    ready.IPv6,
			firewall:      state.IPv6.Firewall,
			routing:       routing.V6Dependencies,
			probe:         probeV6,
			internalReady: internal.IPv6,
			moduleFailed:  failed.IPv6,
		})
	}

	return result
}

func appliedProbeState(current, applied probeState) probeState {
	if current == probePassed && applied == probeNotConfigured {
		return probePending
	}

	if !current.permitsForwarding() {
		return current
	}

	return applied
}

func forwardingFamilyEnabled(
	connection interfaceintent.Connection,
	family interfaceintent.Family,
) bool {
	if connection.Enabled != nil && !*connection.Enabled {
		return false
	}

	if family.Enabled != nil && !*family.Enabled {
		return false
	}

	return family.Forwarding == nil || *family.Forwarding
}

func readinessVerdict(ready bool) string {
	if ready {
		return "ready"
	}

	return "not-ready"
}
