// Readiness evaluation for Linux policy-routing table generations and live
// provider health verdicts.

package kernel

import (
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	pathDependencyRouting         = "routing"
	pathReasonRoutingFailed       = "routing evaluation failed"
	pathReasonRoutingNotPublished = "routing evaluation not published"
	pathReasonRoutingMemberAbsent = "routing evaluation has no result for the provider"
)

type routingState uint8

const (
	routingPublished routingState = iota + 1
	routingFailed
	routingNotPublished
	routingMemberAbsent
)

type routingEvaluation struct {
	state   routingState
	failure error
}

func newRoutingEvaluation(published bool, failure error) routingEvaluation {
	switch {
	case published:
		return routingEvaluation{state: routingPublished, failure: nil}
	case failure != nil:
		return routingEvaluation{state: routingFailed, failure: failure}
	}

	return routingEvaluation{state: routingNotPublished, failure: nil}
}

func (evaluation routingEvaluation) forMember(memberPublished bool) routingEvaluation {
	if evaluation.state == routingPublished && !memberPublished {
		evaluation.state = routingMemberAbsent
	}

	return evaluation
}

func routingResult(evaluation routingEvaluation) wanstate.DependencyResult {
	switch evaluation.state {
	case routingPublished:
		return dataplane.Met(pathDependencyRouting)
	case routingFailed:
		return dataplane.Unmet(
			pathDependencyRouting,
			pathReasonRoutingFailed+": "+evaluation.failure.Error(),
		)
	case routingNotPublished:
		return dataplane.Pending(pathDependencyRouting, pathReasonRoutingNotPublished)
	case routingMemberAbsent:
		return dataplane.Unmet(pathDependencyRouting, pathReasonRoutingMemberAbsent)
	}

	return dataplane.Unmet(pathDependencyRouting, pathReasonRoutingFailed)
}

func forwardingReadiness(snapshot wanstate.Snapshot) forwarding.State {
	var state forwarding.State

	for name, routing := range snapshot.Routing {
		// Steering cannot activate a tier for ordinary traffic without an eligible member.
		if !routing.SelectionEnabled {
			continue
		}

		health, known := snapshot.Health[name]
		probeV4, probeV6 := dataplane.MemberProbeStates(health, known)
		state.IPv4 = state.IPv4 || (routing.V4Ready && probeV4.PermitsForwarding())
		state.IPv6 = state.IPv6 || (routing.V6Ready && probeV6.PermitsForwarding())
	}

	return state
}

// EvaluateReadiness computes provider, internal, and aggregate forwarding
// readiness from the current routing table generation and probe verdicts.
//
// It evaluates each provider's IPv4 and IPv6 families against routing
// publication, health probe verdicts, firewall readiness, and internal link
// readiness.
//
// Example:
//
//	When routing publishes a provider with healthy probes and ready firewall,
//	both the provider and aggregate readiness report true.
func (Dataplane) EvaluateReadiness(input dataplane.ReadinessInput) dataplane.ReadinessResult {
	evaluation := newRoutingEvaluation(input.RoutingChanged, input.RoutingFailure)
	providers := make([]dataplane.ProviderConnectionReadiness, 0, len(input.Connections))

	for _, connection := range input.Connections {
		if connection.Roles&interfaceintent.RoleProvider == 0 {
			continue
		}

		connID := connection.ID.String()
		routing, published := input.Snapshot.Routing[connID]
		health, configured := input.Snapshot.Health[connID]
		probeV4, probeV6 := dataplane.MemberProbeStates(health, configured)
		entry, _ := dataplane.EvaluateProvider(
			connection,
			input.Snapshot,
			dataplane.ProviderEvaluation{
				DataplaneResult: routingResult(evaluation.forMember(published)),
				Forwarding:      forwarding.State{IPv4: routing.V4Ready, IPv6: routing.V6Ready},
				ProbeV4:         probeV4,
				ProbeV6:         probeV6,
				RoutingV4Deps:   routing.V4Dependencies,
				RoutingV6Deps:   routing.V6Dependencies,
			},
			input.InternalReady,
			input.ModuleFailed,
		)
		providers = append(providers, entry)
	}

	upstream := forwarding.State{IPv4: false, IPv6: false}
	aggregate := forwarding.State{IPv4: false, IPv6: false}
	if evaluation.state == routingPublished {
		upstream = forwardingReadiness(input.Snapshot)
		aggregate = forwarding.State{
			IPv4: upstream.IPv4 && input.InternalReady.IPv4 && !input.ModuleFailed.IPv4,
			IPv6: upstream.IPv6 && input.InternalReady.IPv6 && !input.ModuleFailed.IPv6,
		}
	}

	internals := dataplane.EvaluateInternals(
		input.Connections,
		input.Snapshot,
		upstream,
		input.InternalReady,
		input.ModuleFailed,
	)

	return dataplane.ReadinessResult{
		Providers: providers,
		Internals: internals,
		Aggregate: aggregate,
	}
}
