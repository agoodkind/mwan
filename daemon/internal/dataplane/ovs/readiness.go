// Readiness evaluation for confirmed OpenFlow bundle updates and the probe
// snapshot captured when each bundle committed.

package ovs

import (
	"goodkind.io/mwan/daemon/interfaceintent"
	ovsmodule "goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	pathDependencyOpenFlow   = "openflow"
	pathReasonOpenFlowUnseen = "OpenFlow update not confirmed"
)

type openFlowOutcomeReporter interface {
	OpenFlowOutcome() (map[string]wanstate.MemberHealth, ovsmodule.ApplyOutcome)
}

type openFlowApplyReporter interface {
	OpenFlowApplied() (map[string]wanstate.MemberHealth, bool)
}

func openFlowApply(modules []dataplane.ModuleHandle) (map[string]wanstate.MemberHealth, bool) {
	for _, mod := range modules {
		if reporter, ok := mod.(openFlowOutcomeReporter); ok {
			health, outcome := reporter.OpenFlowOutcome()

			return health, outcome.ForwardingActive()
		}

		if reporter, ok := mod.(openFlowApplyReporter); ok {
			return reporter.OpenFlowApplied()
		}
	}

	return nil, false
}

func appliedProbeState(current, applied dataplane.ProbeState) dataplane.ProbeState {
	if current == dataplane.ProbePassed && applied == dataplane.ProbeNotConfigured {
		return dataplane.ProbePending
	}

	if !current.PermitsForwarding() {
		return current
	}

	return applied
}

// EvaluateReadiness computes provider, internal, and aggregate forwarding
// readiness from the last confirmed OpenFlow bundle update.
//
// It combines live health verdicts with the snapshot recorded at the last
// committed OpenFlow update so unconfirmed rules do not report ready.
//
// Example:
//
//	When live health switches to healthy before the next OpenFlow bundle
//	commits, the provider remains pending until OpenFlowApplied includes it.
func (Dataplane) EvaluateReadiness(input dataplane.ReadinessInput) dataplane.ReadinessResult {
	appliedHealth, applied := openFlowApply(input.Modules)
	dataplaneResult := dataplane.FlagResult(
		pathDependencyOpenFlow,
		pathReasonOpenFlowUnseen,
		applied,
	)

	providers := make([]dataplane.ProviderConnectionReadiness, 0, len(input.Connections))
	var aggregate forwarding.State

	for _, connection := range input.Connections {
		if connection.Roles&interfaceintent.RoleProvider == 0 {
			continue
		}

		connID := connection.ID.String()
		health, configured := input.Snapshot.Health[connID]
		probeV4, probeV6 := dataplane.MemberProbeStates(health, configured)
		prior, known := appliedHealth[connID]
		appliedV4, appliedV6 := dataplane.MemberProbeStates(prior, known)

		entry, member := dataplane.EvaluateProvider(
			connection,
			input.Snapshot,
			dataplane.ProviderEvaluation{
				DataplaneResult: dataplaneResult,
				Forwarding:      forwarding.State{IPv4: applied, IPv6: applied},
				ProbeV4:         appliedProbeState(probeV4, appliedV4),
				ProbeV6:         appliedProbeState(probeV6, appliedV6),
				RoutingV4Deps:   nil,
				RoutingV6Deps:   nil,
			},
			input.InternalReady,
			input.ModuleFailed,
		)
		providers = append(providers, entry)
		aggregate.IPv4 = aggregate.IPv4 || member.IPv4
		aggregate.IPv6 = aggregate.IPv6 || member.IPv6
	}

	internals := dataplane.EvaluateInternals(
		input.Connections,
		input.Snapshot,
		aggregate,
		input.InternalReady,
		input.ModuleFailed,
	)

	return dataplane.ReadinessResult{
		Providers: providers,
		Internals: internals,
		Aggregate: aggregate,
	}
}
