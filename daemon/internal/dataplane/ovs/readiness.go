// Readiness evaluation for confirmed OpenFlow bundle updates, omitted live
// value rules, and the probe snapshot captured when each bundle committed.

package ovs

import (
	"goodkind.io/mwan/daemon/interfaceintent"
	ovsmodule "goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	pathDependencyOpenFlow          = "openflow"
	pathDependencyOpenFlowLiveValue = "openflow-live-value"
	pathReasonOpenFlowUnseen        = "OpenFlow update not confirmed"
	familyIPv4                      = "ipv4"
	familyIPv6                      = "ipv6"
)

type openFlowOutcomeReporter interface {
	OpenFlowOutcome() (map[string]wanstate.MemberHealth, ovsmodule.ApplyOutcome)
}

type openFlowApplyReporter interface {
	OpenFlowApplied() (map[string]wanstate.MemberHealth, bool)
}

type openFlowOmittedRulesReporter interface {
	OmittedRules() []ovsmodule.OmittedRule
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

func openFlowOmittedRules(modules []dataplane.ModuleHandle) []ovsmodule.OmittedRule {
	for _, mod := range modules {
		if reporter, ok := mod.(openFlowOmittedRulesReporter); ok {
			return reporter.OmittedRules()
		}
	}

	return nil
}

func omittedFamilyDependencies(
	omitted []ovsmodule.OmittedRule,
	connectionID string,
	family string,
) (bool, []wanstate.DependencyResult) {
	var deps []wanstate.DependencyResult

	for _, rule := range omitted {
		if rule.Connection != connectionID || rule.Family != family {
			continue
		}

		reason := rule.Reason
		if reason == "" {
			reason = ovsmodule.OmitReasonNoLease
		}

		if rule.State == ovsmodule.LiveValuePending {
			deps = append(deps, dataplane.Pending(pathDependencyOpenFlowLiveValue, reason))
		} else {
			deps = append(deps, dataplane.Unmet(pathDependencyOpenFlowLiveValue, reason))
		}
	}

	return len(deps) == 0, deps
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
// It combines live health verdicts, the snapshot recorded at the last
// committed OpenFlow update, and per-family omitted rules so an address family
// missing a required live value reports not ready without blocking the other
// family.
//
// Example:
//
//	On a cold boot with IPv4 bound and IPv6 delegated prefix missing, IPv4
//	reports ready while IPv6 reports starting with reason "no delegated prefix".
func (Dataplane) EvaluateReadiness(input dataplane.ReadinessInput) dataplane.ReadinessResult {
	appliedHealth, applied := openFlowApply(input.Modules)
	omittedRules := openFlowOmittedRules(input.Modules)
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
		v4RulesReady, v4Deps := omittedFamilyDependencies(omittedRules, connID, familyIPv4)
		v6RulesReady, v6Deps := omittedFamilyDependencies(omittedRules, connID, familyIPv6)

		entry, member := dataplane.EvaluateProvider(
			connection,
			input.Snapshot,
			dataplane.ProviderEvaluation{
				DataplaneResult: dataplaneResult,
				Forwarding: forwarding.State{
					IPv4: applied && v4RulesReady,
					IPv6: applied && v6RulesReady,
				},
				ProbeV4:       appliedProbeState(probeV4, appliedV4),
				ProbeV6:       appliedProbeState(probeV6, appliedV6),
				RoutingV4Deps: v4Deps,
				RoutingV6Deps: v6Deps,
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
