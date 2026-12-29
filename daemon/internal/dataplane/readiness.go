// Shared forwarding readiness evaluation helpers used by concrete dataplane
// backends during controller reconciliation.

package dataplane

import (
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	// FirewallUnknown indicates firewall protection has not been evaluated.
	FirewallUnknown = "unknown"
	// FirewallReady indicates firewall protection is active for a family.
	FirewallReady = "ready"

	pathDependencyFamilyEnabled   = "family-enabled"
	pathDependencyForwardingProbe = "forwarding-probe"
	pathDependencyFirewall        = "firewall"
	pathDependencyInternalLink    = "internal-link"
	pathDependencyReconcile       = "reconcile"
	pathDependencyForwarding      = "forwarding"

	pathReasonFamilyDisabled   = "address family disabled"
	pathReasonProbePending     = "probe pending"
	pathReasonProbeFailed      = "probe failed"
	pathReasonFirewallPending  = "firewall not evaluated"
	pathReasonFirewallNotReady = "firewall protection not ready"
	pathReasonInternalLink     = "internal link not ready"
	pathReasonReconcileFailed  = "module reconcile failed"
	pathReasonForwarding       = "forwarding not ready"
)

// ModuleHandle identifies an active controller module passed into
// Dataplane.EvaluateReadiness. Concrete dataplanes may type-assert a handle
// to a backend-specific optional reporter interface.
type ModuleHandle interface {
	Name() string
}

// ProbeState represents the forwarding health verdict for one address family
// on a provider connection.
type ProbeState uint8

const (
	// ProbeNotConfigured indicates no health probe is configured for the provider.
	ProbeNotConfigured ProbeState = iota + 1
	// ProbePending indicates a configured health probe has not settled.
	ProbePending
	// ProbeFailed indicates the health probe marked the family unhealthy.
	ProbeFailed
	// ProbePassed indicates the health probe marked the family healthy.
	ProbePassed
)

// PermitsForwarding reports whether this probe state allows forwarding.
//
// It returns true when probing is unconfigured or when the last probe passed,
// and returns false while probes are pending or failed.
//
// Example:
//
//	Input:  ProbePassed
//	Output: true (traffic can use the link)
func (state ProbeState) PermitsForwarding() bool {
	return state == ProbeNotConfigured || state == ProbePassed
}

// ReadinessInput carries the controller reconciliation state needed by a
// Dataplane to evaluate provider, internal, and aggregate readiness.
type ReadinessInput struct {
	Connections    []interfaceintent.Connection
	Snapshot       wanstate.Snapshot
	RoutingChanged bool
	RoutingFailure error
	InternalReady  forwarding.State
	ModuleFailed   forwarding.State
	Modules        []ModuleHandle
}

// ProviderFamilyReadiness records the readiness verdict and path verdict for
// one address family on a provider connection.
type ProviderFamilyReadiness struct {
	Ready   bool
	Verdict wanstate.PathVerdict
}

// ProviderConnectionReadiness records per-family readiness for one provider
// connection.
type ProviderConnectionReadiness struct {
	ConnectionID string
	HasIPv4      bool
	IPv4         ProviderFamilyReadiness
	HasIPv6      bool
	IPv6         ProviderFamilyReadiness
}

// InternalConnectionReadiness records per-family readiness for one owned
// internal connection.
type InternalConnectionReadiness struct {
	ConnectionID string
	HasIPv4      bool
	IPv4Ready    bool
	HasIPv6      bool
	IPv6Ready    bool
}

// ReadinessResult holds the evaluated provider, internal, and aggregate
// forwarding readiness for one controller reconciliation pass.
type ReadinessResult struct {
	Providers []ProviderConnectionReadiness
	Internals []InternalConnectionReadiness
	Aggregate forwarding.State
}

// ProviderEvaluation holds dataplane-computed inputs for evaluating one
// provider connection's IPv4 and IPv6 readiness.
type ProviderEvaluation struct {
	DataplaneResult wanstate.DependencyResult
	Forwarding      forwarding.State
	ProbeV4         ProbeState
	ProbeV6         ProbeState
	RoutingV4Deps   []wanstate.DependencyResult
	RoutingV6Deps   []wanstate.DependencyResult
}

type familyEvaluation struct {
	enabled       bool
	forwarding    bool
	firewall      string
	routing       []wanstate.DependencyResult
	probe         ProbeState
	internalReady bool
	moduleFailed  bool
}

func (family familyEvaluation) ready(dataplaneDep wanstate.DependencyResult) bool {
	return family.forwarding &&
		dataplaneDep.State == wanstate.DependencyMet &&
		family.internalReady &&
		!family.moduleFailed &&
		family.firewall == FirewallReady &&
		family.enabled
}

func (family familyEvaluation) dependencies(
	dataplaneDep wanstate.DependencyResult,
) []wanstate.DependencyResult {
	results := []wanstate.DependencyResult{enabledResult(family.enabled), dataplaneDep}
	results = append(results, family.routing...)

	return append(
		results,
		probeResult(family.probe),
		firewallResult(family.firewall),
		FlagResult(pathDependencyInternalLink, pathReasonInternalLink, family.internalReady),
		FlagResult(pathDependencyReconcile, pathReasonReconcileFailed, !family.moduleFailed),
	)
}

// MemberProbeStates translates a provider's live health record into IPv4 and
// IPv6 ProbeState values.
//
// It evaluates each address family from its own verdict and probe result so an
// untested family reports ProbeNotConfigured instead of inheriting the other
// family's verdict.
//
// Example:
//
//	A healthy member with IPv4 ProbePass and IPv6 ProbeFail returns
//	(ProbePassed, ProbeFailed).
func MemberProbeStates(health wanstate.MemberHealth, known bool) (ipv4, ipv6 ProbeState) {
	explicitConfig := health.V4Configured || health.V6Configured
	v4Probed := familyWasProbed(health.V4, health.V4Verdict)
	v6Probed := familyWasProbed(health.V6, health.V6Verdict)

	return familyProbeState(
			known,
			explicitConfig,
			health.V4Configured,
			health.Verdict,
			health.V4,
			health.V4Verdict,
			v6Probed,
		),
		familyProbeState(
			known,
			explicitConfig,
			health.V6Configured,
			health.Verdict,
			health.V6,
			health.V6Verdict,
			v4Probed,
		)
}

func familyWasProbed(result wanstate.ProbeResult, verdict wanstate.Health) bool {
	if result == wanstate.ProbePass || result == wanstate.ProbeFail {
		return true
	}

	return verdict == wanstate.HealthHealthy || verdict == wanstate.HealthUnhealthy
}

func familyProbeState(
	probed bool,
	explicitConfig bool,
	configured bool,
	member wanstate.Health,
	result wanstate.ProbeResult,
	family wanstate.Health,
	otherFamilyProbed bool,
) ProbeState {
	if !probed {
		return ProbeNotConfigured
	}

	if explicitConfig && !configured {
		return ProbeNotConfigured
	}

	switch family {
	case wanstate.HealthHealthy:
		return ProbePassed
	case wanstate.HealthUnhealthy:
		return ProbeFailed
	case wanstate.HealthUnknown, "":
	}

	if explicitConfig {
		return ProbePending
	}

	if result == wanstate.ProbePass || result == wanstate.ProbeFail {
		return ProbePending
	}

	if otherFamilyProbed {
		return ProbeNotConfigured
	}

	if member == wanstate.HealthUnhealthy {
		return ProbeFailed
	}

	if member == wanstate.HealthHealthy {
		return ProbeNotConfigured
	}

	return ProbePending
}

// EvaluateProvider evaluates per-family readiness and path verdicts for one
// provider connection using dataplane-supplied forwarding and probe inputs.
//
// It checks IPv4 and IPv6 independently against family enablement, forwarding
// readiness, firewall state, routing dependencies, probe state, and internal
// link readiness.
//
// Example:
//
//	When IPv4 passes all checks and IPv6 fails its probe, IPv4.Ready is true
//	and IPv6.Ready is false.
func EvaluateProvider(
	connection interfaceintent.Connection,
	snapshot wanstate.Snapshot,
	eval ProviderEvaluation,
	internal forwarding.State,
	failed forwarding.State,
) (ProviderConnectionReadiness, forwarding.State) {
	connID := connection.ID.String()
	ready := forwarding.State{
		IPv4: eval.Forwarding.IPv4 && eval.ProbeV4.PermitsForwarding(),
		IPv6: eval.Forwarding.IPv6 && eval.ProbeV6.PermitsForwarding(),
	}
	state := snapshot.Connections[connID]
	out := ProviderConnectionReadiness{
		ConnectionID: connID,
		HasIPv4:      connection.IPv4 != nil,
		IPv4: ProviderFamilyReadiness{
			Ready:   false,
			Verdict: wanstate.PathVerdict{State: "", Dependency: "", Reason: ""},
		},
		HasIPv6: connection.IPv6 != nil,
		IPv6: ProviderFamilyReadiness{
			Ready:   false,
			Verdict: wanstate.PathVerdict{State: "", Dependency: "", Reason: ""},
		},
	}
	var aggregate forwarding.State

	if connection.IPv4 != nil {
		family := familyEvaluation{
			enabled:       ForwardingFamilyEnabled(connection, connection.IPv4.Family),
			forwarding:    ready.IPv4,
			firewall:      state.IPv4.Firewall,
			routing:       eval.RoutingV4Deps,
			probe:         eval.ProbeV4,
			internalReady: internal.IPv4,
			moduleFailed:  failed.IPv4,
		}
		familyReady := family.ready(eval.DataplaneResult)
		out.IPv4 = ProviderFamilyReadiness{
			Ready:   familyReady,
			Verdict: PathVerdict(familyReady, family.dependencies(eval.DataplaneResult)),
		}
		aggregate.IPv4 = familyReady
	}

	if connection.IPv6 != nil {
		family := familyEvaluation{
			enabled:       ForwardingFamilyEnabled(connection, connection.IPv6.Family),
			forwarding:    ready.IPv6,
			firewall:      state.IPv6.Firewall,
			routing:       eval.RoutingV6Deps,
			probe:         eval.ProbeV6,
			internalReady: internal.IPv6,
			moduleFailed:  failed.IPv6,
		}
		familyReady := family.ready(eval.DataplaneResult)
		out.IPv6 = ProviderFamilyReadiness{
			Ready:   familyReady,
			Verdict: PathVerdict(familyReady, family.dependencies(eval.DataplaneResult)),
		}
		aggregate.IPv6 = familyReady
	}

	return out, aggregate
}

// EvaluateInternals computes per-family readiness for owned internal
// connections given the upstream forwarding readiness.
//
// It skips provider connections and connections not owned by mwan, then checks
// upstream readiness, internal link readiness, module health, firewall state,
// and family enablement for IPv4 and IPv6.
//
// Example:
//
//	An owned internal connection with IPv4 firewall ready and upstream IPv4
//	ready reports IPv4Ready true.
func EvaluateInternals(
	connections []interfaceintent.Connection,
	snapshot wanstate.Snapshot,
	upstream forwarding.State,
	internal forwarding.State,
	failed forwarding.State,
) []InternalConnectionReadiness {
	var results []InternalConnectionReadiness

	for _, connection := range connections {
		if connection.Roles&interfaceintent.RoleProvider != 0 ||
			connection.Roles&interfaceintent.RoleInternal == 0 ||
			connection.Owner != interfaceintent.OwnerMWAN {
			continue
		}

		connID := connection.ID.String()
		state := snapshot.Connections[connID]
		entry := InternalConnectionReadiness{
			ConnectionID: connID,
			HasIPv4:      connection.IPv4 != nil,
			IPv4Ready:    false,
			HasIPv6:      connection.IPv6 != nil,
			IPv6Ready:    false,
		}
		if connection.IPv4 != nil {
			entry.IPv4Ready = upstream.IPv4 && internal.IPv4 && !failed.IPv4 &&
				state.IPv4.Firewall == FirewallReady &&
				ForwardingFamilyEnabled(connection, connection.IPv4.Family)
		}

		if connection.IPv6 != nil {
			entry.IPv6Ready = upstream.IPv6 && internal.IPv6 && !failed.IPv6 &&
				state.IPv6.Firewall == FirewallReady &&
				ForwardingFamilyEnabled(connection, connection.IPv6.Family)
		}

		results = append(results, entry)
	}

	return results
}

// ForwardingFamilyEnabled reports whether forwarding is enabled on connection
// and family.
//
// It treats omitted Enabled and Forwarding pointers as true and returns false
// if either the connection or the address family explicitly disables access.
//
// Example:
//
//	When connection.Enabled points to false, ForwardingFamilyEnabled returns
//	false regardless of family.Forwarding.
func ForwardingFamilyEnabled(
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

// Met returns a met DependencyResult for name.
//
// It records DependencyMet with an empty reason so callers can mark a
// prerequisite satisfied during path verdict evaluation.
//
// Example:
//
//	Input:  name "firewall"
//	Output: DependencyResult{Name: "firewall", State: DependencyMet}
func Met(name string) wanstate.DependencyResult {
	return wanstate.DependencyResult{Name: name, State: wanstate.DependencyMet, Reason: ""}
}

// Pending returns a pending DependencyResult for name and reason.
//
// It records DependencyPending with the given reason so callers report the
// path as starting until the prerequisite finishes.
//
// Example:
//
//	Input:  name "firewall", reason "firewall pending"
//	Output: DependencyResult{Name: "firewall", State: DependencyPending, Reason: "firewall pending"}
func Pending(name, reason string) wanstate.DependencyResult {
	return wanstate.DependencyResult{Name: name, State: wanstate.DependencyPending, Reason: reason}
}

// Unmet returns an unmet DependencyResult for name and reason.
//
// It records DependencyUnmet with the given reason so callers report the path
// as unavailable and expose why the check failed.
//
// Example:
//
//	Input:  name "openflow", reason "OpenFlow update not confirmed"
//	Output: DependencyResult{Name: "openflow", State: DependencyUnmet, Reason: "OpenFlow update not confirmed"}
func Unmet(name, reason string) wanstate.DependencyResult {
	return wanstate.DependencyResult{Name: name, State: wanstate.DependencyUnmet, Reason: reason}
}

// FlagResult returns a met or unmet DependencyResult according to satisfied.
//
// It returns Met(name) when satisfied is true and Unmet(name, reason) when
// satisfied is false.
//
// Example:
//
//	Input:  name "internal-link", reason "internal link not ready", satisfied false
//	Output: DependencyResult{Name: "internal-link", State: DependencyUnmet, Reason: "internal link not ready"}
func FlagResult(name, reason string, satisfied bool) wanstate.DependencyResult {
	if satisfied {
		return Met(name)
	}

	return Unmet(name, reason)
}

func enabledResult(enabled bool) wanstate.DependencyResult {
	if enabled {
		return Met(pathDependencyFamilyEnabled)
	}

	return Unmet(pathDependencyFamilyEnabled, pathReasonFamilyDisabled)
}

func probeResult(state ProbeState) wanstate.DependencyResult {
	switch state {
	case ProbeNotConfigured, ProbePassed:
		return Met(pathDependencyForwardingProbe)
	case ProbePending:
		return Pending(pathDependencyForwardingProbe, pathReasonProbePending)
	case ProbeFailed:
		return Unmet(pathDependencyForwardingProbe, pathReasonProbeFailed)
	}

	return Unmet(pathDependencyForwardingProbe, pathReasonProbeFailed)
}

func firewallResult(protection string) wanstate.DependencyResult {
	switch protection {
	case FirewallReady:
		return Met(pathDependencyFirewall)
	case FirewallUnknown:
		return Pending(pathDependencyFirewall, pathReasonFirewallPending)
	}

	return Unmet(pathDependencyFirewall, pathReasonFirewallNotReady)
}

// PathVerdict summarizes the ordered dependency results into one path verdict.
//
// It returns PathReady when ready is true. Otherwise it returns the first
// pending dependency as PathStarting, or the first unmet dependency as
// PathUnavailable.
//
// Example:
//
//	When ready is false and the first pending dependency is firewall, it
//	returns PathStarting with Dependency "firewall".
func PathVerdict(ready bool, dependencies []wanstate.DependencyResult) wanstate.PathVerdict {
	if ready {
		return wanstate.PathVerdict{State: wanstate.PathReady, Dependency: "", Reason: ""}
	}

	for _, dependency := range dependencies {
		switch dependency.State {
		case wanstate.DependencyPending:
			return wanstate.PathVerdict{
				State:      wanstate.PathStarting,
				Dependency: dependency.Name,
				Reason:     dependency.Reason,
			}
		case wanstate.DependencyUnmet:
			return wanstate.PathVerdict{
				State:      wanstate.PathUnavailable,
				Dependency: dependency.Name,
				Reason:     dependency.Reason,
			}
		case wanstate.DependencyMet, wanstate.DependencyNotEvaluated:
		}
	}

	return wanstate.PathVerdict{
		State:      wanstate.PathUnavailable,
		Dependency: pathDependencyForwarding,
		Reason:     pathReasonForwarding,
	}
}
