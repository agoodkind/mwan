package ifmgr

import (
	"context"
	"errors"
	"log/slog"

	"goodkind.io/mwan/gateway/internal/forwardingready"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

// An error can report a narrower impact than its module's default.
type forwardingFailureReporter interface {
	ForwardingFailureImpact() forwardingready.State
}

type ipv6ForwardingError struct {
	error
}

func (e *ipv6ForwardingError) Unwrap() error { return e.error }

func (*ipv6ForwardingError) ForwardingFailureImpact() forwardingready.State {
	return forwardingready.State{IPv4: false, IPv6: true}
}

// IPv6ForwardingFailure reports a reconcile error that affects IPv6 only.
//
// Steering uses this when it applies IPv4 rules and has an incomplete
// view of internal IPv6 routes. For example, a read can fail on lan1.
//
//   - IPv4 and known IPv6 steering rules update.
//   - Mwan reports IPv6 forwarding as unavailable.
func IPv6ForwardingFailure(err error) error {
	return &ipv6ForwardingError{error: err}
}

// FamilyReadinessObserver is an optional Module extension that the daemon calls after each wan-role pass publishes the forwarding readiness of every connection.
type FamilyReadinessObserver interface {
	OnFamilyReadiness(ctx context.Context, log *slog.Logger)
}

// ForwardingReadinessReporter supplies family readiness for roles that do not use WAN routing state.
type ForwardingReadinessReporter interface {
	ForwardingReadiness() forwardingready.State
}

func (d *Daemon) reportedForwardingReadiness() forwardingready.State {
	for _, module := range d.modules {
		if reporter, ok := module.(ForwardingReadinessReporter); ok {
			return reporter.ForwardingReadiness()
		}
	}

	return forwardingready.State{IPv4: false, IPv6: false}
}

func forwardingFailureImpact(module Module, err error) forwardingready.State {
	var reporter forwardingFailureReporter
	if errors.As(err, &reporter) {
		return reporter.ForwardingFailureImpact()
	}

	if reporter, ok := module.(forwardingFailureReporter); ok {
		return reporter.ForwardingFailureImpact()
	}

	return forwardingready.State{IPv4: true, IPv6: true}
}

type openFlowApply struct {
	health  map[string]wanstate.MemberHealth
	success bool
}

// The OVS module records the probe snapshot for the last confirmed rule update.
type openFlowApplyReporter interface {
	OpenFlowApplied() (map[string]wanstate.MemberHealth, bool)
}

func (d *Daemon) openFlowApply() *openFlowApply {
	for _, module := range d.modules {
		if reporter, ok := module.(openFlowApplyReporter); ok {
			health, applied := reporter.OpenFlowApplied()

			return &openFlowApply{health: health, success: applied}
		}
	}

	return nil
}
