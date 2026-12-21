package controller

import (
	"context"
	"errors"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// An error can report a narrower impact than its module's default.
type forwardingFailureReporter interface {
	ForwardingFailureImpact() forwarding.State
}

type ipv6ForwardingError struct {
	error
}

func (e *ipv6ForwardingError) Unwrap() error { return e.error }

func (*ipv6ForwardingError) ForwardingFailureImpact() forwarding.State {
	return forwarding.State{IPv4: false, IPv6: true}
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

// FamilyReadinessObserver is an optional Module extension that Controller
// invokes after each wan-role reconciliation pass publishes connection
// forwarding readiness into LiveState.
type FamilyReadinessObserver interface {
	OnFamilyReadiness(ctx context.Context, log *slog.Logger)
}

// ForwardingReadinessReporter supplies per-family forwarding readiness for
// controller roles that do not publish WAN routing state into LiveState.
type ForwardingReadinessReporter interface {
	ForwardingReadiness() forwarding.State
}

func (c *Controller) reportedForwardingReadiness() forwarding.State {
	for _, module := range c.modules {
		if reporter, ok := module.(ForwardingReadinessReporter); ok {
			return reporter.ForwardingReadiness()
		}
	}

	return forwarding.State{IPv4: false, IPv6: false}
}

func forwardingFailureImpact(module Module, err error) forwarding.State {
	var reporter forwardingFailureReporter
	if errors.As(err, &reporter) {
		return reporter.ForwardingFailureImpact()
	}

	if reporter, ok := module.(forwardingFailureReporter); ok {
		return reporter.ForwardingFailureImpact()
	}

	return forwarding.State{IPv4: true, IPv6: true}
}

// The OVS module records the probe snapshot for the last confirmed rule update.
type openFlowApplyReporter interface {
	OpenFlowApplied() (map[string]wanstate.MemberHealth, bool)
}

func (c *Controller) openFlowApply() *dataplane.OpenFlowApply {
	if c.cfg.Dataplane != nil && !c.cfg.Dataplane.UsesOpenFlow() {
		return nil
	}

	for _, module := range c.modules {
		if reporter, ok := module.(openFlowApplyReporter); ok {
			health, applied := reporter.OpenFlowApplied()

			return &dataplane.OpenFlowApply{Health: health, Success: applied}
		}
	}

	return nil
}
