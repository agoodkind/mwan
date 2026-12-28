package controller

// Controller computes per-family forwarding status after each reconciliation
// pass and notifies an optional in-process listener (such as the embedded BGP
// speaker). During startup, pending OVS applies or health probes keep an
// address family in forwarding.StatusUnknown.

import (
	"slices"

	"goodkind.io/mwan/daemon/internal/forwarding"
)

type initialApplyPendingReporter interface {
	InitialApplyPending() bool
}

type applyPendingReporter interface {
	ApplyPending() bool
}

type startupProbePendingReporter interface {
	StartupProbePending() bool
}

func isInitialApplyPending(module Module) bool {
	reporter, ok := module.(initialApplyPendingReporter)

	return ok && reporter.InitialApplyPending()
}

func (c *Controller) ovsInitialApplyPending() bool {
	return slices.ContainsFunc(c.modules, isInitialApplyPending)
}

func isApplyPending(module Module) bool {
	reporter, ok := module.(applyPendingReporter)

	return ok && reporter.ApplyPending()
}

func (c *Controller) ovsApplyPending() bool {
	return slices.ContainsFunc(c.modules, isApplyPending)
}

func (c *Controller) healthStartupProbePending() bool {
	if c.cfg.HealthStartupPending != nil && c.cfg.HealthStartupPending() {
		return true
	}

	return slices.ContainsFunc(
		c.modules,
		func(mod Module) bool {
			reporter, ok := mod.(startupProbePendingReporter)

			return ok && reporter.StartupProbePending()
		},
	)
}

// ForwardingStatus reads the latest per-family forwarding status published
// by Controller reconciliation passes for API and BGP consumers.
//
// A newly constructed Controller reports forwarding.StatusUnknown for both
// IPv4 and IPv6 until a reconciliation pass computes an up or down status.
// Reads acquire Controller.mu briefly and perform no I/O.
//
// For example, when link enwan0 loses carrier and no other IPv4 uplink is
// healthy:
//
//   - IPv4 status switches to down and internal BGP withdraws 0.0.0.0/0.
//   - IPv6 stays up while another uplink still has a healthy IPv6 path.
func (c *Controller) ForwardingStatus() forwarding.FamilyStatus {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.forwardingStatus
}

func (c *Controller) setForwardingStatus(status forwarding.FamilyStatus) {
	c.mu.Lock()
	c.forwardingStatus = status
	onStatus := c.cfg.OnForwardingStatus
	c.mu.Unlock()

	if onStatus != nil {
		onStatus(status)
	}
}

func familyForwardingStatus(ready, failed, pending bool) forwarding.Status {
	if ready {
		return forwarding.StatusUp
	}

	if !failed && pending {
		return forwarding.StatusUnknown
	}

	return forwarding.StatusDown
}

func statusFromState(state forwarding.State) forwarding.FamilyStatus {
	return forwarding.FamilyStatus{
		IPv4: familyForwardingStatus(state.IPv4, false, false),
		IPv6: familyForwardingStatus(state.IPv6, false, false),
	}
}
