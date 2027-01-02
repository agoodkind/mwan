package ovs

import (
	"errors"

	"goodkind.io/mwan/core/forwarding"
)

// ErrApplyPendingBase is returned while a background OVS configuration apply
// is still running.
var (
	ErrApplyPendingBase = errors.New("OVS configuration apply in progress")
	ErrApplyPending     = &NoForwardingImpactError{Err: ErrApplyPendingBase}
)

// NoForwardingImpactError wraps an error and reports neither IPv4 nor IPv6
// forwarding loss from ForwardingFailureImpact.
type NoForwardingImpactError struct {
	Err error
}

// Error returns the wrapped error message.
//
// Example:
//
//	Input:  ErrApplyPending
//	Output: "OVS configuration apply in progress"
func (e *NoForwardingImpactError) Error() string { return e.Err.Error() }

// Unwrap returns the wrapped error.
//
// Example:
//
//	Input:  ErrApplyPending
//	Output: ErrApplyPendingBase
func (e *NoForwardingImpactError) Unwrap() error { return e.Err }

// ForwardingFailureImpact reports false for both IPv4 and IPv6.
//
// Example:
//
//	Input:  ErrApplyPending
//	Output: forwarding.State{IPv4: false, IPv6: false}
func (*NoForwardingImpactError) ForwardingFailureImpact() forwarding.State {
	return forwarding.State{IPv4: false, IPv6: false}
}

// PendingSnapshot summarizes the worker and monitor state used to decide
// whether startup reconciliation should treat OVS forwarding as pending.
type PendingSnapshot struct {
	HasApplied    bool
	HasLastResult bool
	HasRolledBack bool
	HasLastError  bool
	MonitorLost   bool
	WorkerRunning bool
	WorkerQueued  bool
}

// InitialApplyPending reports whether the first OVS configuration apply is
// still running without a recorded failure or OpenFlow disconnect.
//
// Example:
//
//	Input:  fresh PendingSnapshot{}
//	Output: true
func (s PendingSnapshot) InitialApplyPending() bool {
	if s.HasApplied || s.HasLastResult || s.HasRolledBack || s.HasLastError {
		return false
	}

	return !s.MonitorLost
}

// ApplyPending reports whether an OVS configuration apply is currently running
// or queued without a recorded OpenFlow disconnect.
//
// Example:
//
//	Input:  PendingSnapshot{WorkerRunning: true}
//	Output: true
func (s PendingSnapshot) ApplyPending() bool {
	if s.MonitorLost {
		return false
	}

	return s.WorkerRunning || s.WorkerQueued
}
