//go:build !linux

package packettrap

// Non-Linux builds compile packet trap declarations, OpenFlow derivations,
// firewall rules, and status structures without attaching Linux tc eBPF
// filters.
//
// Example:
//
//	Unit tests on macOS construct Reconciler and verify OpenFlow derivation.

import "context"

// Reconciler is a no-op stub on non-Linux hosts.
type Reconciler struct{}

// NewReconciler returns a stub reconciler on non-Linux hosts.
func NewReconciler() *Reconciler {
	return &Reconciler{}
}

// Reconcile is a no-op on non-Linux hosts.
func (*Reconciler) Reconcile(_ context.Context, _ []Trap) error {
	return nil
}

// Close is a no-op on non-Linux hosts.
func (*Reconciler) Close() error {
	return nil
}
