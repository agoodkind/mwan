//go:build linux

package packettrap

// Linux trap reconciliation attaches the existing NPTv6 eBPF translator
// (daemon/internal/controller/modules/npt/bpf) onto each configured trap
// veth pair. Outbound trapped packets traverse tc/egress (npt_egress) on
// EgressPort and inbound trapped packets traverse tc/egress (npt_ingress) on
// IngressPort. Because the kernel retains attached clsact BPF programs and
// maps, trapped ICMPv6 error translation continues working while mwan-daemon
// is stopped.
//
// Example:
//
//	Reconcile attaches npt_egress on pc-trap48-e and npt_ingress on
//	pc-trap48-i with prefix pair fd01:203:405::/48 <-> 2001:db8:1::/48.

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/daemon/internal/controller/modules/npt/bpf"
	"goodkind.io/mwan/daemon/internal/nptpolicy"
)

// Reconciler owns the NPTv6 eBPF translator used by OVS packet traps.
type Reconciler struct {
	mu         sync.Mutex
	translator *bpf.Translator
}

// NewReconciler constructs a packet trap eBPF reconciler. The underlying eBPF
// programs are loaded lazily on the first Reconcile call with active traps.
//
// Example:
//
//	Input:  none
//	Output: idle Reconciler that loads NPTv6 eBPF programs on first active Reconcile
func NewReconciler() *Reconciler {
	return &Reconciler{
		mu:         sync.Mutex{},
		translator: nil,
	}
}

// Reconcile attaches or updates the NPTv6 eBPF translator on every active
// trap's Linux veth pair and removes stale trap attachments when traps are
// disabled.
//
// Example:
//
//	Input:  active trap for wan-48 on pc-trap48-e / pc-trap48-i
//	Output: clsact tc/egress filters verified on both trap interfaces
func (r *Reconciler) Reconcile(ctx context.Context, traps []Trap) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(traps) == 0 {
		if r.translator == nil {
			return nil
		}

		if err := r.translator.ReconcileTraps(nil); err != nil {
			slog.ErrorContext(ctx, "Packet trap eBPF cleanup failed", "err", err)

			return fmt.Errorf("clear packet trap eBPF policies: %w", err)
		}

		return nil
	}

	if r.translator == nil {
		translator, err := bpf.New()
		if err != nil {
			slog.ErrorContext(ctx, "Packet trap eBPF translator load failed", "err", err)

			return fmt.Errorf("load packet trap eBPF translator: %w", err)
		}

		r.translator = translator
	}

	policies := make([]bpf.TrapInterfacePolicy, 0, len(traps))

	for index, trap := range traps {
		egressLink, err := netlink.LinkByName(trap.Handler.EgressPort)
		if err != nil {
			slog.ErrorContext(
				ctx,
				"Packet trap egress Linux interface lookup failed",
				"trap",
				trap.Name,
				"interface",
				trap.Handler.EgressPort,
				"err",
				err,
			)

			return fmt.Errorf(
				"packet trap %q egress-port %q: %w",
				trap.Name,
				trap.Handler.EgressPort,
				err,
			)
		}

		ingressLink, err := netlink.LinkByName(trap.Handler.IngressPort)
		if err != nil {
			slog.ErrorContext(
				ctx,
				"Packet trap ingress Linux interface lookup failed",
				"trap",
				trap.Name,
				"interface",
				trap.Handler.IngressPort,
				"err",
				err,
			)

			return fmt.Errorf(
				"packet trap %q ingress-port %q: %w",
				trap.Name,
				trap.Handler.IngressPort,
				err,
			)
		}

		policies = append(
			policies,
			bpf.TrapInterfacePolicy{
				EgressIfIndex:  egressLink.Attrs().Index,
				IngressIfIndex: ingressLink.Attrs().Index,
				Pairs: []nptpolicy.PrefixPair{
					{
						ID:                    uint16(index + 1),
						Internal:              trap.Match.InternalPrefix,
						External:              trap.Match.ExternalPrefix,
						SourceExceptions:      nil,
						DestinationExceptions: nil,
					},
				},
			},
		)
	}

	if err := r.translator.ReconcileTraps(policies); err != nil {
		slog.ErrorContext(ctx, "Packet trap eBPF reconciliation failed", "err", err)

		return fmt.Errorf("reconcile packet trap eBPF policies: %w", err)
	}

	return nil
}

// Close releases open eBPF file descriptors while leaving installed tc
// filters active in the kernel so packet traps continue working after
// mwan-daemon stops.
//
// Example:
//
//	Called during OVS module Shutdown.
func (r *Reconciler) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.translator == nil {
		return nil
	}

	err := r.translator.Close()
	r.translator = nil
	if err != nil {
		slog.Warn("Packet trap eBPF translator close failed", "err", err)

		return fmt.Errorf("close packet trap eBPF translator: %w", err)
	}

	return nil
}
