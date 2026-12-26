//go:build linux

package bpf

// Trap reconciliation attaches npt_egress on the trap's egress Linux interface
// (tc/egress) and npt_ingress on the trap's paired ingress Linux interface
// (tc/egress). Placing both handlers on tc/egress guarantees translation runs
// before veth_xmit delivers the frame to the peer interface, so both OVS
// netdev (AF_PACKET) and OVS system datapaths always receive the translated
// packet on the peer port.
//
// Example:
//
//	EgressIfIndex (pc-trap48-e) attaches npt_egress on tc/egress.
//	IngressIfIndex (pc-trap48-i) attaches npt_ingress on tc/egress.

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/cilium/ebpf"
	"goodkind.io/mwan/daemon/internal/nptpolicy"
)

// TrapInterfacePolicy maps one OVS packet trap veth pair to its NPTv6 prefix
// pairs.
type TrapInterfacePolicy struct {
	EgressIfIndex  int
	IngressIfIndex int
	Pairs          []nptpolicy.PrefixPair
}

const trapInterfacesPerPair = 2

// ReconcileTraps installs npt_egress on each trap's EgressIfIndex (tc/egress)
// and npt_ingress on each trap's IngressIfIndex (tc/egress), then removes
// stale policies and updates pins.
//
// Example:
//
//	Input:  TrapInterfacePolicy for pc-trap48-e and pc-trap48-i
//	Output: clsact tc/egress filters installed and verified on both interfaces
func (translator *Translator) ReconcileTraps(traps []TrapInterfacePolicy) error {
	translator.mu.Lock()
	defer translator.mu.Unlock()
	if translator.closed {
		return errTranslatorClosed
	}

	if len(traps) == 0 {
		return translator.removeStalePolicies(nil)
	}

	raw := make([]InterfacePolicy, 0, len(traps)*trapInterfacesPerPair)
	programs := make(map[int]*ebpf.Program, len(traps)*trapInterfacesPerPair)

	for _, trap := range traps {
		raw = append(
			raw,
			InterfacePolicy{IfIndex: trap.EgressIfIndex, Internal: false, Pairs: trap.Pairs},
			InterfacePolicy{IfIndex: trap.IngressIfIndex, Internal: false, Pairs: trap.Pairs},
		)
		programs[trap.EgressIfIndex] = translator.objects.NptEgress
		programs[trap.IngressIfIndex] = translator.objects.NptIngress
	}

	desired, err := preparePolicies(raw)
	if err != nil {
		return err
	}

	var failures []error

	for _, policy := range raw {
		prepared, active := desired[policy.IfIndex]
		if !active {
			continue
		}

		if err := translator.reconcileTrapInterface(
			prepared,
			programs[policy.IfIndex],
		); err != nil {
			failures = append(failures, err)
		}
	}

	if len(failures) != 0 {
		err := errors.Join(failures...)
		slog.Error(
			"NPTv6 trap reconciliation failed",
			"failed_interfaces",
			len(failures),
			"err",
			err,
		)

		return err
	}

	if err := translator.removeStalePolicies(desired); err != nil {
		return err
	}

	translator.replacePins()

	return nil
}

func (translator *Translator) reconcileTrapInterface(
	policy preparedPolicy,
	program *ebpf.Program,
) error {
	if err := ensureClsact(policy.link); err != nil {
		return err
	}

	if err := translator.objects.Policies.Update(
		policy.key,
		policy.value,
		ebpf.UpdateAny,
	); err != nil {
		return fmt.Errorf(
			"update trap NPTv6 policy for interface %d: %w",
			policy.link.Attrs().Index,
			err,
		)
	}

	if err := installFilter(policy.link, Egress, program, translator.objects.Policies); err != nil {
		return err
	}

	if err := readFilter(policy.link, Egress, program); err != nil {
		slog.Error(
			"NPTv6 trap attachment did not match desired state",
			"interface",
			policy.link.Attrs().Index,
			"err",
			err,
		)

		return err
	}

	var actual nptPolicy
	if err := translator.objects.Policies.Lookup(policy.key, &actual); err != nil {
		return fmt.Errorf(
			"verify trap NPTv6 policy for interface %d: %w",
			policy.link.Attrs().Index,
			err,
		)
	}

	if actual != policy.value {
		return fmt.Errorf("interface %d: %w", policy.link.Attrs().Index, errPolicyMapDiffers)
	}

	return nil
}
