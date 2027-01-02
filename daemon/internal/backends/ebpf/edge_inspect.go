//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
)

const ipv6MaxPrefixBits = 128

var (
	errDesiredPolicyAbsent        = errors.New("NPTv6 desired policy is absent")
	errPolicyDiffers              = errors.New("NPTv6 policy differs from desired policy")
	errObsoleteAttachment         = errors.New("interface retains an obsolete NPTv6 attachment")
	errInvalidPolicyPairCount     = errors.New("NPTv6 policy has an invalid pair count")
	errInvalidPolicyPair          = errors.New("NPTv6 policy contains an invalid pair")
	errSourceExceptionUsesEdge    = errors.New("NPTv6 source exception still uses edge")
	errDestinationExceptionUsesEd = errors.New("NPTv6 destination exception still uses edge")
)

// VerifyAddressRelease checks installed BPF policies and traffic-control
// attachments before addresses.Module deletes a released NPTv6 edge address.
//
// Desired policies may still reference address on another WAN or for routed
// delivery, but no stale policy entry or obsolete attachment may refer to it.
// It holds Translator.mu, inspects kernel maps and filters without mutating
// them, and returns an error if the translator is closed or a stale reference
// remains.
//
// For example, before deleting edge 2001:db8:beef:a00::1/128 on enwebpass0:
//
//   - Active map entries and tc filters on enwebpass0 and lan0 are verified.
//   - Any surviving stale filter referencing the edge blocks address deletion.
func (translator *Translator) VerifyAddressRelease(
	indices []int,
	address netip.Addr,
	policies []InterfacePolicy,
) error {
	err := translator.verifyAddressRelease(indices, address, policies)
	if err != nil {
		slog.Warn("NPTv6 edge policy inspection failed", "edge", address, "err", err)
	}

	return err
}

func (translator *Translator) verifyAddressRelease(
	indices []int,
	address netip.Addr,
	policies []InterfacePolicy,
) error {
	translator.mu.Lock()
	defer translator.mu.Unlock()
	if translator.closed {
		return errTranslatorClosed
	}

	desired, err := preparePolicies(policies)
	if err != nil {
		return err
	}

	for _, index := range indices {
		expected, configured := desired[index]
		if err := translator.verifyEdgePolicy(index, expected, configured); err != nil {
			return err
		}

		if err := translator.verifyEdgeAttachments(index, configured); err != nil {
			return err
		}
	}

	return translator.verifySurvivingEdgeReferences(indices, address, desired)
}

func (translator *Translator) verifyEdgePolicy(
	index int,
	expected preparedPolicy,
	configured bool,
) error {
	err := translator.checkEdgePolicy(index, expected, configured)
	if err != nil {
		slog.Warn("NPTv6 edge map verification failed", "interface", index, "err", err)
	}

	return err
}

func (translator *Translator) checkEdgePolicy(
	index int,
	expected preparedPolicy,
	configured bool,
) error {
	key, err := interfaceKey(index)
	if err != nil {
		return err
	}

	var policy nptPolicy
	err = translator.objects.Policies.Lookup(key, &policy)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		slog.Warn("npt: read edge policy failed", "interface", index, "err", err)

		return fmt.Errorf("read NPTv6 policy for interface %d: %w", index, err)
	}

	if errors.Is(err, ebpf.ErrKeyNotExist) {
		if configured {
			slog.Warn("npt: desired edge policy absent", "interface", index)

			return fmt.Errorf("interface %d: %w", index, errDesiredPolicyAbsent)
		}

		return nil
	}

	if !configured || policy != expected.value {
		slog.Warn("npt: edge policy differs", "interface", index)

		return fmt.Errorf("interface %d: %w", index, errPolicyDiffers)
	}

	return nil
}

func (translator *Translator) verifyEdgeAttachments(index int, configured bool) error {
	err := translator.checkEdgeAttachments(index, configured)
	if err != nil {
		slog.Warn("NPTv6 edge attachment verification failed", "interface", index, "err", err)
	}

	return err
}

func (translator *Translator) checkEdgeAttachments(index int, configured bool) error {
	link, err := netlink.LinkByIndex(index)
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		return nil
	}

	if err != nil {
		slog.Warn("npt: read edge interface failed", "interface", index, "err", err)

		return fmt.Errorf("read NPTv6 edge interface %d: %w", index, err)
	}

	for _, direction := range []Direction{Ingress, Egress} {
		filters, err := netlink.FilterList(link, filterParent(direction))
		if err != nil {
			slog.Warn("npt: list edge filters failed", "interface", index, "err", err)

			return fmt.Errorf("inspect NPTv6 edge attachments: %w", err)
		}

		for _, filter := range filters {
			if !ownedFilter(filter, direction) {
				continue
			}

			if !configured {
				slog.Warn("npt: obsolete edge attachment found", "interface", index)

				return fmt.Errorf("interface %d: %w", index, errObsoleteAttachment)
			}

			program := translator.objects.NptIngress
			if direction == Egress {
				program = translator.objects.NptEgress
			}

			if err := readFilter(link, direction, program); err != nil {
				slog.Warn("npt: verify edge attachment failed", "interface", index, "err", err)

				return fmt.Errorf("verify relevant NPTv6 attachment: %w", err)
			}
		}
	}

	return nil
}

func policyDoesNotUseEdge(policy nptPolicy, address netip.Addr) error {
	if policy.Count > uint32(len(policy.Pairs)) {
		return errInvalidPolicyPairCount
	}

	for _, pair := range policy.Pairs[:policy.Count] {
		if pair.ExternalBits > ipv6MaxPrefixBits || pair.InternalBits > ipv6MaxPrefixBits ||
			int(pair.SourceCount) > len(pair.SourceExceptions) ||
			int(pair.DestinationCount) > len(pair.DestinationExceptions) {
			return errInvalidPolicyPair
		}

		for _, exception := range pair.SourceExceptions[:pair.SourceCount] {
			if netip.AddrFrom16(exception) == address {
				slog.Warn("npt: source exception uses edge", "address", address)

				return fmt.Errorf("%w: %s", errSourceExceptionUsesEdge, address)
			}
		}

		for _, exception := range pair.DestinationExceptions[:pair.DestinationCount] {
			if netip.AddrFrom16(exception) == address {
				slog.Warn("npt: destination exception uses edge", "address", address)

				return fmt.Errorf("%w: %s", errDestinationExceptionUsesEd, address)
			}
		}
	}

	return nil
}
