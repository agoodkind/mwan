//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/daemon/internal/netif"
)

var (
	errManagedFilterNoBPFProgram = errors.New("managed NPTv6 filter has no BPF program")
	errObsoletePrefixUsesEdge    = errors.New("obsolete NPTv6 prefix still uses edge")
	errUnknownProgramIdentity    = errors.New(
		"kernel did not report a known NPTv6 program identity",
	)
	errUnmatchedOwnedProgram = errors.New(
		"owned NPTv6 filter program matches no program this translator or its pinned predecessor loaded",
	)
)

func (translator *Translator) verifySurvivingEdgeReferences(
	indices []int,
	address netip.Addr,
	desired map[int]preparedPolicy,
) error {
	err := translator.checkSurvivingEdgeReferences(indices, address, desired)
	if err != nil {
		slog.Warn("Surviving NPTv6 edge inspection failed", "edge", address, "err", err)
	}

	return err
}

func (translator *Translator) checkSurvivingEdgeReferences(
	indices []int,
	address netip.Addr,
	desired map[int]preparedPolicy,
) error {
	iterator := translator.objects.Policies.Iterate()
	var key uint32

	var policy nptPolicy
	for iterator.Next(&key, &policy) {
		if slices.Contains(indices, int(key)) {
			continue
		}

		if err := verifySurvivingEdgePolicy(int(key), policy, address, desired); err != nil {
			return err
		}
	}

	if err := iterator.Err(); err != nil {
		slog.Warn("npt: iterate surviving policy keys failed", "err", err)

		return fmt.Errorf("inspect surviving NPTv6 policy keys: %w", err)
	}

	links, err := netif.LinkList()
	if err != nil {
		slog.Warn("npt: list surviving interfaces failed", "err", err)

		return fmt.Errorf("inspect surviving NPTv6 interfaces: %w", err)
	}

	for _, link := range links {
		for _, direction := range []Direction{Ingress, Egress} {
			filters, err := netlink.FilterList(link, filterParent(direction))
			if err != nil {
				slog.Warn(
					"npt: list surviving filters failed",
					"interface",
					link.Attrs().Index,
					"err",
					err,
				)

				return fmt.Errorf(
					"inspect surviving NPTv6 attachments on interface %d: %w",
					link.Attrs().Index,
					err,
				)
			}

			for _, filter := range filters {
				if !ownedFilter(filter, direction) {
					continue
				}

				attached, ok := filter.(*netlink.BpfFilter)
				if !ok {
					slog.Warn(
						"npt: managed filter lacks BPF program",
						"interface",
						link.Attrs().Index,
					)

					return fmt.Errorf(
						"interface %d: %w",
						link.Attrs().Index,
						errManagedFilterNoBPFProgram,
					)
				}

				if err := translator.verifyAttachedEdgePolicy(
					link.Attrs().Index,
					attached.Id,
					address,
					desired,
				); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func verifySurvivingEdgePolicy(
	index int,
	policy nptPolicy,
	address netip.Addr,
	desired map[int]preparedPolicy,
) error {
	err := checkSurvivingEdgePolicy(index, policy, address, desired)
	if err != nil {
		slog.Warn(
			"Surviving NPTv6 policy references an obsolete edge",
			"interface",
			index,
			"edge",
			address,
			"err",
			err,
		)
	}

	return err
}

func checkSurvivingEdgePolicy(
	index int,
	policy nptPolicy,
	address netip.Addr,
	desired map[int]preparedPolicy,
) error {
	if expected, configured := desired[index]; configured && policy == expected.value {
		return nil
	}

	if err := policyDoesNotUseEdge(policy, address); err != nil {
		slog.Warn("npt: surviving policy uses edge", "interface", index, "err", err)

		return fmt.Errorf("interface %d surviving policy: %w", index, err)
	}

	for _, pair := range policy.Pairs[:policy.Count] {
		external := netip.PrefixFrom(netip.AddrFrom16(pair.External), int(pair.ExternalBits))
		if external.Contains(address) {
			slog.Warn("npt: obsolete prefix uses edge", "interface", index, "address", address)

			return fmt.Errorf("interface %d: %w %s", index, errObsoletePrefixUsesEdge, address)
		}
	}

	return nil
}

// Only the current programs and one previous pinned generation have known
// policy maps. An unmatched owned filter must block edge release until
// Reconcile removes the filter.
func (translator *Translator) policiesForProgram(programID int) (*ebpf.Map, error) {
	policies, err := translator.lookupPoliciesForProgram(programID)
	if err != nil {
		slog.Warn(
			"Attached NPTv6 program has no known policy map",
			"program",
			programID,
			"err",
			err,
		)
	}

	return policies, err
}

func (translator *Translator) lookupPoliciesForProgram(programID int) (*ebpf.Map, error) {
	generations := []*nptObjects{&translator.objects}
	if translator.previous != nil {
		generations = append(generations, translator.previous)
	}

	for _, generation := range generations {
		for _, program := range []*ebpf.Program{generation.NptIngress, generation.NptEgress} {
			info, err := program.Info()
			if err != nil {
				slog.Warn("npt: inspect known program failed", "err", err)

				return nil, fmt.Errorf("inspect known NPTv6 program: %w", err)
			}

			knownID, available := info.ID()
			if !available {
				return nil, errUnknownProgramIdentity
			}

			if int(knownID) == programID {
				return generation.Policies, nil
			}
		}
	}

	slog.Warn("npt: attached program has no known policy map", "program", programID)

	return nil, fmt.Errorf("program %d: %w", programID, errUnmatchedOwnedProgram)
}

func (translator *Translator) verifyAttachedEdgePolicy(
	index int,
	programID int,
	address netip.Addr,
	desired map[int]preparedPolicy,
) error {
	err := translator.checkAttachedEdgePolicy(index, programID, address, desired)
	if err != nil {
		slog.Warn(
			"Attached NPTv6 policy inspection failed",
			"interface",
			index,
			"program",
			programID,
			"err",
			err,
		)
	}

	return err
}

func (translator *Translator) checkAttachedEdgePolicy(
	index int,
	programID int,
	address netip.Addr,
	desired map[int]preparedPolicy,
) error {
	policies, err := translator.policiesForProgram(programID)
	if err != nil {
		slog.Warn("npt: lookup policies for program failed", "interface", index, "err", err)

		return fmt.Errorf("interface %d: %w", index, err)
	}

	key, err := interfaceKey(index)
	if err != nil {
		return err
	}

	var policy nptPolicy
	if err := policies.Lookup(key, &policy); errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	} else if err != nil {
		slog.Warn("npt: read attached policy failed", "interface", index, "err", err)

		return fmt.Errorf("read attached NPTv6 policy on interface %d: %w", index, err)
	}

	return verifySurvivingEdgePolicy(index, policy, address, desired)
}
