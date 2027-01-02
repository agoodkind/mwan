package npt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/interfaceintent"
)

func (m *Module) edgeLinkCurrent(record controller.NPTEdgeRecord) bool {
	matched, err := m.backend.LinkMatchesIdentity(
		record.InterfaceIndex,
		record.Interface,
		record.LinkIdentity,
	)

	return err == nil && matched
}

func (m *Module) markDesiredEdges(desired map[controller.NPTEdgeRecord]bool, wan WAN, cidr string) {
	if m.Env.NPTAddresses == nil {
		return
	}

	for _, record := range m.Env.NPTAddresses.Recorded() {
		if record.ConnectionID == wan.ID && record.Interface == wan.Iface &&
			(cidr == "" || record.Prefix.String() == cidr) &&
			m.edgeLinkCurrent(record) {
			desired[record] = true
		}
	}
}

func (m *Module) markRecoveringEdges(desired map[controller.NPTEdgeRecord]bool, wan WAN) {
	if m.Env.NPTAddresses == nil {
		return
	}

	for _, record := range m.Env.NPTAddresses.Recorded() {
		if record.ConnectionID == wan.ID && record.Interface == wan.Iface &&
			m.Env.NPTAddresses.RetainDuringRecovery(record) {
			desired[record] = true
		}
	}
}

func (m *Module) journaledEdge(iface string, address netip.Addr) bool {
	if m.Env == nil || m.Env.NPTAddresses == nil {
		return false
	}

	for _, record := range m.Env.NPTAddresses.Recorded() {
		if record.Interface == iface && record.Prefix.Addr() == address {
			return true
		}
	}

	return false
}

func (m *Module) releaseObsoleteEdges(
	ctx context.Context,
	log *slog.Logger,
	desired map[controller.NPTEdgeRecord]bool,
	ready map[string]bool,
	policies []InterfacePolicy,
	resolved map[string][]resolvedAddressMapping,
	rules DesiredRules,
) error {
	if m.Env == nil || m.Env.NPTAddresses == nil {
		return nil
	}

	var failures error

	for _, record := range m.Env.NPTAddresses.Recorded() {
		if desired[record] {
			continue
		}

		connection := record.ConnectionID.String()
		if err := m.verifyAddressRelease(
			ctx,
			log,
			record,
			ready[connection],
			policies,
			resolved[connection],
			rules,
		); err != nil {
			ready[connection] = false
			failures = errors.Join(failures, err)

			continue
		}

		if err := m.Env.NPTAddresses.Release(
			ctx,
			log,
			[]controller.NPTEdgeRecord{record},
		); err != nil {
			ready[record.ConnectionID.String()] = false
			failures = errors.Join(failures, err)
		} else if m.Env.RequestReconcile != nil {
			m.Env.RequestReconcile("NPT edge journal cleanup completed")
		}
	}

	return failures
}

var (
	errMappingReleaseUnverified = errors.New("address mapping is not verified for routed delivery")
	errEdgeReleaseUnsupported   = errors.New("NPT translator cannot verify edge release")
)

func (m *Module) verifyAddressRelease(
	ctx context.Context,
	log *slog.Logger,
	record controller.NPTEdgeRecord,
	ready bool,
	policies []InterfacePolicy,
	mappings []resolvedAddressMapping,
	rules DesiredRules,
) error {
	if err := m.verifyReleaseNAT(ctx, log, record, ready, mappings, rules); err != nil {
		return err
	}

	indices := []int{record.InterfaceIndex}

	for _, iface := range m.cfg.InternalInterfaces {
		internalIndex, err := m.backend.LinkIndexByName(iface)
		if err != nil {
			return fmt.Errorf(
				"inspect NPT internal interface %s before edge release: %w",
				iface,
				err,
			)
		}

		indices = append(indices, internalIndex)
	}

	if m.translator == nil {
		return errEdgeReleaseUnsupported
	}

	if err := m.translator.VerifyAddressRelease(
		indices,
		record.Prefix.Addr(),
		policies,
	); err != nil {
		log.WarnContext(
			ctx,
			"verify NPT policies before release",
			"address",
			record.Prefix,
			"err",
			err,
		)

		return fmt.Errorf("inspect NPT policies before releasing %s: %w", record.Prefix, err)
	}

	return nil
}

func (m *Module) verifyReleaseNAT(
	ctx context.Context,
	log *slog.Logger,
	record controller.NPTEdgeRecord,
	ready bool,
	mappings []resolvedAddressMapping,
	rules DesiredRules,
) error {
	address := record.Prefix.Addr()

	for _, mapping := range mappings {
		if mapping.Delivery != interfaceintent.DeliveryRouted || mapping.External != address {
			continue
		}

		live, err := m.backend.RenderTable(ctx, log)
		if err != nil {
			return fmt.Errorf("render NPT table before release: %w", err)
		}

		if !ready || !live.matchesMappingRules(record.Interface, rules) {
			log.WarnContext(
				ctx,
				"NPT mapping address release is unverified",
				"address",
				record.Prefix,
			)

			return fmt.Errorf("%s: %w", record.Prefix, errMappingReleaseUnverified)
		}

		return nil
	}

	if err := m.backend.VerifyNFTEdgeUnused(ctx, record); err != nil {
		return fmt.Errorf("verify NPT edge unused: %w", err)
	}

	return nil
}
