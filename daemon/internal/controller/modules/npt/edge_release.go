package npt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/npt/bpf"
	"goodkind.io/mwan/daemon/internal/netif"
)

func edgeLinkCurrent(record controller.NPTEdgeRecord) bool {
	link, err := netlink.LinkByIndex(record.InterfaceIndex)

	return err == nil && link.Attrs().Name == record.Interface &&
		netif.LinkMatchesIdentity(link, record.InterfaceIndex, record.LinkIdentity)
}

func (m *Module) markDesiredEdges(desired map[controller.NPTEdgeRecord]bool, wan WAN, cidr string) {
	if m.Env.NPTAddresses == nil {
		return
	}

	for _, record := range m.Env.NPTAddresses.Recorded() {
		if record.ConnectionID == wan.ID && record.Interface == wan.Iface &&
			(cidr == "" || record.Prefix.String() == cidr) &&
			edgeLinkCurrent(record) {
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
	policies []bpf.InterfacePolicy,
	resolved map[string][]resolvedAddressMapping,
	rules desiredRules,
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
	errUnreadableNFTRule        = errors.New("managed NPT chain contains an unreadable rule")
	errUnrecognizedNFTRule      = errors.New(
		"managed NPT chain contains an unrecognized relevant rule",
	)
	errManagedChainUsesEdge = errors.New("managed NPT chain still uses edge")
)

func (m *Module) verifyAddressRelease(
	ctx context.Context,
	log *slog.Logger,
	record controller.NPTEdgeRecord,
	ready bool,
	policies []bpf.InterfacePolicy,
	mappings []resolvedAddressMapping,
	rules desiredRules,
) error {
	if err := verifyReleaseNAT(ctx, log, record, ready, mappings, rules); err != nil {
		return err
	}

	indices := []int{record.InterfaceIndex}

	for _, iface := range m.cfg.InternalInterfaces {
		internal, err := netlink.LinkByName(iface)
		if err != nil {
			return fmt.Errorf(
				"inspect NPT internal interface %s before edge release: %w",
				iface,
				err,
			)
		}

		indices = append(indices, internal.Attrs().Index)
	}

	reader, ok := m.translator.(interface {
		VerifyAddressRelease(indices []int, address netip.Addr, policies []bpf.InterfacePolicy) error
	})
	if !ok {
		return errEdgeReleaseUnsupported
	}

	if err := reader.VerifyAddressRelease(indices, record.Prefix.Addr(), policies); err != nil {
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

func verifyReleaseNAT(
	ctx context.Context,
	log *slog.Logger,
	record controller.NPTEdgeRecord,
	ready bool,
	mappings []resolvedAddressMapping,
	rules desiredRules,
) error {
	address := record.Prefix.Addr()

	for _, mapping := range mappings {
		if mapping.Delivery != interfaceintent.DeliveryRouted || mapping.External != address {
			continue
		}

		live, err := RenderTable(ctx, log)
		if err != nil {
			return err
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

	return verifyNFTEdgeUnused(ctx, record)
}

func verifyNFTEdgeUnused(ctx context.Context, record controller.NPTEdgeRecord) error {
	err := checkNFTEdgeUnused(ctx, record)
	if err != nil {
		slog.WarnContext(
			ctx,
			"NPT edge translation inspection failed",
			"connection",
			record.ConnectionID,
			"err",
			err,
		)
	}

	return err
}

func checkNFTEdgeUnused(ctx context.Context, record controller.NPTEdgeRecord) error {
	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "npt: edge translation inspection cancelled", "err", err)

		return fmt.Errorf("inspect NPT edge translation: %w", err)
	}

	conn, err := nftables.New()
	if err != nil {
		slog.WarnContext(ctx, "npt: open nftables inspection failed", "err", err)

		return fmt.Errorf("open NPT edge translation inspection: %w", err)
	}

	table := &nftables.Table{Family: nftables.TableFamilyIPv6, Name: NATTableName}

	for _, name := range []string{preroutingChain, postroutingChain} {
		rules, err := conn.GetRules(table, &nftables.Chain{Name: name, Table: table})
		if err != nil && isNFTObjectMissing(err) {
			continue
		}

		if err != nil {
			slog.WarnContext(ctx, "npt: inspect managed chain failed", "chain", name, "err", err)

			return fmt.Errorf("inspect managed NPT chain %s: %w", name, err)
		}

		for _, rule := range rules {
			if rule == nil {
				return fmt.Errorf("chain %s: %w", name, errUnreadableNFTRule)
			}

			_, iface, matched := decodeInterfaceMatch(ifaceNameByIndex, rule.Exprs)
			if matched && iface != record.Interface {
				continue
			}

			decoded, ok := decodeRule(ifaceNameByIndex, rule.Exprs)
			if !ok {
				return fmt.Errorf("chain %s: %w", name, errUnrecognizedNFTRule)
			}

			// Masquerade selects a source from current interface addresses.
			if decoded.Op == opMasquerade {
				continue
			}

			address := record.Prefix.Addr()
			if decoded.Match.Contains(address) || decoded.ToAddr == address ||
				decoded.ToPfx.Contains(address) {
				return fmt.Errorf("chain %s edge %s: %w", name, address, errManagedChainUsesEdge)
			}
		}
	}

	return nil
}
