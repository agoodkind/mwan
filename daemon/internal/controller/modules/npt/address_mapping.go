package npt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/nptpolicy"
)

var errMappingAddressAuthority = errors.New("NPT address authority is unavailable")

type mappingResolutionError string

func (err mappingResolutionError) Error() string { return string(err) }

type resolvedAddressMapping struct {
	Name      string
	Internal  netip.Addr
	External  netip.Addr
	Direction config.AddressMappingDirection
	Delivery  interfaceintent.AddressDelivery
}

func resolveAddressMappings(mappings []config.IPv6AddressMapping, externalPrefix netip.Prefix) (
	[]resolvedAddressMapping,
	error,
) {
	if err := config.ValidateIPv6AddressMappings(mappings, externalPrefix); err != nil {
		return nil, mappingResolutionError(err.Error())
	}

	resolved := make([]resolvedAddressMapping, 0, len(mappings))
	for _, mapping := range mappings {
		external, err := mapping.ResolveExternal(externalPrefix)
		if err != nil {
			return nil, mappingResolutionError(err.Error())
		}

		if !external.IsValid() {
			return nil, mappingResolutionError(
				fmt.Sprintf("address mapping %q requires an external prefix", mapping.Name),
			)
		}

		resolved = append(
			resolved,
			resolvedAddressMapping{
				Name:      mapping.Name,
				Internal:  mapping.Internal,
				External:  external,
				Direction: mapping.Direction,
				Delivery:  mapping.Delivery,
			},
		)
	}

	return resolved, nil
}

func mappingExceptions(pair *nptpolicy.PrefixPair, mappings []resolvedAddressMapping) {
	for _, mapping := range mappings {
		// WAN ingress runs before conntrack, including replies to outbound SNAT.
		pair.DestinationExceptions = appendUnique(pair.DestinationExceptions, mapping.External)
		if mapping.Direction != config.AddressMappingInbound {
			pair.SourceExceptions = appendUnique(pair.SourceExceptions, mapping.Internal)
		}

		// WAN egress runs after conntrack. An overlapping prefix must not
		// translate the source again after SNAT or reverse DNAT.
		if pair.Internal.Contains(mapping.External) {
			pair.SourceExceptions = appendUnique(pair.SourceExceptions, mapping.External)
		}
	}
}

func appendUnique(addresses []netip.Addr, address netip.Addr) []netip.Addr {
	if slices.Contains(addresses, address) {
		return addresses
	}

	return append(addresses, address)
}

func (m *Module) localWANExceptions(
	ctx context.Context,
	log *slog.Logger,
	wan WAN,
	pair *nptpolicy.PrefixPair,
) error {
	addresses, err := m.listAddrs(ctx, log, wan.Iface)
	if err != nil {
		log.WarnContext(
			ctx,
			"list IPv6 addresses for NPT exceptions",
			"iface",
			wan.Iface,
			"err",
			err,
		)

		return fmt.Errorf("list local IPv6 addresses on %s: %w", wan.Iface, err)
	}

	for _, current := range addresses {
		prefix, err := netip.ParsePrefix(current.CIDR)
		if err != nil || current.Family != "inet6" ||
			current.Flags&netif.IFAFDADFailed != 0 || m.journaledEdge(wan.Iface, prefix.Addr()) {
			continue
		}

		if pair.External.Contains(prefix.Addr()) {
			pair.DestinationExceptions = appendUnique(pair.DestinationExceptions, prefix.Addr())
		}

		if pair.Internal.Contains(prefix.Addr()) {
			pair.SourceExceptions = appendUnique(pair.SourceExceptions, prefix.Addr())
		}
	}

	return nil
}

func (m *Module) ensureMappingAddresses(
	ctx context.Context,
	log *slog.Logger,
	wan WAN,
	mappings []resolvedAddressMapping,
	desired map[controller.NPTEdgeRecord]bool,
) error {
	seen := make(map[netip.Addr]bool)

	for _, mapping := range mappings {
		if mapping.Delivery != interfaceintent.DeliveryLocal || seen[mapping.External] {
			continue
		}

		seen[mapping.External] = true
		if m.Env == nil || m.Env.NPTAddresses == nil {
			return fmt.Errorf("address mapping %q: %w", mapping.Name, errMappingAddressAuthority)
		}

		prefix := netip.PrefixFrom(mapping.External, mapping.External.BitLen())
		record, err := m.Env.NPTAddresses.Ensure(
			ctx,
			log,
			controller.NPTEdgeRequest{
				ConnectionID: wan.ID,
				Interface:    wan.Iface,
				Prefix:       prefix,
			},
		)
		if err != nil {
			m.markDesiredEdges(desired, wan, prefix.String())
			log.WarnContext(
				ctx,
				"verify local IPv6 mapping address",
				"mapping",
				mapping.Name,
				"err",
				err,
			)

			return fmt.Errorf("address mapping %q on %s: %w", mapping.Name, wan.Iface, err)
		}

		if record.Prefix.IsValid() {
			desired[record] = true
		}
	}

	return nil
}
