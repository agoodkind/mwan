package ovs

// Lease binding provides the IPv6 prefix translation compiler with the current
// external prefix for mappings that use DHCPv6 prefix delegation. For example,
// it can select the first /64 of a delegated /56 for a connection's mapping.

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"

	"goodkind.io/mwan/daemon/internal/config"
)

func (v leaseValues) resolveMappings(
	ctx context.Context,
	mappings map[string]config.NPTv6Translation,
) (map[string]config.NPTv6Translation, map[string]OmittedRule) {
	resolved := maps.Clone(mappings)
	var omitted map[string]OmittedRule

	for connectionID, mapping := range mappings {
		if mapping.ExternalSource != config.PrefixDelegated {
			continue
		}

		prefix, omitRule, ok := v.externalPrefix(ctx, connectionID, mapping)
		mapping.ExternalPrefix = prefix
		resolved[connectionID] = mapping
		if !ok {
			if omitted == nil {
				omitted = make(map[string]OmittedRule)
			}

			omitted[connectionID] = omitRule
		}
	}

	return resolved, omitted
}

func (v leaseValues) externalPrefix(
	ctx context.Context,
	connectionID string,
	mapping config.NPTv6Translation,
) (netip.Prefix, OmittedRule, bool) {
	var zeroOmit OmittedRule

	prefix, err := v.assignment(ipv6Delegation, connectionID)
	if err != nil {
		slog.WarnContext(
			ctx,
			"NPTv6 delegated prefix unavailable",
			"connection",
			connectionID,
			"err",
			err,
		)

		state := v.classifyMissingLease(ipv6Delegation, connectionID)
		reason := OmitReasonNoPrefix
		if unavailable, ok := errors.AsType[unavailableLeaseError](err); ok {
			state = unavailable.state
			reason = unavailable.omitReason
		}

		return netip.Prefix{}, OmittedRule{
			Rule:       "nptv6:" + connectionID,
			Connection: connectionID,
			Family:     familyIPv6Name,
			Reason:     reason,
			State:      state,
			flowCookie: 0,
			flowTable:  0,
			groupID:    0,
			bucketID:   0,
			isBucket:   false,
			isMapping:  true,
		}, false
	}

	bits := mapping.InternalPrefix.Bits()
	if mapping.ExpectedPrefix.IsValid() {
		bits = mapping.ExpectedPrefix.Bits()
	}

	if prefix.Bits() > bits {
		slog.WarnContext(
			ctx,
			"Delegated IPv6 prefix is too small for NPTv6",
			"connection",
			connectionID,
			"prefix",
			prefix,
			"required_bits",
			bits,
		)

		return netip.Prefix{}, OmittedRule{
			Rule:       "nptv6:" + connectionID,
			Connection: connectionID,
			Family:     familyIPv6Name,
			Reason:     OmitReasonPrefixTooSmall,
			State:      LiveValueWithdrawn,
			flowCookie: 0,
			flowTable:  0,
			groupID:    0,
			bucketID:   0,
			isBucket:   false,
			isMapping:  true,
		}, false
	}

	return netip.PrefixFrom(prefix.Addr(), bits).Masked(), zeroOmit, true
}
