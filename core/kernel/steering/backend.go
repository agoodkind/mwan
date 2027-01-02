package steering

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/netstate"
)

const (
	// TableName is the nftables inet table owned by steering.
	TableName = "mwan_steer"
	// ChainName is the prerouting chain owned by steering.
	ChainName = "prerouting"
	// GuardChainName is the forward guard chain owned by steering.
	GuardChainName = "forward"

	// NFProtoIPv4 matches Linux NFPROTO_IPV4.
	NFProtoIPv4 uint8 = 2
	// NFProtoIPv6 matches Linux NFPROTO_IPV6.
	NFProtoIPv6 uint8 = 10

	nftFamilyINet uint8 = 1
)

const (
	rtTableMain = 254
)

var errBackendRequired = errors.New("steering: backend is required")

// ReturnTrafficMatch classifies return-traffic guard rules.
type ReturnTrafficMatch uint8

const (
	// ReturnTrafficNone marks a regular steering or egress-guard rule.
	ReturnTrafficNone ReturnTrafficMatch = iota
	// ReturnDNATOriginal matches original-direction DNAT return traffic.
	ReturnDNATOriginal
	// ReturnSNATReply matches reply-direction SNAT return traffic.
	ReturnSNATReply
	// ReturnNPTDestination matches NPTv6 translated destination traffic.
	ReturnNPTDestination
)

// Backend supplies nftables rule application and
// internal IPv6 route reads for core/kernel/steering.
type Backend interface {
	ApplyRules(ctx context.Context, log *slog.Logger, rules []Rule) error
	ListInternalIPv6Routes(
		ctx context.Context,
		log *slog.Logger,
		iface string,
	) (map[netip.Prefix]netstate.CurrentRoute, error)
}

func appendReturnTrafficGuards(
	rules []Rule,
	member Member,
	internalInterfaces []string,
) []Rule {
	policy := member.TranslationV6
	if policy == nil || policy.Mode != config.TranslationNPTv6 || policy.NPT == nil {
		return rules
	}

	guard := Rule{
		IifName:         member.Iface,
		Family:          0,
		Source:          policy.NPT.InternalPrefix,
		DSCP:            nil,
		Mode:            "",
		Assign:          Balancer{Mark: 0, Modulus: 0, Slots: nil},
		MatchMark:       0,
		InternalOutputs: internalInterfaces,
		DropIface:       "",
		AllowedMarks:    nil,
		ReturnTraffic:   ReturnNPTDestination,
	}
	rules = append(rules, guard)
	guard.Source = netip.PrefixFrom(netip.IPv6Unspecified(), 0)

	for _, direction := range [...]ReturnTrafficMatch{ReturnDNATOriginal, ReturnSNATReply} {
		guard.ReturnTraffic = direction
		rules = append(rules, guard)
	}

	return rules
}
