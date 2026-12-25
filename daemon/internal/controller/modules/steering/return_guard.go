package steering

import (
	"net/netip"

	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"

	"goodkind.io/mwan/daemon/internal/config"
)

type returnTrafficMatch uint8

const (
	returnDNATOriginal returnTrafficMatch = iota + 1
	returnSNATReply
	returnNPTDestination

	// Values from linux/netfilter/nf_conntrack_common.h.
	ctSourceNAT      = 1 << 4
	ctDestinationNAT = 1 << 5
	ctOriginal       = 0
	ctReply          = 1
)

func appendReturnTrafficGuards(
	rules []steerRule,
	member Member,
	internalInterfaces []string,
) []steerRule {
	policy := member.TranslationV6
	if policy == nil || policy.Mode != config.TranslationNPTv6 || policy.NPT == nil {
		return rules
	}

	guard := steerRule{
		IifName:         member.Iface,
		Family:          0,
		Source:          policy.NPT.InternalPrefix,
		DSCP:            nil,
		Mode:            "",
		Assign:          balancer{Mark: 0, Modulus: 0, Slots: nil},
		MatchMark:       0,
		InternalOutputs: internalInterfaces,
		DropIface:       "",
		AllowedMarks:    nil,
		ReturnTraffic:   returnNPTDestination,
	}
	rules = append(rules, guard)
	guard.Source = netip.PrefixFrom(netip.IPv6Unspecified(), 0)

	for _, direction := range [...]returnTrafficMatch{returnDNATOriginal, returnSNATReply} {
		guard.ReturnTraffic = direction
		rules = append(rules, guard)
	}

	return rules
}

func returnTrafficGuardExprs(rule steerRule) []expr.Any {
	expressions := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(rule.IifName)},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
	}
	for _, iface := range rule.InternalOutputs {
		expressions = append(
			expressions,
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifname(iface)},
		)
	}

	expressions = append(expressions, familyMatchExprs(ruleFamily(rule))...)
	if rule.ReturnTraffic == returnNPTDestination {
		expressions = append(
			expressions,
			prefixMatchExprs(rule.Source, ipv6DaddrOffset, ipv6AddrLen, ipv6AddrBits)...,
		)

		return append(expressions, &expr.Verdict{Kind: expr.VerdictDrop})
	}

	mask, direction := uint32(ctDestinationNAT), byte(ctOriginal)
	if rule.ReturnTraffic == returnSNATReply {
		mask, direction = ctSourceNAT, ctReply
	}

	return append(
		expressions,
		&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{direction}},
		&expr.Ct{Key: expr.CtKeySTATUS, Register: 1},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            ctStateLen,
			Mask:           binaryutil.NativeEndian.PutUint32(mask),
			Xor:            binaryutil.NativeEndian.PutUint32(0),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		&expr.Verdict{Kind: expr.VerdictDrop},
	)
}
