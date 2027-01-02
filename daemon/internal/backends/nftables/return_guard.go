package nftables

import (
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"

	"goodkind.io/mwan/core/kernel/steering"
)

const (
	// Values from linux/netfilter/nf_conntrack_common.h.
	ctSourceNAT      = 1 << 4
	ctDestinationNAT = 1 << 5
	ctOriginal       = 0
	ctReply          = 1
)

func returnTrafficGuardExprs(rule steering.Rule) []expr.Any {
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
	if rule.ReturnTraffic == steering.ReturnNPTDestination {
		expressions = append(
			expressions,
			prefixMatchExprs(rule.Source, ipv6DaddrOffset, ipv6AddrLen, ipv6AddrBits)...,
		)

		return append(expressions, &expr.Verdict{Kind: expr.VerdictDrop})
	}

	mask, direction := uint32(ctDestinationNAT), byte(ctOriginal)
	if rule.ReturnTraffic == steering.ReturnSNATReply {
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
