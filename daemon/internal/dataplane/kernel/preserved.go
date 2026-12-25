package kernel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/forwarding"
)

const (
	steerTableName = "mwan_steer"
	steerChainName = "prerouting"
)

// PreservedForwarding reports which address
// families still have steering rules in nftables.
//
// Callstack: start > bgp > [kernel check] > nft
//
// Called by:
//
//	BGPRunner.Start (service.go)
//
// Calls:
//   - readKernelSteerRules (preserved.go)
//   - preservedStateFromRules (preserved.go)
//
// What it does:
//  1. Reads rules in inet table mwan_steer,
//     chain prerouting via netlink.
//  2. Treats a missing table or chain as cold
//     start with neither family preserved.
//  3. Marks IPv4 and IPv6 independently from
//     each rule's nfproto match expression.
//
// Example:
//
//	After mwan-daemon restarts on a Linux gateway
//	with IPv4 and IPv6 steering rules in place,
//	returns IPv4 true and IPv6 true.
func (d Dataplane) PreservedForwarding(
	ctx context.Context,
) (forwarding.State, error) {
	reader := d.readRules
	if reader == nil {
		reader = readKernelSteerRules
	}

	rules, err := reader()
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return forwarding.State{IPv4: false, IPv6: false}, nil
		}

		slog.WarnContext(ctx, "daemon: check preserved kernel steering rules failed", "err", err)

		return forwarding.State{IPv4: false, IPv6: false}, fmt.Errorf(
			"read kernel steering rules: %w",
			err,
		)
	}

	return preservedStateFromRules(rules), nil
}

func readKernelSteerRules() ([]*nftables.Rule, error) {
	conn, err := nftables.New()
	if err != nil {
		slog.Warn("daemon: open nftables connection failed", "err", err)

		return nil, fmt.Errorf("open nftables connection: %w", err)
	}

	table := &nftables.Table{
		Name:   steerTableName,
		Family: nftables.TableFamilyINet,
	}
	chain := &nftables.Chain{
		Name:  steerChainName,
		Table: table,
	}

	rules, err := conn.GetRules(table, chain)
	if err != nil {
		if !errors.Is(err, unix.ENOENT) {
			slog.Warn(
				"daemon: read nftables steering rules failed",
				"table",
				steerTableName,
				"chain",
				steerChainName,
				"err",
				err,
			)
		}

		return nil, fmt.Errorf("get rules for %s/%s: %w", steerTableName, steerChainName, err)
	}

	return rules, nil
}

func preservedStateFromRules(rules []*nftables.Rule) forwarding.State {
	state := forwarding.State{IPv4: false, IPv6: false}

	for _, rule := range rules {
		if rule == nil {
			continue
		}

		ipv4, ipv6 := ruleNFProto(rule.Exprs)
		if ipv4 {
			state.IPv4 = true
		}

		if ipv6 {
			state.IPv6 = true
		}

		if state.IPv4 && state.IPv6 {
			return state
		}
	}

	return state
}

func ruleNFProto(exprs []expr.Any) (bool, bool) {
	var ipv4, ipv6 bool

	for idx := 0; idx+1 < len(exprs); idx++ {
		meta, isMeta := exprs[idx].(*expr.Meta)
		if !isMeta || meta.Key != expr.MetaKeyNFPROTO {
			continue
		}

		cmp, isCmp := exprs[idx+1].(*expr.Cmp)
		if !isCmp || cmp.Op != expr.CmpOpEq || cmp.Register != meta.Register ||
			len(cmp.Data) != 1 {
			continue
		}

		switch cmp.Data[0] {
		case byte(unix.NFPROTO_IPV4):
			ipv4 = true
		case byte(unix.NFPROTO_IPV6):
			ipv6 = true
		}
	}

	return ipv4, ipv6
}
