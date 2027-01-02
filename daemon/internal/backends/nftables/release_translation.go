package nftables

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/nftables"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/kernel/npt"
)

var (
	errUnreadableNFTRule    = errors.New("unreadable nftables rule")
	errUnrecognizedNFTRule  = errors.New("unrecognized nftables rule")
	errManagedChainUsesEdge = errors.New("managed NPT chain still references edge address")
)

// VerifyNFTEdgeUnused checks that no live rule in ip6 mwan_npt still references
// the given NPT edge record's address.
//
// Callstack: npt > edge_release > [nftables] > netlink
//
// Called by:
//
//	core/kernel/npt edge release verification.
//
// What it does:
//  1. Reads prerouting and postrouting chains in ip6 mwan_npt.
//  2. Fails if any non-masquerade rule still matches or targets the edge IP.
//
// Example:
//
//	record 2001:db8:beef::1/128 absent from ip6 mwan_npt -> nil error
func VerifyNFTEdgeUnused(ctx context.Context, record controller.NPTEdgeRecord) error {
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

	table := &nftables.Table{Family: nftables.TableFamilyIPv6, Name: npt.NATTableName}

	for _, name := range []string{npt.PreroutingChain, npt.PostroutingChain} {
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
			if decoded.Op == npt.OpMasquerade {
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
