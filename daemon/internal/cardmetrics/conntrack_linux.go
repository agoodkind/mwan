//go:build linux

package cardmetrics

// Linux netfilter conntrack netlink collector dumps active flows via
// github.com/ti-mo/conntrack without invoking conntrack-tools or ovs-appctl.
//
// Example:
//
//	Input:  configuredLimit 65536 and natPortLimit 64512
//	Output: ConntrackMetrics summarizing all active kernel conntrack tuples

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/ti-mo/conntrack"
)

// CollectConntrack dumps the Linux netfilter conntrack table over netlink and
// aggregates counts per family, zone, IPv6 destinations, and NAT ports.
//
// Example:
//
//	Input:  context with timeout, conntrackLimit 65536, natPortLimit 64512
//	Output: ConntrackMetrics snapshot or wrapped netlink error
func CollectConntrack(
	ctx context.Context,
	configuredLimit *uint32,
	natPortLimit *uint32,
) (*ConntrackMetrics, error) {
	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "cardmetrics: conntrack read canceled", "err", err)

		return nil, fmt.Errorf("conntrack read canceled: %w", err)
	}

	conn, err := conntrack.Dial(nil)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: dial conntrack netlink failed", "err", err)

		return nil, fmt.Errorf("dial conntrack netlink: %w", err)
	}

	defer func() { _ = conn.Close() }()

	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	flows, err := conn.Dump(nil)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: dump conntrack table failed", "err", err)

		return nil, fmt.Errorf("dump conntrack table: %w", err)
	}

	tuples := make([]ConntrackTuple, 0, len(flows))

	for _, flow := range flows {
		var tuple ConntrackTuple
		tuple.Zone = flow.Zone
		tuple.OrigSrc = flow.TupleOrig.IP.SourceAddress
		tuple.OrigDst = flow.TupleOrig.IP.DestinationAddress
		tuple.ReplyDst = flow.TupleReply.IP.DestinationAddress
		tuple.ReplyDstPort = flow.TupleReply.Proto.DestinationPort
		tuples = append(tuples, tuple)
	}

	return AggregateConntrackTuples(tuples, configuredLimit, natPortLimit), nil
}
