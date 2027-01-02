package ovs

// Persistent UDP replay verifies that ovs-vswitchd
// assigns identical public IPv4 addresses to 32
// client tuples before and after a full switch
// restart (MWAN-800, MWAN-886).
//
// UDP lets the sender reuse client ports 28000..31
// right after restart without TCP TIME_WAIT
// collisions. Right after RestartOVS, a queued BGP
// withdraw and re-announce can briefly drop the
// default route during TCP retransmit backoff, so
// only the post-restart burst tolerates transient
// send timeouts while pre-restart replay and
// steady-state streams require zero loss.
//
// Example:
//
//	Client 10.0.0.2:28000 sending to
//	198.51.100.2:48611 maps to 203.0.113.13 before
//	ovs-vswitchd restarts and still maps to
//	203.0.113.13 on a fresh conntrack entry after
//	restart, even when its NAT port changes.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	replayPort  = 48611
	replayBase  = 28000
	replayCount = 32
)

var errPersistentMapping = errors.New("persistent NAT address verification failed")

type replayMappings map[uint16]netip.Addr

func replayPersistentUDP(
	ctx context.Context,
	host runner.Host,
	client runner.Gateway,
	offset uint16,
) (replayMappings, replayMappings, error) {
	base := replayBase + offset
	before, err := samplePersistentUDP(ctx, host, client, base, false)
	if err != nil {
		slog.Error("before restart", "err", err)

		return nil, nil, fmt.Errorf("before restart: %w", err)
	}

	if err := client.RestartOVS(ctx); err != nil {
		slog.Error("restart ovs-vswitchd", "err", err)

		return nil, nil, fmt.Errorf("restart ovs-vswitchd: %w", err)
	}

	if err := waitOpenFlowCondition(
		ctx,
		client,
		"restore persistent UDP rule after ovs-vswitchd restart",
		defaultBGPFlowTiming(),
		hasReplayRule,
	); err != nil {
		return nil, nil, err
	}

	if err := client.WaitHealthy(ctx); err != nil {
		slog.Error("gateway health after restart", "err", err)

		return nil, nil, fmt.Errorf("gateway health after restart: %w", err)
	}

	if err := waitBGPEstablished(
		ctx,
		client,
		"ovs-vswitchd restart",
		defaultBinaryUpgradeTiming(),
	); err != nil {
		return nil, nil, err
	}

	if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("0.0.0.0/0")); err != nil {
		slog.Error("IPv4 route after restart", "err", err)

		return nil, nil, fmt.Errorf("IPv4 route after restart: %w", err)
	}

	if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("::/0")); err != nil {
		slog.Error("IPv6 route after restart", "err", err)

		return nil, nil, fmt.Errorf("IPv6 route after restart: %w", err)
	}

	if err := checkNATFlagFlowsInstalled(ctx, client); err != nil {
		return nil, nil, err
	}

	ports := []string{phyPortWAN, phyPortLAN}
	start, err := client.PortPhyCounters(ctx, ports)
	if err != nil {
		slog.Error("read initial wire counters", "err", err)

		return nil, nil, fmt.Errorf("read initial wire counters: %w", err)
	}

	after, err := samplePersistentUDP(ctx, host, client, base, true)
	if err != nil {
		slog.Error("after restart", "err", err)

		if after != nil {
			err = errors.Join(err, comparePersistentMappings(before, after))
		}

		return nil, nil, fmt.Errorf("after restart: %w", err)
	}

	if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("0.0.0.0/0")); err != nil {
		slog.Error("IPv4 route after replay", "err", err)

		return nil, nil, fmt.Errorf("IPv4 route after replay: %w", err)
	}

	end, err := client.PortPhyCounters(ctx, ports)
	if err != nil {
		slog.Error("read final wire counters", "err", err)

		return nil, nil, fmt.Errorf("read final wire counters: %w", err)
	}

	return before, after, verifyReplayCounters(ports, start, end)
}

func verifyReplayCounters(
	ports []string,
	start map[string]runner.PortPhyCounters,
	end map[string]runner.PortPhyCounters,
) error {
	transmitted := make(map[string]uint64)

	for _, port := range ports {
		initial, final, lookupErr := lookupPortSnapshot(start, end, port)
		if lookupErr != nil {
			return lookupErr
		}

		txDelta, _, diffErr := diffPhyPort(port, initial, final)
		if diffErr != nil {
			return diffErr
		}

		if txDelta < replayCount {
			slog.Error("persistent mapping check failed", "err", errPersistentMapping)

			return fmt.Errorf(
				"%w: %s transmitted only %d packets",
				errPersistentMapping,
				port,
				txDelta,
			)
		}

		transmitted[port] = txDelta
	}

	slog.Info("physical packets during replay", "tx_packets_phy", transmitted)

	return nil
}

func hasReplayRule(dump string) bool {
	return hasOpenFlowRule(dump, "table=21,", "udp", "tp_dst=48611", natFlagsPersistentFlow)
}

func samplePersistentUDP(
	ctx context.Context,
	host runner.Host,
	client runner.Gateway,
	base uint16,
	allowRestartBlip bool,
) (replayMappings, error) {
	dump, err := client.DumpConntrack(ctx)
	if err != nil {
		slog.Error("inspect existing UDP mappings", "err", err)

		return nil, fmt.Errorf("inspect existing UDP mappings: %w", err)
	}

	existing, err := parseReplayMappings(dump, base)
	if err != nil {
		return nil, err
	}

	if len(existing) != 0 {
		slog.Error("stale UDP mappings before replay", "err", errPersistentMapping)

		return nil, fmt.Errorf(
			"%w: found %d stale UDP mappings",
			errPersistentMapping,
			len(existing),
		)
	}

	dst := netip.AddrPortFrom(netip.MustParseAddr(speedServerIP), replayPort)
	report, err := host.RunUDPEchoBurst(
		ctx,
		runner.UDPEchoBurstSpec{
			SendNS:       probeNamespace,
			RecvNS:       ispNamespace,
			ExtraRecvNS:  nil,
			SrcIP:        netip.MustParseAddr("10.0.0.2"),
			Dst:          dst,
			ListenAddr:   netip.AddrPort{},
			BaseSrcPort:  base,
			MaxSrcPort:   base + replayCount - 1,
			Duration:     natFlagsUDPDuration,
			Concurrency:  1, // Complete each echo before reusing a client port.
			ReplyTimeout: natFlagsUDPReplyLimit,
		},
	)
	if err != nil {
		slog.Error("persistent UDP echo", "err", err)

		return nil, fmt.Errorf("persistent UDP echo: %w", err)
	}

	dump, err = client.DumpConntrack(ctx)
	if err != nil {
		slog.Error("inspect fresh UDP mappings", "err", err)

		return nil, fmt.Errorf("inspect fresh UDP mappings: %w", err)
	}

	mappings, err := parseReplayMappings(dump, base)
	if err != nil {
		return nil, err
	}

	if len(mappings) != replayCount {
		slog.Error("incomplete UDP mappings after replay", "err", errPersistentMapping)

		return nil, fmt.Errorf(
			"%w: found %d of %d tuples",
			errPersistentMapping,
			len(mappings),
			replayCount,
		)
	}

	slog.Info(
		"observed fresh persistent UDP translations",
		"replies",
		report.Replied,
		"timed_out",
		report.TimedOut,
		"mappings",
		mappings,
	)

	if report.Replied < replayCount ||
		(!allowRestartBlip && (report.TimedOut != 0 || report.Replied != report.Attempted)) {
		slog.Error("UDP echo", "err", errPersistentMapping)

		return mappings, fmt.Errorf("%w: UDP echo %+v", errPersistentMapping, report)
	}

	return mappings, nil
}

func parseReplayMappings(dump string, base uint16) (replayMappings, error) {
	const prefix = "udp,orig=(src=10.0.0.2,dst=" + speedServerIP + ",sport="
	const reply = "reply=(src=" + speedServerIP + ",dst="

	mappings := make(replayMappings)

	for line := range strings.SplitSeq(dump, "\n") {
		entry := strings.TrimSpace(line)
		if !strings.HasPrefix(entry, prefix) || !strings.Contains(entry+",", ",zone=4,") {
			continue
		}

		orig, _, found := strings.Cut(entry, "),")
		if !found || !strings.HasSuffix(orig, ",dport=48611") {
			continue
		}

		port, parsed := parseConntrackOrigSport(entry, prefix)
		if !parsed || port < base || port >= base+replayCount {
			continue
		}

		addr, translated, valid := parseConntrackReplyNAT(entry, reply)
		if !valid || !ipv4InRange(
			addr,
			netip.MustParseAddr(natFlagsMinIP),
			netip.MustParseAddr(natFlagsMaxIP),
		) ||
			translated < natFlagsPortMin ||
			translated > natFlagsPortMax {
			slog.Error("invalid UDP translation", "err", errPersistentMapping)

			return nil, fmt.Errorf("%w: invalid translation for %s", errPersistentMapping, entry)
		}

		if _, duplicate := mappings[port]; duplicate {
			slog.Error("duplicate source port", "err", errPersistentMapping)

			return nil, fmt.Errorf("%w: duplicate source port %d", errPersistentMapping, port)
		}

		mappings[port] = addr
	}

	return mappings, nil
}

func comparePersistentMappings(before, after replayMappings) error {
	matched := 0

	for port, addr := range before {
		if addr == after[port] {
			matched++
		}
	}

	slog.Info(
		"compared public addresses after ovs-vswitchd restart",
		"matched",
		matched,
		"total",
		len(before),
	)

	if matched != replayCount || len(before) != replayCount || len(after) != replayCount {
		slog.Error("persistent mapping check failed", "err", errPersistentMapping)

		return fmt.Errorf(
			"%w: %d of %d addresses matched after restart",
			errPersistentMapping,
			matched,
			replayCount,
		)
	}

	return nil
}
