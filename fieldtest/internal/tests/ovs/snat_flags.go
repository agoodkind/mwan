package ovs

// Conntrack NAT flags scenario (MWAN-800) proves
// OVS-DOCA honors persistent, random, and hash
// ct/nat actions on BlueField-2 hardware at MTU
// 1500 and MTU 1600.
//
// The persistent check restarts ovs-vswitchd to
// catch regressions where conntrack hashes with a
// per-restart random basis instead of 0 (MWAN-886).
//
// Example:
//
//	Running ovs-ct-nat-flags replays 32 UDP tuples
//	to port 48611 before and after an ovs-vswitchd
//	restart, checks 32/32 identical public IPv4
//	addresses, exercises 32 persistent TCP, 32
//	random TCP, and 256-port hash UDP flows across
//	203.0.113.10..203.0.113.13, rejects 4 invalid
//	configs, and verifies >= 90% DOCA offload.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ovs_ct_nat_flags_network.json
var ovsCTNATFlagsNetworkJSON []byte

const (
	ovsCTNATFlagsID = "ovs-ct-nat-flags"

	natFlagsPersistentFlow = "ct(commit,zone=4,nat(src=203.0.113.10-203.0.113.13:43000-43255,persistent)"
	natFlagsRandomFlow     = "ct(commit,zone=4,nat(src=203.0.113.10-203.0.113.13:43000-43255,random)"
	natFlagsHashFlow       = "ct(commit,zone=4,nat(src=203.0.113.10-203.0.113.13:43000-43255,hash)"

	natFlagsMinIP          = "203.0.113.10"
	natFlagsMaxIP          = "203.0.113.13"
	natFlagsPortMin        = 43000
	natFlagsPortMax        = 43255
	natFlagsPersistentPort = 48600
	natFlagsRandomPort     = 48601
	natFlagsHashUDPPort    = 48610
	portCTNATFlagsProbeV4  = 48620
	portCTNATFlagsISPV4    = 48621
	portCTNATFlagsProbeV6  = 48622
	portCTNATFlagsISPV6    = 48623
	portCTNATFlagsProbeIn  = 48624
	portCTNATFlagsISPIn    = 48625
	natFlagsTCPConns       = 32
	natFlagsPersistSrcBase = 26000
	natFlagsRandomSrcBase  = 26100
	natFlagsHashSrcBase    = 26200
	natFlagsPassStride     = 1000
	natFlagsUDPSockets     = 256
	natFlagsUDPDuration    = 3 * time.Second
	natFlagsUDPConcurrency = 4
	natFlagsUDPReplyLimit  = 2 * time.Second
	natFlagsTCPTimeout     = 5 * time.Second
	natFlagsMinSpreadIPs   = 2
)

var (
	errNATFlagsFlowMissing = errors.New(
		"OVS flow dump missing expected ct/nat persistent, random, or hash action",
	)
	errNATFlagsTCPFailed = errors.New("active TCP pool through ct/nat flag rule failed")
	errNATFlagsNoSpread  = errors.New(
		"random or hash NAT allocated fewer than two distinct public IPv4 addresses",
	)
	errNATFlagsUDPFailed = errors.New(
		"UDP echo burst through ct/nat hash rule had timeouts or zero replies",
	)
	errNATFlagsVariantBuild  = errors.New("failed to build invalid ct/nat flags config variant")
	errNATFlagsCheckAccepted = errors.New(
		"mwan-daemon check-network accepted ct/nat flag without direction",
	)
)

// CTNATFlags builds the ovs-ct-nat-flags scenario
// covering persistent restart stability, random
// and hash pool spread, and invalid flag rejection.
//
// Callstack: cli > tests > [ovs-ct-nat-flags]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - newCTNATFlagsAction (snat_flags.go)
//
// What it does:
//  1. Installs a single-ISP OVS-DOCA config with
//     four table-21 NAT rules over 203.0.113.10..13
//     and ports 43000..43255.
//  2. Sets ActionBeforeTraffic and WatchAfterAction
//     so the intentional ovs-vswitchd restart inside
//     Action completes before steady-state route
//     watching and zero-loss dual-stack streams run.
//  3. Verifies 32/32 persistent UDP restart match,
//     TCP/UDP pool bounds, 4 invalid config
//     rejections, and >= 90% DOCA hardware offload.
//
// Example:
//
//	On patched doca-openvswitch 3.6.1000-1+mwan1,
//	both MTU 1500 and MTU 1600 retain 32/32 public
//	IPv4 mappings across restart with 0 stream loss.
func CTNATFlags() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id:          ovsCTNATFlagsID,
		summary:     "Verify persistent addresses across ovs-vswitchd restart and check random and hash rules",
		networkJSON: ovsCTNATFlagsNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams: dualStackSpec{
			namePrefix:    "",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portCTNATFlagsProbeV4,
			portISPV4:     portCTNATFlagsISPV4,
			portProbeV6:   portCTNATFlagsProbeV6,
			portISPV6:     portCTNATFlagsISPV6,
			portProbeV6In: portCTNATFlagsProbeIn,
			portISPV6In:   portCTNATFlagsISPIn,
		},
		action: newCTNATFlagsAction(),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true

	return testCase
}

func newCTNATFlagsAction() func(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	var pass uint16

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		passOffset := pass * natFlagsPassStride
		pass++

		return verifyCTNATFlagsPass(ctx, host, gatewayClient, passOffset)
	}
}

func verifyCTNATFlagsPass(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	passOffset uint16,
) error {
	if err := checkNATFlagFlowsInstalled(ctx, gatewayClient); err != nil {
		return err
	}

	before, after, err := replayPersistentUDP(ctx, host, gatewayClient, passOffset)
	if err != nil {
		return err
	}

	if err := verifyPersistentTCPPool(ctx, host, gatewayClient, passOffset); err != nil {
		return err
	}

	if err := verifyRandomTCPPool(ctx, host, gatewayClient, passOffset); err != nil {
		return err
	}

	if err := verifyHashUDPBurst(ctx, host, gatewayClient, passOffset); err != nil {
		return err
	}

	if err := checkInvalidNATFlagsRejected(ctx, gatewayClient); err != nil {
		return err
	}

	return comparePersistentMappings(before, after)
}

func checkNATFlagFlowsInstalled(ctx context.Context, gatewayClient runner.Gateway) error {
	raw, err := gatewayClient.DumpFlows(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error("dump OpenFlow flows for ct/nat flags failed", "err", err)

		return fmt.Errorf("dump OpenFlow flows on %s: %w", ovsBridgeNameMWAN, err)
	}

	for _, want := range []string{
		natFlagsPersistentFlow,
		natFlagsRandomFlow,
		natFlagsHashFlow,
	} {
		if !strings.Contains(raw, want) {
			slog.Error(
				"OpenFlow dump missing expected ct/nat flag action",
				"want",
				want,
				"err",
				errNATFlagsFlowMissing,
			)

			return fmt.Errorf("%w: want %q", errNATFlagsFlowMissing, want)
		}
	}

	if !hasReplayRule(raw) {
		return fmt.Errorf("%w: persistent UDP rule for port %d", errNATFlagsFlowMissing, replayPort)
	}

	slog.Info("verified OpenFlow persistent, random, and hash ct/nat actions installed")

	return nil
}

func verifyPersistentTCPPool(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	passOffset uint16,
) error {
	baseSrc := natFlagsPersistSrcBase + passOffset
	maxSrc := baseSrc + natFlagsTCPConns - 1
	report, err := runFlagTCPPool(ctx, host, natFlagsPersistentPort, baseSrc)
	if err != nil {
		return err
	}

	uniqueObserved, err := validateFlagTCPObservedIPs("persistent", report)
	if err != nil {
		return err
	}

	summary, err := dumpAndValidateFlagConntrack(
		ctx,
		gatewayClient,
		"tcp",
		natFlagsPersistentPort,
		baseSrc,
		maxSrc,
		natFlagsTCPConns,
	)
	if err != nil {
		return err
	}

	slog.Info(
		"verified persistent TCP pool through ct/nat persistent rule",
		"connections",
		report.Succeeded,
		"ct_entries",
		summary.MatchedEntries,
		"unique_observed_ips",
		uniqueObserved,
		"unique_nat_ips",
		summary.UniqueNATIPs,
		"unique_nat_ports",
		summary.UniqueNATPorts,
		"min_nat_port",
		summary.MinNATPort,
		"max_nat_port",
		summary.MaxNATPort,
	)

	return nil
}

func verifyRandomTCPPool(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	passOffset uint16,
) error {
	baseSrc := natFlagsRandomSrcBase + passOffset
	maxSrc := baseSrc + natFlagsTCPConns - 1
	report, err := runFlagTCPPool(ctx, host, natFlagsRandomPort, baseSrc)
	if err != nil {
		return err
	}

	uniqueObserved, err := validateFlagTCPObservedIPs("random", report)
	if err != nil {
		return err
	}

	if uniqueObserved < natFlagsMinSpreadIPs {
		slog.Error(
			"random TCP pool used fewer than two public IPv4 addresses",
			"unique_observed_ips",
			uniqueObserved,
			"err",
			errNATFlagsNoSpread,
		)

		return fmt.Errorf(
			"%w: random observed_ips=%d want>=%d",
			errNATFlagsNoSpread,
			uniqueObserved,
			natFlagsMinSpreadIPs,
		)
	}

	summary, err := dumpAndValidateFlagConntrack(
		ctx,
		gatewayClient,
		"tcp",
		natFlagsRandomPort,
		baseSrc,
		maxSrc,
		natFlagsTCPConns,
	)
	if err != nil {
		return err
	}

	if summary.UniqueNATIPs < natFlagsMinSpreadIPs {
		slog.Error(
			"random zone-4 conntrack used fewer than two public IPs",
			"unique_nat_ips",
			summary.UniqueNATIPs,
			"err",
			errNATFlagsNoSpread,
		)

		return fmt.Errorf(
			"%w: random ct_unique_nat_ips=%d want>=%d",
			errNATFlagsNoSpread,
			summary.UniqueNATIPs,
			natFlagsMinSpreadIPs,
		)
	}

	slog.Info(
		"verified random TCP pool distributed across multiple public IPv4 addresses",
		"connections",
		report.Succeeded,
		"ct_entries",
		summary.MatchedEntries,
		"unique_nat_ips",
		summary.UniqueNATIPs,
		"unique_nat_ports",
		summary.UniqueNATPorts,
		"min_nat_port",
		summary.MinNATPort,
		"max_nat_port",
		summary.MaxNATPort,
	)

	return nil
}

func runFlagTCPPool(
	ctx context.Context,
	host runner.Host,
	dstPort uint16,
	baseSrc uint16,
) (runner.ActiveTCPReport, error) {
	dst := netip.AddrPortFrom(netip.MustParseAddr(speedServerIP), dstPort)
	pool, err := host.OpenActiveTCP(
		ctx,
		runner.ActiveTCPSpec{
			SendNS:      probeNamespace,
			RecvNS:      ispNamespace,
			SrcIP:       netip.MustParseAddr("10.0.0.2"),
			Dst:         dst,
			ListenAddr:  dst,
			BaseSrcPort: baseSrc,
			Connections: natFlagsTCPConns,
			DialTimeout: natFlagsTCPTimeout,
			IOTimeout:   natFlagsTCPTimeout,
		},
	)
	if err != nil {
		slog.Error("open active TCP pool for ct/nat flag failed", "dst_port", dstPort, "err", err)

		return runner.ActiveTCPReport{}, fmt.Errorf("open active TCP pool on %d: %w", dstPort, err)
	}

	defer func() {
		_ = pool.Close()
	}()

	report, err := pool.ProbeEcho(ctx)
	if err != nil {
		slog.Error("probe active TCP pool for ct/nat flag failed", "dst_port", dstPort, "err", err)

		return runner.ActiveTCPReport{}, fmt.Errorf("probe active TCP pool on %d: %w", dstPort, err)
	}

	return report, nil
}

func validateFlagTCPObservedIPs(flagName string, report runner.ActiveTCPReport) (int, error) {
	minIP := netip.MustParseAddr(natFlagsMinIP)
	maxIP := netip.MustParseAddr(natFlagsMaxIP)

	if report.Succeeded != natFlagsTCPConns || report.Failed != 0 ||
		len(report.ObservedSrcIPs) != natFlagsTCPConns {
		slog.Error(
			"active TCP echo probe failed under ct/nat flag",
			"flag",
			flagName,
			"succeeded",
			report.Succeeded,
			"failed",
			report.Failed,
			"observed_ips",
			len(report.ObservedSrcIPs),
			"err",
			errNATFlagsTCPFailed,
		)

		return 0, fmt.Errorf(
			"%w (%s): succeeded=%d failed=%d observed=%d",
			errNATFlagsTCPFailed,
			flagName,
			report.Succeeded,
			report.Failed,
			len(report.ObservedSrcIPs),
		)
	}

	unique := make(map[netip.Addr]struct{})

	for _, addr := range report.ObservedSrcIPs {
		if !ipv4InRange(addr, minIP, maxIP) {
			slog.Error(
				"active TCP peer source IP fell outside configured NAT range",
				"flag",
				flagName,
				"observed_ip",
				addr,
				"err",
				errCTForceNATOutOfRange,
			)

			return 0, fmt.Errorf(
				"%w (%s): observed TCP src=%s outside %s..%s",
				errCTForceNATOutOfRange,
				flagName,
				addr,
				minIP,
				maxIP,
			)
		}

		unique[addr.Unmap()] = struct{}{}
	}

	return len(unique), nil
}

func verifyHashUDPBurst(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	passOffset uint16,
) error {
	baseSrc := natFlagsHashSrcBase + passOffset
	maxSrc := baseSrc + natFlagsUDPSockets - 1

	report, err := host.RunUDPEchoBurst(
		ctx,
		runner.UDPEchoBurstSpec{
			SendNS:      probeNamespace,
			RecvNS:      ispNamespace,
			ExtraRecvNS: nil,
			SrcIP:       netip.MustParseAddr("10.0.0.2"),
			Dst: netip.AddrPortFrom(
				netip.MustParseAddr(speedServerIP),
				natFlagsHashUDPPort,
			),
			ListenAddr:   netip.AddrPort{},
			BaseSrcPort:  baseSrc,
			MaxSrcPort:   maxSrc,
			Duration:     natFlagsUDPDuration,
			Concurrency:  natFlagsUDPConcurrency,
			ReplyTimeout: natFlagsUDPReplyLimit,
		},
	)
	if err != nil {
		slog.Error("run UDP echo burst through ct/nat hash rule failed", "err", err)

		return fmt.Errorf("run hash UDP echo burst: %w", err)
	}

	if report.Replied == 0 || report.TimedOut > 0 {
		slog.Error(
			"UDP echo burst through ct/nat hash rule lost replies",
			"attempted",
			report.Attempted,
			"replied",
			report.Replied,
			"timed_out",
			report.TimedOut,
			"err",
			errNATFlagsUDPFailed,
		)

		return fmt.Errorf(
			"%w: attempted=%d replied=%d timed_out=%d",
			errNATFlagsUDPFailed,
			report.Attempted,
			report.Replied,
			report.TimedOut,
		)
	}

	return checkHashUDPConntrack(ctx, gatewayClient, baseSrc, maxSrc, report)
}

func checkHashUDPConntrack(
	ctx context.Context,
	gatewayClient runner.Gateway,
	baseSrc uint16,
	maxSrc uint16,
	report runner.UDPEchoBurstReport,
) error {
	summary, err := dumpAndValidateFlagConntrack(
		ctx,
		gatewayClient,
		"udp",
		natFlagsHashUDPPort,
		baseSrc,
		maxSrc,
		natFlagsUDPSockets,
	)
	if err != nil {
		return err
	}

	if summary.UniqueNATIPs < natFlagsMinSpreadIPs {
		slog.Error(
			"hash UDP burst used fewer than two public IPv4 addresses",
			"unique_nat_ips",
			summary.UniqueNATIPs,
			"err",
			errNATFlagsNoSpread,
		)

		return fmt.Errorf(
			"%w: hash ct_unique_nat_ips=%d want>=%d",
			errNATFlagsNoSpread,
			summary.UniqueNATIPs,
			natFlagsMinSpreadIPs,
		)
	}

	slog.Info(
		"verified hash UDP echo burst through ct/nat hash rule",
		"replied",
		report.Replied,
		"replies_per_sec",
		report.RepliesPerSec,
		"ct_entries",
		summary.MatchedEntries,
		"unique_nat_ips",
		summary.UniqueNATIPs,
		"min_nat_port",
		summary.MinNATPort,
		"max_nat_port",
		summary.MaxNATPort,
	)

	return nil
}

func dumpAndValidateFlagConntrack(
	ctx context.Context,
	gatewayClient runner.Gateway,
	proto string,
	dstPort uint16,
	minSrcPort uint16,
	maxSrcPort uint16,
	minEntries int,
) (CTRangeSummary, error) {
	dump, err := gatewayClient.DumpConntrack(ctx)
	if err != nil {
		slog.Error("dump zone-4 conntrack for ct/nat flag failed", "proto", proto, "err", err)

		return CTRangeSummary{}, fmt.Errorf("dump conntrack (%s:%d): %w", proto, dstPort, err)
	}

	return ValidateConntrackNATFlags(
		dump,
		proto,
		speedServerIP,
		dstPort,
		minSrcPort,
		maxSrcPort,
		minEntries,
		netip.MustParseAddr(natFlagsMinIP),
		netip.MustParseAddr(natFlagsMaxIP),
		natFlagsPortMin,
		natFlagsPortMax,
	)
}

// ValidateConntrackNATFlags checks zone-4 conntrack
// entries for one flag rule and enforces configured
// public IPv4 and translated port bounds.
//
// Callstack: cli > runner > tests > [ovs-ct-nat-flags]
//
// Called by:
//
//	dumpAndValidateFlagConntrack (snat_flags.go)
//	TestValidateConntrackNATFlags (snat_flags_test.go)
//
// What it does:
//  1. Filters conntrack output to zone 4, proto,
//     dstIP:dstPort, and client source ports in
//     [minSrcPort, maxSrcPort].
//  2. Fails if any reply address falls outside
//     [minIP, maxIP], any translated port falls
//     outside [minPort, maxPort], or fewer than
//     minEntries flows exist.
//
// Example:
//
//	If one TCP flow on dport=48600 translates to
//	port 43999 (above port-max 43255), this check
//	fails the test immediately with an out-of-range
//	port error.
func ValidateConntrackNATFlags(
	dump string,
	proto string,
	dstIP string,
	dstPort uint16,
	minSrcPort uint16,
	maxSrcPort uint16,
	minEntries int,
	minIP netip.Addr,
	maxIP netip.Addr,
	minPort uint16,
	maxPort uint16,
) (CTRangeSummary, error) {
	var summary CTRangeSummary

	natIPs := make(map[netip.Addr]struct{})
	natPorts := make(map[uint16]struct{})
	origPrefix := fmt.Sprintf("orig=(src=10.0.0.2,dst=%s,sport=", dstIP)
	origDport := fmt.Sprintf(",dport=%d)", dstPort)
	replyPrefix := fmt.Sprintf("reply=(src=%s,dst=", dstIP)

	for line := range strings.SplitSeq(dump, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, proto+",") ||
			!strings.Contains(trimmed, ",zone=4") ||
			!strings.Contains(trimmed, origDport) {
			continue
		}

		srcPort, ok := parseConntrackOrigSport(trimmed, origPrefix)
		if !ok || srcPort < minSrcPort || srcPort > maxSrcPort {
			continue
		}

		natIP, natPort, parsed := parseConntrackReplyNAT(trimmed, replyPrefix)
		if !parsed {
			continue
		}

		if !ipv4InRange(natIP, minIP, maxIP) || natPort < minPort || natPort > maxPort {
			return summary, outOfRangeConntrackError(
				proto,
				natIP,
				natPort,
				minIP,
				maxIP,
				minPort,
				maxPort,
			)
		}

		summary.MatchedEntries++
		natIPs[natIP] = struct{}{}
		natPorts[natPort] = struct{}{}
		if summary.MinNATPort == 0 || natPort < summary.MinNATPort {
			summary.MinNATPort = natPort
		}

		if natPort > summary.MaxNATPort {
			summary.MaxNATPort = natPort
		}
	}

	summary.UniqueNATIPs = len(natIPs)
	summary.UniqueNATPorts = len(natPorts)

	if summary.MatchedEntries < minEntries {
		slog.Error(
			"zone-4 conntrack dump had fewer matching flag entries than expected",
			"proto",
			proto,
			"dst_port",
			dstPort,
			"matched",
			summary.MatchedEntries,
			"want_min",
			minEntries,
			"err",
			errCTForceConntrackShort,
		)

		return summary, fmt.Errorf(
			"%w: proto=%s dport=%d matched=%d want>=%d",
			errCTForceConntrackShort,
			proto,
			dstPort,
			summary.MatchedEntries,
			minEntries,
		)
	}

	return summary, nil
}

func parseConntrackOrigSport(line string, origPrefix string) (uint16, bool) {
	_, rest, found := strings.Cut(line, origPrefix)
	if !found {
		return 0, false
	}

	portText, _, found := strings.Cut(rest, ",")
	if !found {
		return 0, false
	}

	portVal, err := strconv.ParseUint(portText, ctForceDecimalBase, ctForcePortBitSize)
	if err != nil {
		return 0, false
	}

	return uint16(portVal), true
}

func buildInvalidNATFlagsVariants(base []byte) ([]invalidIndirectVariant, error) {
	const (
		validNATBlock = "\"nat\": {\n" +
			"                    \"direction\": \"src\",\n" +
			"                    \"address\": \"203.0.113.10\",\n" +
			"                    \"address-end\": \"203.0.113.13\",\n" +
			"                    \"port-min\": 43000,\n" +
			"                    \"port-max\": 43255,\n" +
			"                    \"persistent\": true\n" +
			"                  }"
		persistentNoDir = "\"nat\": {\n" +
			"                    \"persistent\": true\n" +
			"                  }"
		randomNoDir = "\"nat\": {\n" +
			"                    \"random\": true\n" +
			"                  }"
		hashNoDir = "\"nat\": {\n" +
			"                    \"hash\": true\n" +
			"                  }"
		randomAndHash = "\"nat\": {\n" +
			"                    \"direction\": \"src\",\n" +
			"                    \"address\": \"203.0.113.10\",\n" +
			"                    \"address-end\": \"203.0.113.13\",\n" +
			"                    \"port-min\": 43000,\n" +
			"                    \"port-max\": 43255,\n" +
			"                    \"random\": true,\n" +
			"                    \"hash\": true\n" +
			"                  }"
	)

	text := string(base)
	if !strings.Contains(text, validNATBlock) {
		return nil, errNATFlagsVariantBuild
	}

	return []invalidIndirectVariant{
		{
			name:    "persistent-without-direction",
			payload: []byte(strings.Replace(text, validNATBlock, persistentNoDir, 1)),
		},
		{
			name:    "random-without-direction",
			payload: []byte(strings.Replace(text, validNATBlock, randomNoDir, 1)),
		},
		{
			name:    "hash-without-direction",
			payload: []byte(strings.Replace(text, validNATBlock, hashNoDir, 1)),
		},
		{
			name:    "random-and-hash-together",
			payload: []byte(strings.Replace(text, validNATBlock, randomAndHash, 1)),
		},
	}, nil
}

func checkInvalidNATFlagsRejected(
	ctx context.Context,
	gatewayClient runner.Gateway,
) error {
	variants, err := buildInvalidNATFlagsVariants(ovsCTNATFlagsNetworkJSON)
	if err != nil {
		slog.Error("build invalid ct/nat flags variants failed", "err", err)

		return err
	}

	return verifyInvalidWatchVariantsRejected(
		ctx,
		gatewayClient,
		variants,
		errNATFlagsCheckAccepted,
		"ct/nat flags",
	)
}
