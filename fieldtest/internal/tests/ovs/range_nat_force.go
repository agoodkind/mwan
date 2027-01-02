package ovs

// Conntrack force and NAT range scenario (MWAN-799) verifies that mwan-daemon
// installs ct(commit,force,zone=4,nat(src=203.0.113.10-203.0.113.13:42000-42127)),
// that OVS-DOCA translates active TCP and UDP flows across the configured
// multi-IP address range and custom port bounds with >= 90% hardware offload
// at MTU 1500 and MTU 1600, and that check-network rejects invalid NAT range
// configurations.
//
// Example:
//
//	Running ovs-ct-force-and-nat-range opens 32 TCP echo connections and a
//	5-second 32-socket UDP echo burst from probe (10.0.0.2) to isp
//	(198.51.100.2), confirms every zone-4 conntrack entry translates into
//	203.0.113.10..203.0.113.13 and ports 42000..42127 with >= 2 distinct
//	NAT IPs, zero timeouts, and >= 90% OVS-DOCA hardware offload.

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

//go:embed configs/ovs_ct_force_nat_range_network.json
var ovsCTForceNATRangeNetworkJSON []byte

const (
	ovsCTForceAndNATRangeID = "ovs-ct-force-and-nat-range"

	ctForceFlowAction = "ct(commit,force,zone=4,nat(src=203.0.113.10-203.0.113.13:42000-42127)"

	ctForceNATMinIP         = "203.0.113.10"
	ctForceNATMaxIP         = "203.0.113.13"
	ctForceNATPortMin       = 42000
	ctForceNATPortMax       = 42127
	ctForceTCPConns         = 32
	ctForceTCPBaseSrc       = 24000
	ctForceTCPDstPort       = 48500
	ctForceTCPPassStride    = 300
	ctForceTCPDialTimeout   = 5 * time.Second
	ctForceTCPIOTimeout     = 5 * time.Second
	ctForceUDPBaseSrc       = 25000
	ctForceUDPSockets       = 256
	ctForceUDPDstPort       = 48510
	ctForceUDPDuration      = 3 * time.Second
	ctForceUDPConcurrency   = 4
	ctForceUDPReplyTimeout  = 2 * time.Second
	ctForceMinDistinctNATIP = 2
	ctForceDecimalBase      = 10
	ctForcePortBitSize      = 16
)

var (
	errCTForceFlowMissing = errors.New(
		"OVS flow dump missing ct(commit,force,...) with configured NAT IP and port range",
	)
	errCTForceTCPFailed     = errors.New("active TCP pool through ct/force NAT range failed")
	errCTForceNATOutOfRange = errors.New(
		"translated NAT IP or port fell outside configured address-end or port-min/port-max bounds",
	)
	errCTForceSingleNATIP = errors.New(
		"NAT address range allocated fewer than two distinct public IPv4 addresses",
	)
	errCTForceConntrackShort = errors.New(
		"zone-4 conntrack dump contained fewer entries than active connections",
	)
	errCTForceUDPFailed = errors.New(
		"UDP echo burst through ct/force NAT range had timeouts or zero replies",
	)
	errCTForceVariantBuild  = errors.New("failed to build invalid ct/nat range config variant")
	errCTForceCheckAccepted = errors.New(
		"mwan-daemon check-network accepted invalid ct/nat range config",
	)
)

// CTRangeSummary holds parsed zone-4 conntrack
// NAT address and port bounds for one protocol.
type CTRangeSummary struct {
	MatchedEntries int
	UniqueNATIPs   int
	UniqueNATPorts int
	MinNATPort     uint16
	MaxNATPort     uint16
}

// CTForceAndNATRange returns the
// ovs-ct-force-and-nat-range P0 scenario
// definition (MWAN-799).
//
// Callstack: cli > tests > [ovs-ct-force-and-nat-range]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - speedGatewayPorts (udp_both_ways.go)
//   - defaultOffloadCheck (streams.go)
//   - newCTForceAndNATRangeAction (range_nat_force.go)
//
// What it does:
//  1. Installs a single-ISP OVS-DOCA config
//     with ct/force=true, NAT address range
//     203.0.113.10..203.0.113.13, and custom
//     port bounds 42000..42127.
//  2. Verifies OpenFlow dump-flows renders
//     ct(commit,force,zone=4,nat(src=203.0.113.10-203.0.113.13:42000-42127)).
//  3. Runs 32 active TCP echo connections and a
//     5-second 32-socket UDP echo burst,
//     verifying every translated NAT IP and
//     port in live zone-4 conntrack entries
//     stays within the configured bounds.
//  4. Confirms check-network rejects invalid
//     NAT range variants with >= 90% hardware
//     offload and zero BGP route withdrawal at
//     MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ovs-ct-force-and-nat-range" and runs at
//	MTU 1500 and MTU 1600.
func CTForceAndNATRange() runner.Test {
	return runner.Test{
		ID: ovsCTForceAndNATRangeID,
		Summary: "Verify ct/force, ct/nat/address-end, and custom port-min/port-max " +
			"bounds on OVS-DOCA hardware",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ovsCTForceNATRangeNetworkJSON,
			ConfigTOML:  speedConfigTOML,
		},
		Ports:        speedGatewayPorts(),
		BIRDConfig:   speedBIRDConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  nil,
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newCTForceAndNATRangeAction(),
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func newCTForceAndNATRangeAction() func(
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
		passOffset := pass * ctForceTCPPassStride
		dstOffset := pass
		pass++

		return verifyCTForceNATRangePass(ctx, host, gatewayClient, passOffset, dstOffset)
	}
}

func verifyCTForceNATRangePass(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	passOffset uint16,
	dstOffset uint16,
) error {
	if err := checkCTForceFlowInstalled(ctx, gatewayClient); err != nil {
		return err
	}

	if err := verifyCTForceTCPPool(ctx, host, gatewayClient, passOffset, dstOffset); err != nil {
		return err
	}

	if err := verifyCTForceUDPBurst(ctx, host, gatewayClient, passOffset, dstOffset); err != nil {
		return err
	}

	if err := checkInvalidCTRangeRejected(ctx, gatewayClient); err != nil {
		return err
	}

	slog.Info("verified ct/force, address-end, and custom port-min/port-max bounds end to end")

	return nil
}

func checkCTForceFlowInstalled(ctx context.Context, gatewayClient runner.Gateway) error {
	raw, err := gatewayClient.DumpFlows(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error("dump OpenFlow flows for ct/force NAT range failed", "err", err)

		return fmt.Errorf("dump OpenFlow flows on %s: %w", ovsBridgeNameMWAN, err)
	}

	if !strings.Contains(raw, ctForceFlowAction) {
		slog.Error(
			"OpenFlow dump missing expected ct/force NAT range action",
			"want",
			ctForceFlowAction,
			"err",
			errCTForceFlowMissing,
		)

		return fmt.Errorf("%w: want %q", errCTForceFlowMissing, ctForceFlowAction)
	}

	slog.Info("verified OpenFlow ct/force NAT range action installed")

	return nil
}

func verifyCTForceTCPPool(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	passOffset uint16,
	dstOffset uint16,
) error {
	dstPort := ctForceTCPDstPort + dstOffset
	baseSrc := ctForceTCPBaseSrc + passOffset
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
			Connections: ctForceTCPConns,
			DialTimeout: ctForceTCPDialTimeout,
			IOTimeout:   ctForceTCPIOTimeout,
		},
	)
	if err != nil {
		slog.Error("open active TCP pool through ct/force NAT range failed", "err", err)

		return fmt.Errorf("open active TCP pool: %w", err)
	}

	defer func() {
		_ = pool.Close()
	}()

	report, err := pool.ProbeEcho(ctx)
	if err != nil {
		slog.Error("probe active TCP pool through ct/force NAT range failed", "err", err)

		return fmt.Errorf("probe active TCP pool: %w", err)
	}

	if err := validateActiveTCPNATIPs(report); err != nil {
		return err
	}

	return checkCTForceTCPConntrack(ctx, gatewayClient, dstPort, report.Succeeded)
}

func checkCTForceTCPConntrack(
	ctx context.Context,
	gatewayClient runner.Gateway,
	dstPort uint16,
	succeeded int,
) error {
	dump, err := gatewayClient.DumpConntrack(ctx)
	if err != nil {
		slog.Error("dump zone-4 conntrack for TCP NAT range failed", "err", err)

		return fmt.Errorf("dump conntrack for TCP NAT range: %w", err)
	}

	summary, err := ValidateConntrackNATRange(
		dump,
		"tcp",
		speedServerIP,
		dstPort,
		ctForceTCPConns,
		netip.MustParseAddr(ctForceNATMinIP),
		netip.MustParseAddr(ctForceNATMaxIP),
		ctForceNATPortMin,
		ctForceNATPortMax,
	)
	if err != nil {
		return err
	}

	if summary.UniqueNATIPs < ctForceMinDistinctNATIP {
		slog.Error(
			"TCP NAT address range used fewer than two distinct IPs",
			"unique_nat_ips",
			summary.UniqueNATIPs,
			"err",
			errCTForceSingleNATIP,
		)

		return fmt.Errorf(
			"%w: unique_nat_ips=%d want>=%d",
			errCTForceSingleNATIP,
			summary.UniqueNATIPs,
			ctForceMinDistinctNATIP,
		)
	}

	slog.Info(
		"verified active TCP connections through ct/force NAT range",
		"connections",
		succeeded,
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

func validateActiveTCPNATIPs(report runner.ActiveTCPReport) error {
	minIP := netip.MustParseAddr(ctForceNATMinIP)
	maxIP := netip.MustParseAddr(ctForceNATMaxIP)

	if report.Succeeded != ctForceTCPConns || report.Failed != 0 ||
		len(report.ObservedSrcIPs) != ctForceTCPConns {
		slog.Error(
			"active TCP echo probe failed under ct/force NAT range",
			"succeeded",
			report.Succeeded,
			"failed",
			report.Failed,
			"observed_ips",
			len(report.ObservedSrcIPs),
			"err",
			errCTForceTCPFailed,
		)

		return fmt.Errorf(
			"%w: succeeded=%d failed=%d observed=%d",
			errCTForceTCPFailed,
			report.Succeeded,
			report.Failed,
			len(report.ObservedSrcIPs),
		)
	}

	for _, addr := range report.ObservedSrcIPs {
		if !ipv4InRange(addr, minIP, maxIP) {
			slog.Error(
				"active TCP peer source IP fell outside configured NAT range",
				"observed_ip",
				addr,
				"min_ip",
				minIP,
				"max_ip",
				maxIP,
				"err",
				errCTForceNATOutOfRange,
			)

			return fmt.Errorf(
				"%w: observed TCP src=%s outside %s..%s",
				errCTForceNATOutOfRange,
				addr,
				minIP,
				maxIP,
			)
		}
	}

	return nil
}

func verifyCTForceUDPBurst(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	passOffset uint16,
	dstOffset uint16,
) error {
	dstPort := ctForceUDPDstPort + dstOffset
	baseSrc := ctForceUDPBaseSrc + passOffset

	report, err := host.RunUDPEchoBurst(
		ctx,
		runner.UDPEchoBurstSpec{
			SendNS:       probeNamespace,
			RecvNS:       ispNamespace,
			ExtraRecvNS:  nil,
			SrcIP:        netip.MustParseAddr("10.0.0.2"),
			Dst:          netip.AddrPortFrom(netip.MustParseAddr(speedServerIP), dstPort),
			ListenAddr:   netip.AddrPort{},
			BaseSrcPort:  baseSrc,
			MaxSrcPort:   baseSrc + ctForceUDPSockets - 1,
			Duration:     ctForceUDPDuration,
			Concurrency:  ctForceUDPConcurrency,
			ReplyTimeout: ctForceUDPReplyTimeout,
		},
	)
	if err != nil {
		slog.Error("run UDP echo burst through ct/force NAT range failed", "err", err)

		return fmt.Errorf("run UDP echo burst: %w", err)
	}

	if report.Replied == 0 || report.TimedOut > 0 {
		slog.Error(
			"UDP echo burst through ct/force NAT range lost replies",
			"attempted",
			report.Attempted,
			"replied",
			report.Replied,
			"timed_out",
			report.TimedOut,
			"err",
			errCTForceUDPFailed,
		)

		return fmt.Errorf(
			"%w: attempted=%d replied=%d timed_out=%d",
			errCTForceUDPFailed,
			report.Attempted,
			report.Replied,
			report.TimedOut,
		)
	}

	dump, err := gatewayClient.DumpConntrack(ctx)
	if err != nil {
		slog.Error("dump zone-4 conntrack for UDP NAT range failed", "err", err)

		return fmt.Errorf("dump conntrack for UDP NAT range: %w", err)
	}

	summary, err := ValidateConntrackNATRange(
		dump,
		"udp",
		speedServerIP,
		dstPort,
		1,
		netip.MustParseAddr(ctForceNATMinIP),
		netip.MustParseAddr(ctForceNATMaxIP),
		ctForceNATPortMin,
		ctForceNATPortMax,
	)
	if err != nil {
		return err
	}

	slog.Info(
		"verified UDP echo burst through ct/force NAT range",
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

// ValidateConntrackNATRange parses zone-4
// conntrack lines matching proto and dstIP:dstPort
// and verifies every translated NAT IP lies in
// [minIP, maxIP] and every translated NAT port
// lies in [minPort, maxPort].
//
// Callstack: cli > runner > tests > [ovs-ct-force-and-nat-range]
//
// Called by:
//
//	verifyCTForceTCPPool (range_nat_force.go)
//	verifyCTForceUDPBurst (range_nat_force.go)
//
// Example:
//
//	A zone=4 dump with 32 TCP entries replying to
//	203.0.113.10..13 and ports 42000..42127
//	returns CTRangeSummary with MatchedEntries=32.
func ValidateConntrackNATRange(
	dump string,
	proto string,
	dstIP string,
	dstPort uint16,
	minEntries int,
	minIP netip.Addr,
	maxIP netip.Addr,
	minPort uint16,
	maxPort uint16,
) (CTRangeSummary, error) {
	var summary CTRangeSummary

	natIPs := make(map[netip.Addr]struct{})
	natPorts := make(map[uint16]struct{})
	origPrefix := fmt.Sprintf("orig=(src=10.0.0.2,dst=%s,", dstIP)
	origDport := fmt.Sprintf(",dport=%d)", dstPort)
	replyPrefix := fmt.Sprintf("reply=(src=%s,dst=", dstIP)

	for line := range strings.SplitSeq(dump, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, proto+",") ||
			!strings.Contains(trimmed, ",zone=4") ||
			!strings.Contains(trimmed, origPrefix) ||
			!strings.Contains(trimmed, origDport) {
			continue
		}

		natIP, natPort, ok := parseConntrackReplyNAT(trimmed, replyPrefix)
		if !ok {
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
			"zone-4 conntrack dump had fewer matching entries than expected",
			"proto",
			proto,
			"matched",
			summary.MatchedEntries,
			"want_min",
			minEntries,
			"err",
			errCTForceConntrackShort,
		)

		return summary, fmt.Errorf(
			"%w: proto=%s matched=%d want>=%d",
			errCTForceConntrackShort,
			proto,
			summary.MatchedEntries,
			minEntries,
		)
	}

	return summary, nil
}

func outOfRangeConntrackError(
	proto string,
	natIP netip.Addr,
	natPort uint16,
	minIP netip.Addr,
	maxIP netip.Addr,
	minPort uint16,
	maxPort uint16,
) error {
	slog.Error(
		"zone-4 conntrack entry translated outside configured NAT range",
		"proto",
		proto,
		"nat_ip",
		natIP,
		"nat_port",
		natPort,
		"want_ip_min",
		minIP,
		"want_ip_max",
		maxIP,
		"want_port_min",
		minPort,
		"want_port_max",
		maxPort,
		"err",
		errCTForceNATOutOfRange,
	)

	return fmt.Errorf(
		"%w: %s nat=%s:%d outside %s..%s:%d..%d",
		errCTForceNATOutOfRange,
		proto,
		natIP,
		natPort,
		minIP,
		maxIP,
		minPort,
		maxPort,
	)
}

func parseConntrackReplyNAT(line string, replyPrefix string) (netip.Addr, uint16, bool) {
	_, rest, found := strings.Cut(line, replyPrefix)
	if !found {
		return netip.Addr{}, 0, false
	}

	body, _, found := strings.Cut(rest, ")")
	if !found {
		return netip.Addr{}, 0, false
	}

	ipText, tail, found := strings.Cut(body, ",")
	if !found {
		return netip.Addr{}, 0, false
	}

	addr, err := netip.ParseAddr(ipText)
	if err != nil {
		return netip.Addr{}, 0, false
	}

	_, portText, found := strings.Cut(tail, "dport=")
	if !found {
		return netip.Addr{}, 0, false
	}

	portVal, err := strconv.ParseUint(portText, ctForceDecimalBase, ctForcePortBitSize)
	if err != nil {
		return netip.Addr{}, 0, false
	}

	return addr, uint16(portVal), true
}

func ipv4InRange(addr netip.Addr, minIP netip.Addr, maxIP netip.Addr) bool {
	normalized := addr.Unmap()
	if !normalized.Is4() || !minIP.Is4() || !maxIP.Is4() {
		return false
	}

	return normalized.Compare(minIP) >= 0 && normalized.Compare(maxIP) <= 0
}

func buildInvalidCTRangeVariants(base []byte) ([]invalidIndirectVariant, error) {
	const (
		validNATBlock = "\"address\": \"203.0.113.10\",\n" +
			"                    \"address-end\": \"203.0.113.13\",\n" +
			"                    \"port-min\": 42000,\n" +
			"                    \"port-max\": 42127"
		endWithoutStart = "\"address-end\": \"203.0.113.13\",\n" +
			"                    \"port-min\": 42000,\n" +
			"                    \"port-max\": 42127"
		maxWithoutMin = "\"address\": \"203.0.113.10\",\n" +
			"                    \"address-end\": \"203.0.113.13\",\n" +
			"                    \"port-max\": 42127"
		maxBelowMin = "\"address\": \"203.0.113.10\",\n" +
			"                    \"address-end\": \"203.0.113.13\",\n" +
			"                    \"port-min\": 42127,\n" +
			"                    \"port-max\": 42000"
	)

	text := string(base)
	if !strings.Contains(text, validNATBlock) {
		return nil, errCTForceVariantBuild
	}

	return []invalidIndirectVariant{
		{
			name:    "address-end-without-address",
			payload: []byte(strings.Replace(text, validNATBlock, endWithoutStart, 1)),
		},
		{
			name:    "port-max-without-port-min",
			payload: []byte(strings.Replace(text, validNATBlock, maxWithoutMin, 1)),
		},
		{
			name:    "port-max-below-port-min",
			payload: []byte(strings.Replace(text, validNATBlock, maxBelowMin, 1)),
		},
	}, nil
}

func checkInvalidCTRangeRejected(
	ctx context.Context,
	gatewayClient runner.Gateway,
) error {
	variants, err := buildInvalidCTRangeVariants(ovsCTForceNATRangeNetworkJSON)
	if err != nil {
		slog.Error("build invalid ct/nat range variants failed", "err", err)

		return err
	}

	return verifyInvalidWatchVariantsRejected(
		ctx,
		gatewayClient,
		variants,
		errCTForceCheckAccepted,
		"ct/nat range",
	)
}
