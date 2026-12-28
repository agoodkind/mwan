package ovs

// Physical wire egress scenario (MWAN-785, Test 33) proves that outbound
// forwarded frames leave BlueField-2 physical WAN port p0 rather than looping
// back out physical LAN port p1. It reads ethtool -S rx_packets_phy and
// tx_packets_phy on both p0 and p1 before and after unidirectional outbound
// IPv6 NPTv6 UDP traffic from probe (nic0) to isp (nic1) at MTU 1500 and 1600,
// while verifying >= 90% OVS-DOCA hardware offload and zero BGP route removals.
//
// Example:
//
//	Running physical-wire-egress-tx-phy sends 5,000 unidirectional outbound UDP
//	packets from probe (fd00:10::2) to isp (2001:db8:20::2), checks that p0
//	tx_packets_phy increases by at least 5,000 and matches p1 rx_packets_phy,
//	and verifies p1 tx_packets_phy increases only by control-plane traffic.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	physicalWireEgressID         = "physical-wire-egress-tx-phy"
	phyPortWAN                   = "p0"
	phyPortLAN                   = "p1"
	phyOutboundStreamName        = "phy-egress-ipv6-out"
	phyOutboundDuration          = 5 * time.Second
	phyOutboundProbePort         = 46801
	phyOutboundISPPort           = 47801
	phyControlPlaneDivisor       = 10
	phyMinControlPlaneMargin     = 50
	phyOutboundStreamPanicReason = "physical wire egress stream worker panicked"
)

var (
	errPhyPortMissing        = errors.New("physical port counter snapshot is missing required port")
	errPhyCounterRegressed   = errors.New("physical port counter decreased during traffic window")
	errPhyNoForwardedPackets = errors.New("outbound stream delivered zero forwarded packets")
	errPhyStreamFailed       = errors.New("outbound physical wire stream reported packet errors")
	errPhyIngressLow         = errors.New(
		"LAN port p1 rx_packets_phy delta is below forwarded packet count",
	)
	errPhyEgressLow = errors.New(
		"WAN port p0 tx_packets_phy delta is below forwarded packet count",
	)
	errPhyEgressMismatch = errors.New(
		"WAN port p0 tx_packets_phy delta does not match LAN port p1 rx_packets_phy delta",
	)
	errPhyLoopbackDetected = errors.New(
		"LAN port p1 tx_packets_phy delta exceeds control-plane allowance (possible loopback)",
	)
)

// PhysicalWireEgressTxPhy returns the physical-wire-egress-tx-phy P0 scenario
// definition (MWAN-785, Test 33).
//
// Callstack: cli > tests > [physical-wire-egress-tx-phy]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - speedGatewayPorts (udp_both_ways.go)
//   - defaultOffloadCheck (streams.go)
//   - newPhysicalWireEgressAction (physical_wire_egress.go)
//
// Example:
//
//	The returned Test has ID "physical-wire-egress-tx-phy", runs at MTU 1500
//	and 1600, checks physical wire counters on p0 and p1, requires >= 90%
//	OVS-DOCA hardware offload, and requires zero BGP default route removals.
func PhysicalWireEgressTxPhy() runner.Test {
	return runner.Test{
		ID: physicalWireEgressID,
		Summary: "Verify outbound forwarded frames leave physical port p0 " +
			"via ethtool -S tx_packets_phy rather than looping back out p1",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: speedNetworkJSON,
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
		Action:                   newPhysicalWireEgressAction(sleepWithContext),
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func newPhysicalWireEgressAction(
	waitFn func(ctx context.Context, dur time.Duration) error,
) func(ctx context.Context, host runner.Host, gatewayClient runner.Gateway) error {
	var invocation atomic.Int64
	mtus := []int{mtuStandard, mtuJumbo}

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		passIdx := int(invocation.Add(1) - 1)
		if passIdx >= len(mtus) {
			passIdx = len(mtus) - 1
		}

		mtu := mtus[passIdx]
		ports := []string{phyPortWAN, phyPortLAN}

		before, err := gatewayClient.PortPhyCounters(ctx, ports)
		if err != nil {
			slog.Error("read baseline physical port counters failed", "err", err)

			return fmt.Errorf("read baseline physical port counters: %w", err)
		}

		forwarded, err := runPhysicalWireOutboundStream(ctx, host, mtu, waitFn)
		if err != nil {
			return err
		}

		after, err := gatewayClient.PortPhyCounters(ctx, ports)
		if err != nil {
			slog.Error("read post-traffic physical port counters failed", "err", err)

			return fmt.Errorf("read post-traffic physical port counters: %w", err)
		}

		return ValidatePhysicalWireEgress(before, after, forwarded)
	}
}

func physicalWireOutboundStream() runner.Stream {
	innerV6 := netip.MustParseAddr("fd00:10::2")
	translatedV6 := translateNPTv648(
		innerV6,
		netip.MustParseAddr("fd00:10::"),
		netip.MustParseAddr("2001:db8:10::"),
	)
	ispV6 := netip.MustParseAddr("2001:db8:20::2")

	return udpStream(
		phyOutboundStreamName,
		probeNamespace,
		ispNamespace,
		netip.AddrPortFrom(innerV6, phyOutboundProbePort),
		netip.AddrPortFrom(ispV6, phyOutboundISPPort),
		netip.AddrPortFrom(translatedV6, phyOutboundProbePort),
		netip.AddrPortFrom(ispV6, phyOutboundISPPort),
		"",
	)
}

func runPhysicalWireOutboundStream(
	ctx context.Context,
	host runner.Host,
	mtu int,
	waitFn func(ctx context.Context, dur time.Duration) error,
) (uint64, error) {
	ready := make(chan struct{})
	stop := make(chan struct{})
	streams := []runner.Stream{physicalWireOutboundStream()}

	type outcome struct {
		reports []runner.StreamReport
		err     error
	}

	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error(phyOutboundStreamPanicReason, "panic", rec, "err", errPhyStreamFailed)
				done <- outcome{reports: nil, err: errPhyStreamFailed}
			}
		}()

		reports, err := host.RunStreams(ctx, streams, mtu, ready, stop)
		done <- outcome{reports: reports, err: err}
	}()

	select {
	case <-ready:
	case res := <-done:
		slog.Error("physical wire outbound stream failed before ready", "err", res.err)

		return 0, fmt.Errorf("physical wire outbound stream failed before ready: %w", res.err)
	case <-ctx.Done():
		close(stop)
		<-done
		slog.Error("physical wire outbound stream canceled", "err", ctx.Err())

		return 0, fmt.Errorf("physical wire outbound stream canceled: %w", ctx.Err())
	}

	if err := waitFn(ctx, phyOutboundDuration); err != nil {
		close(stop)
		<-done

		return 0, err
	}

	close(stop)
	res := <-done
	if res.err != nil {
		slog.Error("physical wire outbound stream failed", "err", res.err)

		return 0, fmt.Errorf("physical wire outbound stream: %w", res.err)
	}

	return verifyPhysicalWireStreamReports(res.reports)
}

func verifyPhysicalWireStreamReports(reports []runner.StreamReport) (uint64, error) {
	if len(reports) == 0 {
		slog.Error(
			"physical wire outbound stream returned no reports",
			"err",
			errPhyNoForwardedPackets,
		)

		return 0, errPhyNoForwardedPackets
	}

	var forwarded uint64

	for _, rep := range reports {
		if rep.Received == 0 {
			slog.Error(
				"physical wire outbound stream received zero packets",
				"stream",
				rep.Name,
				"err",
				errPhyNoForwardedPackets,
			)

			return 0, fmt.Errorf("%w: %s", errPhyNoForwardedPackets, rep.Name)
		}

		if rep.Lost > 0 || rep.SendErrors > 0 || rep.WrongSrc > 0 || rep.WrongDst > 0 ||
			rep.WrongTTL > 0 || rep.PortChanged > 0 {
			slog.Error(
				"physical wire outbound stream observed errors",
				"stream",
				rep.Name,
				"lost",
				rep.Lost,
				"send_errors",
				rep.SendErrors,
				"wrong_src",
				rep.WrongSrc,
				"wrong_dst",
				rep.WrongDst,
				"wrong_ttl",
				rep.WrongTTL,
				"port_changed",
				rep.PortChanged,
				"err",
				errPhyStreamFailed,
			)

			return 0, fmt.Errorf(
				"%w (%s: lost=%d send_err=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d)",
				errPhyStreamFailed,
				rep.Name,
				rep.Lost,
				rep.SendErrors,
				rep.WrongSrc,
				rep.WrongDst,
				rep.WrongTTL,
			)
		}

		forwarded += rep.Received
	}

	return forwarded, nil
}

// ValidatePhysicalWireEgress verifies that before and after ethtool -S
// snapshots prove outbound forwarded packets entered LAN port p1 and left WAN
// port p0 without looping back out p1.
//
// Callstack: cli > runner > tests > [physical-wire-egress-tx-phy]
//
// Called by:
//
//	newPhysicalWireEgressAction (physical_wire_egress.go)
//
// Example:
//
//	When 5,000 packets arrive on p1 (rx_packets_phy +5,008) and leave p0
//	(tx_packets_phy +5,012) while p1 tx_packets_phy rises by 6, returns nil.
func ValidatePhysicalWireEgress(
	before map[string]runner.PortPhyCounters,
	after map[string]runner.PortPhyCounters,
	forwardedPackets uint64,
) error {
	if forwardedPackets == 0 {
		return errPhyNoForwardedPackets
	}

	p0Before, p0After, err := lookupPortSnapshot(before, after, phyPortWAN)
	if err != nil {
		return err
	}

	p1Before, p1After, err := lookupPortSnapshot(before, after, phyPortLAN)
	if err != nil {
		return err
	}

	p0TxDelta, p0RxDelta, err := diffPhyPort(phyPortWAN, p0Before, p0After)
	if err != nil {
		return err
	}

	p1TxDelta, p1RxDelta, err := diffPhyPort(phyPortLAN, p1Before, p1After)
	if err != nil {
		return err
	}

	slog.Info(
		"physical wire egress counter deltas",
		"forwarded_packets",
		forwardedPackets,
		"p1_rx_packets_phy_delta",
		p1RxDelta,
		"p1_tx_packets_phy_delta",
		p1TxDelta,
		"p0_tx_packets_phy_delta",
		p0TxDelta,
		"p0_rx_packets_phy_delta",
		p0RxDelta,
	)

	return checkPhysicalWireDeltas(p0TxDelta, p1RxDelta, p1TxDelta, forwardedPackets)
}

func checkPhysicalWireDeltas(
	p0TxDelta uint64,
	p1RxDelta uint64,
	p1TxDelta uint64,
	forwardedPackets uint64,
) error {
	if p1RxDelta < forwardedPackets {
		slog.Error(
			"LAN port p1 rx_packets_phy delta below forwarded packets",
			"p1_rx_delta",
			p1RxDelta,
			"forwarded",
			forwardedPackets,
			"err",
			errPhyIngressLow,
		)

		return fmt.Errorf(
			"%w: p1_rx_delta=%d forwarded=%d",
			errPhyIngressLow,
			p1RxDelta,
			forwardedPackets,
		)
	}

	if p0TxDelta < forwardedPackets {
		slog.Error(
			"WAN port p0 tx_packets_phy delta below forwarded packets",
			"p0_tx_delta",
			p0TxDelta,
			"forwarded",
			forwardedPackets,
			"err",
			errPhyEgressLow,
		)

		return fmt.Errorf(
			"%w: p0_tx_delta=%d forwarded=%d",
			errPhyEgressLow,
			p0TxDelta,
			forwardedPackets,
		)
	}

	margin := max(phyMinControlPlaneMargin, forwardedPackets/phyControlPlaneDivisor)

	if p1TxDelta > margin {
		slog.Error(
			"LAN port p1 tx_packets_phy delta exceeds control-plane allowance",
			"p1_tx_delta",
			p1TxDelta,
			"max_allowed",
			margin,
			"forwarded",
			forwardedPackets,
			"err",
			errPhyLoopbackDetected,
		)

		return fmt.Errorf(
			"%w: p1_tx_delta=%d max_allowed=%d forwarded=%d",
			errPhyLoopbackDetected,
			p1TxDelta,
			margin,
			forwardedPackets,
		)
	}

	if diff := absDiffU64(p0TxDelta, p1RxDelta); diff > margin {
		slog.Error(
			"WAN port p0 tx_packets_phy delta mismatches LAN port p1 rx_packets_phy delta",
			"p0_tx_delta",
			p0TxDelta,
			"p1_rx_delta",
			p1RxDelta,
			"diff",
			diff,
			"max_allowed",
			margin,
			"err",
			errPhyEgressMismatch,
		)

		return fmt.Errorf(
			"%w: p0_tx_delta=%d p1_rx_delta=%d diff=%d max_allowed=%d",
			errPhyEgressMismatch,
			p0TxDelta,
			p1RxDelta,
			diff,
			margin,
		)
	}

	return nil
}

func lookupPortSnapshot(
	before map[string]runner.PortPhyCounters,
	after map[string]runner.PortPhyCounters,
	port string,
) (runner.PortPhyCounters, runner.PortPhyCounters, error) {
	beforePort, found := before[port]
	if !found {
		slog.Error(
			"before physical counter snapshot missing port",
			"port",
			port,
			"err",
			errPhyPortMissing,
		)

		return runner.PortPhyCounters{}, runner.PortPhyCounters{}, fmt.Errorf(
			"%w: before snapshot missing %s",
			errPhyPortMissing,
			port,
		)
	}

	afterPort, found := after[port]
	if !found {
		slog.Error(
			"after physical counter snapshot missing port",
			"port",
			port,
			"err",
			errPhyPortMissing,
		)

		return runner.PortPhyCounters{}, runner.PortPhyCounters{}, fmt.Errorf(
			"%w: after snapshot missing %s",
			errPhyPortMissing,
			port,
		)
	}

	return beforePort, afterPort, nil
}

func diffPhyPort(
	port string,
	before runner.PortPhyCounters,
	after runner.PortPhyCounters,
) (uint64, uint64, error) {
	if after.TxPacketsPhy < before.TxPacketsPhy {
		slog.Error(
			"physical port tx_packets_phy regressed",
			"port",
			port,
			"before",
			before.TxPacketsPhy,
			"after",
			after.TxPacketsPhy,
			"err",
			errPhyCounterRegressed,
		)

		return 0, 0, fmt.Errorf(
			"%w: %s tx_packets_phy %d < %d",
			errPhyCounterRegressed,
			port,
			after.TxPacketsPhy,
			before.TxPacketsPhy,
		)
	}

	if after.RxPacketsPhy < before.RxPacketsPhy {
		slog.Error(
			"physical port rx_packets_phy regressed",
			"port",
			port,
			"before",
			before.RxPacketsPhy,
			"after",
			after.RxPacketsPhy,
			"err",
			errPhyCounterRegressed,
		)

		return 0, 0, fmt.Errorf(
			"%w: %s rx_packets_phy %d < %d",
			errPhyCounterRegressed,
			port,
			after.RxPacketsPhy,
			before.RxPacketsPhy,
		)
	}

	return after.TxPacketsPhy - before.TxPacketsPhy, after.RxPacketsPhy - before.RxPacketsPhy, nil
}

func absDiffU64(left uint64, right uint64) uint64 {
	if left >= right {
		return left - right
	}

	return right - left
}
