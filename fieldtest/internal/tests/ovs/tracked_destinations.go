package ovs

// The card allocates hardware state for distinct tracked IPv6 destinations.
// For example, sending to 2,554 addresses with fixed UDP ports exercises
// the IPv6 prefix table while a separate IPv4 echo checks forwarding.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ipv6_ct_network.json
var ipv6CTNetwork []byte

const (
	ipv4ControlZone    = 4
	ipv6CTOffloadKey   = "hw-offload-ct-ipv6-enabled"
	ipv6CTID           = "hw-rule-and-prefix-pipe-ceiling"
	ipv6CTSource       = "2001:db8:10::2"
	ipv6CTFirst        = "2001:db8:20::1000"
	ipv6CTBaseline     = 4096
	ipv6CTNetworkBlock = "2001:db8:20::/64"
	ipv6CTSourcePort   = 48840
	ipv6CTDestPort     = 48841
	ipv6CTTimeout      = 30 * time.Minute
	ctCollectorAlert   = "collector-failure-conntrack"
	dpCollectorAlert   = "collector-failure-ovs_datapath"
)

var (
	errCTObservation = errors.New("connection tracking observation failed")
	errCTRestart     = errors.New("ovs-vswitchd restarted")
	errCTDirty       = errors.New("the test UDP connections already exist")
)

// IPv6CTCeiling checks IPv6 hardware offload in both directions.
//
// The probe sends requests from card port p1 to p0. The ISP sends replies
// from p0 to p1. A separate IPv4 exchange checks forwarding before, during,
// and after the IPv6 test.
//
// Example:
//
//	At 2,554 destinations, the test requires both offload flags for each
//	connection before it adds another destination.
func IPv6CTCeiling() runner.Test {
	ports := speedGatewayPorts()
	ports[0].LoopbackAddrs = []netip.Prefix{netip.MustParsePrefix(ipv6CTSource + "/128")}

	return runner.Test{
		ID:          ipv6CTID,
		Summary:     "Measure the two-way IPv6 hardware offload limit and verify connection cleanup",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ipv6CTNetwork,
			ConfigTOML:  speedConfigTOML,
		},
		Ports:        ports,
		BIRDConfig:   speedBIRDConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		MTUs:                     []int{mtuStandard, mtuJumbo},
		ExpectRouteRemovalWithin: 0,
		Streams:                  nil,
		Throughput:               nil,
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
		Action:                   runIPv6CT,
		Offload: &runner.OffloadCheck{
			RequireOffloadedFlows:   true,
			MinChipSharePercent:     0,
			MaxStuckDropFlows:       0,
			AllowAlerts:             nil,
			RequireAlerts:           nil,
			MinTable0RefreshDelta:   0,
			MaxTable0RefreshDelta:   nil,
			MaxChipInternalOOBDelta: nil,
			MaxHairpinOOBDelta:      nil,
		},
	}.WithMTUSetup(
		preparePortMTU,
	)
}

func runIPv6CT(ctx context.Context, host runner.Host, gateway runner.Gateway) error {
	enabled, err := gateway.GetOVSOtherConfig(ctx, ipv6CTOffloadKey)
	if err != nil {
		slog.Error("Failed to read IPv6 offload setting", "err", err)

		return fmt.Errorf("read %s: %w", ipv6CTOffloadKey, err)
	}

	if enabled != "true" {
		slog.Error(
			"IPv6 connection tracking offload requires an enabled setting",
			"enabled",
			enabled,
			"err",
			errCTObservation,
		)

		return fmt.Errorf(
			"%w: set %s=true and restart ovs-vswitchd before testing",
			errCTObservation,
			ipv6CTOffloadKey,
		)
	}

	sender, canProbe := host.(runner.DestinationHost)
	if !canProbe {
		slog.Error("Host cannot probe distinct destinations", "err", errCTObservation)

		return fmt.Errorf("%w: host cannot probe distinct destinations", errCTObservation)
	}

	observer, canInspect := gateway.(runner.ConntrackGateway)
	if !canInspect {
		slog.Error("Gateway cannot inspect connection offload", "err", errCTObservation)

		return fmt.Errorf("%w: gateway cannot inspect connection offload", errCTObservation)
	}

	ctx, cancel := context.WithTimeout(ctx, ipv6CTTimeout)
	defer cancel()

	// The SSH session has its own deadline so cancellation can still release entries.
	session, err := observer.OpenConntrackSession(ctx)
	if err != nil {
		slog.Error("Failed to open connection tracking session", "err", err)

		return fmt.Errorf("open connection tracking session: %w", err)
	}
	defer session.Close()

	pid, err := readSwitchPID(session)
	if err != nil {
		return err
	}

	mtu, err := checkHostMTU(sender)
	if err != nil {
		return err
	}

	test := ctRun{
		session: session,
		sender:  sender,
		mtu:     mtu,
		pid:     pid,
		metrics: gateway.CardMetrics,
	}

	undo, err := sender.PrepareDestinations(
		ctx,
		ispNamespace,
		netip.MustParsePrefix(ipv6CTNetworkBlock),
	)
	if err != nil {
		slog.Error("Prepare IPv6 destinations failed", "err", err)

		return fmt.Errorf("prepare IPv6 destinations: %w", err)
	}

	var result error

	func() {
		defer func() {
			cleanup, finish := context.WithTimeout(
				context.WithoutCancel(ctx),
				selectWatchRestoreTimeout,
			)
			defer finish()

			result = errors.Join(result, undo(cleanup))
		}()

		result = test.exercise(ctx)
	}()

	return result
}

func checkHostMTU(sender runner.DestinationHost) (int, error) {
	mtu, err := sender.LinkMTU(probeNamespace, linkProbeNIC)
	if err != nil {
		slog.Error("Failed to read probe MTU", "err", err)

		return 0, fmt.Errorf("read probe MTU: %w", err)
	}

	ispMTU, err := sender.LinkMTU(ispNamespace, linkISPNIC)
	if err != nil {
		slog.Error("Failed to read ISP MTU", "err", err)

		return 0, fmt.Errorf("read ISP MTU: %w", err)
	}

	if (mtu != mtuStandard && mtu != mtuJumbo) || mtu != ispMTU {
		slog.Error("Unexpected host MTUs", "mtu", mtu, "isp_mtu", ispMTU, "err", errCTObservation)

		return 0, fmt.Errorf(
			"%w: unexpected host MTUs nic0=%d nic1=%d",
			errCTObservation,
			mtu,
			ispMTU,
		)
	}

	return mtu, nil
}

type ctRun struct {
	session runner.ConntrackSession
	sender  runner.DestinationHost
	mtu     int
	pid     int
	metrics func(context.Context) (runner.CardMetricsSample, error)
}

type ctTraffic struct {
	stream runner.Stream
	zone   uint16
}

func ctProbe(zone uint16, source, destination, public string) ctTraffic {
	src := netip.AddrPortFrom(netip.MustParseAddr(source), ipv6CTSourcePort)
	dst := netip.AddrPortFrom(netip.MustParseAddr(destination), ipv6CTDestPort)
	expected := src
	if public != source {
		expected = netip.AddrPortFrom(netip.MustParseAddr(public), 0)
	}

	return ctTraffic{
		stream: udpStream("ct", probeNamespace, ispNamespace, src, dst, expected, dst, ""),
		zone:   zone,
	}
}

func (test ctRun) dumpConnections() (string, error) {
	dump, err := test.session.Dump()
	if err != nil {
		slog.Error("Failed to read OVS connections", "err", err)

		return "", fmt.Errorf("read OVS connections: %w", err)
	}

	return dump, nil
}

func (test ctRun) exercise(ctx context.Context) error {
	control := ctProbe(ipv4ControlZone, "10.0.0.2", speedServerIP, "203.0.113.10")
	pressure := ctProbe(1, ipv6CTSource, ipv6CTFirst, ipv6CTSource)
	dump, err := test.dumpConnections()
	if err != nil {
		return err
	}

	for _, traffic := range []ctTraffic{control, pressure} {
		if len(traffic.entries(dump)) != 0 {
			slog.Error("Test connections already exist", "zone", traffic.zone, "err", errCTDirty)

			return fmt.Errorf("%w in zone %d", errCTDirty, traffic.zone)
		}
	}

	if _, err := test.observePopulation(ctx, 0); err != nil {
		return err
	}

	func() {
		defer func() {
			err = errors.Join(err, test.checkProcess())
		}()
		defer func() {
			err = errors.Join(err, test.release(control))
		}()

		err = test.runTraffic(ctx, pressure, control)
	}()

	return err
}

func (test ctRun) runTraffic(ctx context.Context, pressure, control ctTraffic) error {
	if err := test.verify(ctx, control, 1); err != nil {
		slog.Error("IPv4 control failed before IPv6 traffic", "err", err)

		return fmt.Errorf("IPv4 control before IPv6 traffic: %w", err)
	}

	var loadErr error

	func() {
		defer func() {
			loadErr = errors.Join(loadErr, test.release(pressure))
		}()

		loadErr = test.load(ctx, pressure, control)
	}()

	if loadErr != nil {
		return loadErr
	}

	if err := test.waitForCollectors(ctx); err != nil {
		return err
	}

	if err := test.verify(ctx, control, 1); err != nil {
		slog.Error("IPv4 control failed after IPv6 release", "err", err)

		return fmt.Errorf("IPv4 control after IPv6 release: %w", err)
	}

	return nil
}

// A large flush can delay switch monitoring.
// A new sample can still lack flow counts, so
// check both collectors before the IPv4 probe.
func (test ctRun) waitForCollectors(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, selectWatchRestoreTimeout)
	defer cancel()

	var baseline uint64

	for first := true; ; first = false {
		sample, err := test.metrics(ctx)
		if err != nil {
			slog.Error("Read card metrics after IPv6 cleanup failed", "err", err)

			return fmt.Errorf("read card metrics after IPv6 cleanup: %w", err)
		}

		if first {
			baseline = sample.SampleSequence
		}

		if sample.SampleSequence > baseline && sample.DPFlowsOffloadedMeasured &&
			!slices.Contains(sample.ActiveAlerts, ctCollectorAlert) &&
			!slices.Contains(sample.ActiveAlerts, dpCollectorAlert) {
			return nil
		}

		if err := sleepWithContext(ctx, ctFlushFlowPollInterval); err != nil {
			slog.Error("Card metrics did not recover", "alerts", sample.ActiveAlerts, "err", err)

			return fmt.Errorf("card metrics after IPv6 cleanup: %w", err)
		}
	}
}

func (test ctRun) verify(ctx context.Context, traffic ctTraffic, count int) error {
	offloaded, err := test.measure(ctx, traffic, count)
	if err != nil {
		return err
	}

	if offloaded != count {
		slog.Error(
			"Incomplete offload",
			"count",
			count,
			"offloaded",
			offloaded,
			"err",
			errCTObservation,
		)

		return fmt.Errorf(
			"%w: expected %d offloaded, observed %d",
			errCTObservation,
			count,
			offloaded,
		)
	}

	return nil
}

func (test ctRun) measure(ctx context.Context, traffic ctTraffic, count int) (int, error) {
	if traffic.stream.Packet.Dst.Addr().Is6() {
		slog.Info(
			"Starting tracked IPv6 UDP requests from p1 to p0 and replies from p0 to p1",
			"mtu",
			test.mtu,
			"destinations",
			count,
			"ovs_vswitchd_pid",
			test.pid,
		)
	}

	if err := test.sendProbes(ctx, traffic, count); err != nil {
		return 0, err
	}

	dump, err := test.dumpConnections()
	if err != nil {
		return 0, err
	}

	entries := traffic.entries(dump)
	dest := traffic.stream.Packet.Dst.Addr()
	offloaded := 0

	for range count {
		active, found := entries[dest.String()]
		if !found {
			slog.Error("Missing tracked destination", "address", dest, "err", errCTObservation)

			return 0, fmt.Errorf("%w: missing destination %s", errCTObservation, dest)
		}

		if active {
			offloaded++
		}

		dest = dest.Next()
	}

	slog.Info(
		"Measured UDP destinations from p1 to p0 and replies from p0 to p1",
		"zone",
		traffic.zone,
		"mtu",
		test.mtu,
		"active",
		len(entries),
		"offloaded_both",
		offloaded,
		"expected",
		count,
	)
	if len(entries) != count {
		slog.Error(
			"Unexpected UDP connection counts",
			"zone",
			traffic.zone,
			"offloaded",
			offloaded,
			"count",
			count,
			"err",
			errCTObservation,
		)

		return 0, fmt.Errorf(
			"%w: zone=%d active=%d offloaded_both=%d expected=%d",
			errCTObservation,
			traffic.zone,
			len(entries),
			offloaded,
			count,
		)
	}

	return offloaded, test.checkProcess()
}

func (traffic ctTraffic) entries(dump string) map[string]bool {
	source := traffic.stream.Packet.Src
	prefix := "udp,orig=(src=" + source.Addr().String() + ",dst="
	ports := fmt.Sprintf("sport=%d,dport=%d),", source.Port(), traffic.stream.Packet.Dst.Port())
	zone := fmt.Sprintf(",zone=%d,", traffic.zone)
	entries := make(map[string]bool)

	for line := range strings.Lines(dump) {
		rest, matchesSource := strings.CutPrefix(strings.TrimSpace(line), prefix)
		if !matchesSource || !strings.Contains(rest, zone) {
			continue
		}

		destination, flags, found := strings.Cut(rest, ",")
		if found && strings.HasPrefix(flags, ports) {
			entries[destination] = strings.Contains(flags, ",orig_offloaded:yes") &&
				strings.Contains(flags, ",reply_offloaded:yes")
		}
	}

	return entries
}

func (test ctRun) sendProbes(ctx context.Context, traffic ctTraffic, count int) error {
	// Exercise both the initial lookup and the established connection.
	for range 3 {
		if err := test.sender.EchoDestinations(ctx, traffic.stream, test.mtu, count); err != nil {
			slog.Error("UDP probe failed", "count", count, "err", err)

			return fmt.Errorf("probe %d UDP destinations: %w", count, err)
		}
	}

	return nil
}

func (test ctRun) flush(traffic ctTraffic) error {
	packet := traffic.stream.Packet
	if err := test.session.ReleaseUDP(traffic.zone, packet.Src, packet.Dst.Port()); err != nil {
		slog.Error("Failed to release UDP connections", "zone", traffic.zone, "err", err)

		return fmt.Errorf("release UDP connections in zone %d: %w", traffic.zone, err)
	}

	return nil
}

func (test ctRun) release(traffic ctTraffic) error {
	if err := test.flush(traffic); err != nil {
		return err
	}

	dump, err := test.dumpConnections()
	if err != nil {
		return err
	}

	if remaining := len(traffic.entries(dump)); remaining != 0 {
		slog.Error(
			"UDP connections remain",
			"zone",
			traffic.zone,
			"remaining",
			remaining,
			"err",
			errCTObservation,
		)

		return fmt.Errorf(
			"%w: %d UDP connections remain in zone %d",
			errCTObservation,
			remaining,
			traffic.zone,
		)
	}

	slog.Info("Verified UDP connection removal", "zone", traffic.zone, "mtu", test.mtu, "active", 0)

	return test.checkProcess()
}

func readSwitchPID(session runner.ConntrackSession) (int, error) {
	pid, err := session.VSwitchdPID()
	if err != nil {
		slog.Error("Failed to read ovs-vswitchd process ID", "err", err)

		return 0, fmt.Errorf("read ovs-vswitchd process ID: %w", err)
	}

	return pid, nil
}

func (test ctRun) checkProcess() error {
	pid, err := readSwitchPID(test.session)
	if err != nil {
		return err
	}

	if pid != test.pid {
		slog.Error("ovs-vswitchd restarted", "pid", pid, "err", errCTRestart)

		return fmt.Errorf("%w: PID changed from %d to %d", errCTRestart, test.pid, pid)
	}

	return nil
}
