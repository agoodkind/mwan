package harness

// Runtime test helpers for capability gating, SingleISP traffic setup,
// route-removal checks, restart windows, gateway health waits, and soak
// windows.
//
// Example:
//
//	net := t.SingleISP()
//	traffic := net.SendNumberedUDP(loadgen.BothFamilies, loadgen.BothDirections)

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/lab"
	"goodkind.io/mwan/fieldtest/internal/loadgen"
	"goodkind.io/mwan/fieldtest/internal/result"
	"goodkind.io/mwan/fieldtest/internal/stream"
)

const (
	defaultSingleISPRatePPS = 1000
	defaultSentTTL          = 64
	defaultExpectedTTL      = 63
	defaultSoakDuration     = 5 * time.Second
	probeV4Port             = uint16(41001)
	ispV4Port               = uint16(42001)
	probeV6OutPort          = uint16(41002)
	ispV6OutPort            = uint16(42002)
	ispV6InPort             = uint16(42003)
	probeV6InPort           = uint16(41003)
)

var (
	// ErrMissingGatewayCapability reports that the real
	// gateway lacks a capability declared in lab.json.
	ErrMissingGatewayCapability = errors.New("real gateway lacks capability declared in lab.json")
	// ErrPreflightFailed reports that one of the four
	// mandatory pre-test checks failed.
	ErrPreflightFailed = errors.New("pre-test check failed")
	// ErrGatewayUnhealthy reports that mwan-daemon did
	// not become healthy before the restart timeout.
	ErrGatewayUnhealthy = errors.New("gateway did not become healthy before timeout")
)

type tRuntime struct {
	journal               *undoJournal
	listen                loadgen.ListenFunc
	watchRoutes           func(ctx context.Context, nsName string) (*host.RouteWatcher, error)
	readPortStats         func(nsName string, iface string) (host.PortStats, error)
	verifyMgmtRoute       func(addrOrHost string, wantIface string) error
	beginRestartFn        func()
	waitGatewayHealthyFn  func(ctx context.Context, timeout time.Duration) error
	waitSoakFn            func(ctx context.Context) error
	managementInterface   string
	defaultTrafficRatePPS int
}

func (rt *tRuntime) beginRestartWindow() {
	if rt != nil && rt.beginRestartFn != nil {
		rt.beginRestartFn()
	}
}

func (rt *tRuntime) waitGatewayHealthy(ctx context.Context, timeout time.Duration) error {
	if rt == nil || rt.waitGatewayHealthyFn == nil {
		return nil
	}

	return rt.waitGatewayHealthyFn(ctx, timeout)
}

func (rt *tRuntime) waitSoak(ctx context.Context) error {
	if rt == nil || rt.waitSoakFn == nil {
		return nil
	}

	return rt.waitSoakFn(ctx)
}

func (rt *tRuntime) verifyManagementRoute(addrOrHost string) error {
	if rt == nil || rt.verifyMgmtRoute == nil {
		if err := host.VerifyManagementRoute(addrOrHost, ""); err != nil {
			slog.Error("verify management route failed", "target", addrOrHost, "err", err)

			return fmt.Errorf("verify management route: %w", err)
		}

		return nil
	}

	return rt.verifyMgmtRoute(addrOrHost, rt.managementInterface)
}

// SingleISP holds the active route watcher and initial
// counter snapshot started before packets are sent.
type SingleISP struct {
	testCtx *T
	rt      *tRuntime
	watcher *host.RouteWatcher
}

// SingleISP starts the netlink route watcher and reads
// baseline load-host port counters before any packet
// is sent.
//
// Callstack: test > [harness] > host
//
// Called by:
//
//	cleanRestart (tests/changes.go)
//
// What it does:
//  1. Opens a netlink route watcher on the configured
//     test_route namespace and registers cleanup.
//  2. Reads baseline port counters on probe and isp
//     interfaces before traffic starts.
//
// Example baseline interfaces read:
//
//	probe: "probe/nic0", isp: "isp/nic1"
func (testCtx *T) SingleISP() *SingleISP {
	runtimeState, _ := testCtx.hooks.(*tRuntime)
	netHandle := &SingleISP{
		testCtx: testCtx,
		rt:      runtimeState,
		watcher: nil,
	}

	watchFn := host.WatchRoutes
	if runtimeState != nil && runtimeState.watchRoutes != nil {
		watchFn = runtimeState.watchRoutes
	}

	watcher, err := watchFn(testCtx.Context(), testCtx.cfg.LoadHost.TestRoute.Namespace)
	if err != nil {
		testCtx.Fail(fmt.Sprintf("start route watcher: %v", err))
	} else {
		netHandle.watcher = watcher
		if runtimeState != nil && runtimeState.journal != nil {
			runtimeState.journal.record(
				"route-watcher",
				func() error {
					watcher.Close()

					return nil
				},
			)
		}
	}

	readStats := host.ReadPortStats
	if runtimeState != nil && runtimeState.readPortStats != nil {
		readStats = runtimeState.readPortStats
	}

	if _, err := readStats(
		testCtx.cfg.LoadHost.Probe.Namespace,
		testCtx.cfg.LoadHost.Probe.Interface,
	); err != nil {
		testCtx.Fail(fmt.Sprintf("read baseline probe counters: %v", err))
	}

	if _, err := readStats(
		testCtx.cfg.LoadHost.ISP.Namespace,
		testCtx.cfg.LoadHost.ISP.Interface,
	); err != nil {
		testCtx.Fail(fmt.Sprintf("read baseline isp counters: %v", err))
	}

	return netHandle
}

// SendNumberedUDP builds the RFC-verified streams from
// lab.json at 1,000 pps and starts loadgen traffic.
//
// Callstack: test > [harness] > loadgen
//
// Called by:
//
//	cleanRestart (tests/changes.go)
//
// What it does:
//  1. Builds the requested IPv4 and IPv6 streams from
//     lab.json using BuildSingleISPStreams.
//  2. Starts loadgen and registers Stop() cleanup.
//
// Example:
//
//	Passing BothFamilies and BothDirections starts
//	ipv4-out, ipv4-reply, ipv6-out, and ipv6-in.
func (netHandle *SingleISP) SendNumberedUDP(
	families loadgen.Families,
	directions loadgen.Directions,
) *loadgen.Traffic {
	rate := defaultSingleISPRatePPS
	if netHandle.rt != nil && netHandle.rt.defaultTrafficRatePPS > 0 {
		rate = netHandle.rt.defaultTrafficRatePPS
	}

	streams, err := BuildSingleISPStreams(netHandle.testCtx.cfg, families, directions, rate, 0)
	if err != nil {
		netHandle.testCtx.Fail(fmt.Sprintf("build single-isp streams: %v", err))

		return nil
	}

	listen := host.ListenPacket
	if netHandle.rt != nil && netHandle.rt.listen != nil {
		listen = netHandle.rt.listen
	}

	traffic, err := loadgen.Start(netHandle.testCtx.Context(), streams, listen)
	if err != nil {
		netHandle.testCtx.Fail(fmt.Sprintf("start numbered udp traffic: %v", err))

		return nil
	}

	if netHandle.rt != nil && netHandle.rt.journal != nil {
		netHandle.rt.journal.record(
			"traffic-stop",
			func() error {
				traffic.Stop()

				return nil
			},
		)
	}

	return traffic
}

// BuildSingleISPStreams constructs the RFC-verified
// IPv4 and IPv6 stream.Stream definitions from cfg.
//
// Callstack: harness > [BuildSingleISPStreams]
//
// Called by:
//
//	SingleISP.SendNumberedUDP (harness.go)
//	sendPreflightPackets (executor.go)
//	unit tests (changes_test.go, harness_test.go)
//
// What it does:
//  1. Parses probe, isp, translated IPv4, and exact
//     RFC 6296 translated IPv6 addresses from cfg.
//  2. Emits ipv4-out, ipv4-reply (ReplyTo ipv4-out),
//     ipv6-out, and ipv6-in matching families and
//     directions, with sent TTL 64 and expected TTL 63.
//
// Example:
//
//	ipv4-out expects Src ExpectedTranslatedIPv4:0 and
//	TTL 63; ipv6-out expects exact probe.TranslatedIPv6
//	with unmodified UDP ports and Hop Limit 63.
func BuildSingleISPStreams(
	cfg lab.Config,
	families loadgen.Families,
	directions loadgen.Directions,
	ratePPS int,
	limit uint64,
) ([]stream.Stream, error) {
	var built []stream.Stream

	if families&loadgen.IPv4Only != 0 {
		v4Streams, err := buildIPv4Streams(cfg, directions, ratePPS, limit)
		if err != nil {
			return nil, err
		}

		built = append(built, v4Streams...)
	}

	if families&loadgen.IPv6Only != 0 {
		v6Streams, err := buildIPv6Streams(cfg, directions, ratePPS, limit)
		if err != nil {
			return nil, err
		}

		built = append(built, v6Streams...)
	}

	return built, nil
}

func buildIPv4Streams(
	cfg lab.Config,
	directions loadgen.Directions,
	ratePPS int,
	limit uint64,
) ([]stream.Stream, error) {
	probeV4, err := netip.ParseAddr(cfg.LoadHost.Probe.IPv4)
	if err != nil {
		slog.Error("parse probe ipv4 failed", "addr", cfg.LoadHost.Probe.IPv4, "err", err)

		return nil, fmt.Errorf("parse probe ipv4: %w", err)
	}

	ispV4, err := netip.ParseAddr(cfg.LoadHost.ISP.IPv4)
	if err != nil {
		slog.Error("parse isp ipv4 failed", "addr", cfg.LoadHost.ISP.IPv4, "err", err)

		return nil, fmt.Errorf("parse isp ipv4: %w", err)
	}

	natV4, err := netip.ParseAddr(cfg.Gateway.ExpectedTranslatedIPv4)
	if err != nil {
		slog.Error(
			"parse expected translated ipv4 failed",
			"addr",
			cfg.Gateway.ExpectedTranslatedIPv4,
			"err",
			err,
		)

		return nil, fmt.Errorf("parse expected translated ipv4: %w", err)
	}

	probeNS := cfg.LoadHost.Probe.Namespace
	ispNS := cfg.LoadHost.ISP.Namespace
	var built []stream.Stream

	if directions&loadgen.RouterToISP != 0 {
		built = append(
			built,
			stream.Stream{
				Name:   "ipv4-out",
				SendNS: probeNS,
				RecvNS: ispNS,
				Packet: stream.Packet{
					SrcAddr: probeV4,
					SrcPort: probeV4Port,
					DstAddr: ispV4,
					DstPort: ispV4Port,
					TTL:     defaultSentTTL,
				},
				Expected: stream.Packet{
					SrcAddr: natV4,
					SrcPort: 0,
					DstAddr: ispV4,
					DstPort: ispV4Port,
					TTL:     defaultExpectedTTL,
				},
				Rate:    ratePPS,
				Limit:   limit,
				ReplyTo: "",
			},
		)
	}

	if directions&loadgen.ISPToRouter != 0 {
		built = append(
			built,
			stream.Stream{
				Name:   "ipv4-reply",
				SendNS: ispNS,
				RecvNS: probeNS,
				Packet: stream.Packet{
					SrcAddr: ispV4,
					SrcPort: ispV4Port,
					DstAddr: netip.Addr{},
					DstPort: 0,
					TTL:     defaultSentTTL,
				},
				Expected: stream.Packet{
					SrcAddr: ispV4,
					SrcPort: ispV4Port,
					DstAddr: probeV4,
					DstPort: probeV4Port,
					TTL:     defaultExpectedTTL,
				},
				Rate:    ratePPS,
				Limit:   limit,
				ReplyTo: "ipv4-out",
			},
		)
	}

	return built, nil
}

func buildIPv6Streams(
	cfg lab.Config,
	directions loadgen.Directions,
	ratePPS int,
	limit uint64,
) ([]stream.Stream, error) {
	probeV6, err := netip.ParseAddr(cfg.LoadHost.Probe.IPv6)
	if err != nil {
		slog.Error("parse probe ipv6 failed", "addr", cfg.LoadHost.Probe.IPv6, "err", err)

		return nil, fmt.Errorf("parse probe ipv6: %w", err)
	}

	probeTranslatedV6, err := netip.ParseAddr(cfg.LoadHost.Probe.TranslatedIPv6)
	if err != nil {
		slog.Error(
			"parse probe translated ipv6 failed",
			"addr",
			cfg.LoadHost.Probe.TranslatedIPv6,
			"err",
			err,
		)

		return nil, fmt.Errorf("parse probe translated ipv6: %w", err)
	}

	ispV6, err := netip.ParseAddr(cfg.LoadHost.ISP.IPv6)
	if err != nil {
		slog.Error("parse isp ipv6 failed", "addr", cfg.LoadHost.ISP.IPv6, "err", err)

		return nil, fmt.Errorf("parse isp ipv6: %w", err)
	}

	probeNS := cfg.LoadHost.Probe.Namespace
	ispNS := cfg.LoadHost.ISP.Namespace
	var built []stream.Stream

	if directions&loadgen.RouterToISP != 0 {
		built = append(
			built,
			stream.Stream{
				Name:   "ipv6-out",
				SendNS: probeNS,
				RecvNS: ispNS,
				Packet: stream.Packet{
					SrcAddr: probeV6,
					SrcPort: probeV6OutPort,
					DstAddr: ispV6,
					DstPort: ispV6OutPort,
					TTL:     defaultSentTTL,
				},
				Expected: stream.Packet{
					SrcAddr: probeTranslatedV6,
					SrcPort: probeV6OutPort,
					DstAddr: ispV6,
					DstPort: ispV6OutPort,
					TTL:     defaultExpectedTTL,
				},
				Rate:    ratePPS,
				Limit:   limit,
				ReplyTo: "",
			},
		)
	}

	if directions&loadgen.ISPToRouter != 0 {
		built = append(
			built,
			stream.Stream{
				Name:   "ipv6-in",
				SendNS: ispNS,
				RecvNS: probeNS,
				Packet: stream.Packet{
					SrcAddr: ispV6,
					SrcPort: ispV6InPort,
					DstAddr: probeTranslatedV6,
					DstPort: probeV6InPort,
					TTL:     defaultSentTTL,
				},
				Expected: stream.Packet{
					SrcAddr: ispV6,
					SrcPort: ispV6InPort,
					DstAddr: probeV6,
					DstPort: probeV6InPort,
					TTL:     defaultExpectedTTL,
				},
				Rate:    ratePPS,
				Limit:   limit,
				ReplyTo: "",
			},
		)
	}

	return built, nil
}

// BeginRestartWindow marks the start of an expected
// gateway gRPC interruption during a daemon restart.
//
// Callstack: test > [harness] > gateway
//
// Called by:
//
//	restartMwanOverSSH (tests/changes.go)
//
// What it does:
//  1. Signals the active gateway client to allow a
//     metrics gap until WaitGatewayHealthy succeeds.
//
// Example:
//
//	Called right before running systemctl restart
//	mwan-daemon.
func (testCtx *T) BeginRestartWindow() {
	if testCtx.hooks != nil {
		testCtx.hooks.beginRestartWindow()
	}
}

// WaitGatewayHealthy waits up to timeout for
// mwan-daemon to answer gRPC health and config hash
// checks again, then closes the restart window.
//
// Callstack: test > [harness] > gateway
//
// Called by:
//
//	restartMwanOverSSH (tests/changes.go)
//
// What it does:
//  1. Polls mwan-daemon over gRPC until healthy.
//  2. Records a test failure if timeout expires.
//
// Example timeout input:
//
//	2m0s (succeeds once ipv4_ok and ipv6_ok are true)
func (testCtx *T) WaitGatewayHealthy(timeout time.Duration) {
	if testCtx.hooks == nil {
		return
	}

	if err := testCtx.hooks.waitGatewayHealthy(testCtx.Context(), timeout); err != nil {
		testCtx.Fail(fmt.Sprintf("wait gateway healthy: %v", err))
	}
}

// WaitSoak waits for the configured soak interval
// (default 5s) before or after a gateway change.
//
// Callstack: test > [harness]
//
// Called by:
//
//	restartMwanOverSSH (tests/changes.go)
//
// What it does:
//  1. Waits for the soak window or cancels early if
//     t.Context() is canceled.
//
// Example:
//
//	clean-restart soaks 5s before and 5s after
//	restarting mwan-daemon.
func (testCtx *T) WaitSoak() {
	if testCtx.hooks == nil {
		return
	}

	if err := testCtx.hooks.waitSoak(testCtx.Context()); err != nil {
		testCtx.Fail(fmt.Sprintf("wait soak: %v", err))
	}
}

// VerifyManagementRoute checks that the host route to
// addrOrHost exits cfg.Gateway.ManagementInterface.
//
// Callstack: test > [harness] > host
//
// Called by:
//
//	restartMwanOverSSH (tests/changes.go)
//
// What it does:
//  1. Verifies the kernel route uses the configured
//     management interface before any management call.
//
// Example:
//
//	Verifies SSH to the gateway management IP exits
//	ens1f1 rather than nic0 or nic1.
func (testCtx *T) VerifyManagementRoute(addrOrHost string) error {
	if testCtx.hooks == nil {
		if err := host.VerifyManagementRoute(
			addrOrHost,
			testCtx.cfg.Gateway.ManagementInterface,
		); err != nil {
			slog.Error("verify management route failed", "target", addrOrHost, "err", err)

			return fmt.Errorf("verify management route: %w", err)
		}

		return nil
	}

	if err := testCtx.hooks.verifyManagementRoute(addrOrHost); err != nil {
		slog.Error("verify management route failed", "target", addrOrHost, "err", err)

		return fmt.Errorf("verify management route: %w", err)
	}

	return nil
}

// RouteRemovedCheck evaluates whether any route was
// removed while the SingleISP route watcher was active.
type RouteRemovedCheck struct {
	watcher *host.RouteWatcher
}

// NoRouteRemoved asserts that zero routes were deleted
// during the test window on netHandle.
//
// Callstack: test > [harness] > host
//
// Called by:
//
//	cleanRestart (tests/changes.go)
//
// What it does:
//  1. Wraps netHandle's route watcher for post-test
//     evaluation.
//
// Example result when zero routes were removed:
//
//	{"name": "no-route-removed", "state": "measured", "verdict": "pass"}
func NoRouteRemoved(netHandle *SingleISP) RouteRemovedCheck {
	var watcher *host.RouteWatcher
	if netHandle != nil {
		watcher = netHandle.watcher
	}

	return RouteRemovedCheck{watcher: watcher}
}

// Name returns "no-route-removed".
//
// Callstack: harness > [RouteRemovedCheck]
//
// What it does:
//  1. Returns the constant check identifier.
//
// Example:
//
//	"no-route-removed"
func (RouteRemovedCheck) Name() string { return "no-route-removed" }

// Evaluate checks watcher liveness and recorded route
// deletions.
//
// Callstack: harness > [RouteRemovedCheck]
//
// What it does:
//  1. Returns StateNotMeasured and VerdictFail if
//     watcher is nil or stopped.
//  2. Returns VerdictFail listing the first removed
//     prefix when any route deletion occurred.
//
// Example:
//
//	Deleted prefix 0.0.0.0/0 -> VerdictFail.
func (chk RouteRemovedCheck) Evaluate() result.Check {
	if chk.watcher == nil || chk.watcher.Stopped() {
		return result.Check{
			Name:    chk.Name(),
			State:   result.StateNotMeasured,
			Verdict: result.VerdictFail,
			Detail:  "route watcher stopped or unavailable",
		}
	}

	removed := chk.watcher.RemovedRoutes()
	if len(removed) > 0 {
		return result.Check{
			Name:    chk.Name(),
			State:   result.StateMeasured,
			Verdict: result.VerdictFail,
			Detail:  fmt.Sprintf("removed %d route(s); first=%s", len(removed), removed[0].Dst),
		}
	}

	return result.Check{
		Name:    chk.Name(),
		State:   result.StateMeasured,
		Verdict: result.VerdictPass,
		Detail:  "zero routes removed during test",
	}
}

// VerifyGatewayCapabilities confirms that every
// capability declared in lab.json is actually present
// on the real gateway.
//
// Callstack: harness > [VerifyGatewayCapabilities]
//
// Called by:
//
//	Runner.Run (executor.go)
//	unit tests (harness_test.go)
//
// What it does:
//  1. Checks each declared capability in cfg against
//     observed real-gateway capabilities.
//  2. Returns ErrMissingGatewayCapability if any
//     declared capability is absent on the gateway.
//
// Example:
//
//	If lab.json lists "openflow-dataplane" but the
//	real gateway reports only kernel forwarding,
//	VerifyGatewayCapabilities returns an error.
func VerifyGatewayCapabilities(
	declared []lab.Capability,
	observed []lab.Capability,
) error {
	for _, want := range declared {
		if !slices.Contains(observed, want) {
			slog.Error(
				"real gateway missing declared capability",
				"capability",
				want,
				"err",
				ErrMissingGatewayCapability,
			)

			return fmt.Errorf("%w: %s", ErrMissingGatewayCapability, want)
		}
	}

	return nil
}

// MissingTestCapability returns the first capability
// required by test that is absent from cfg.Gateway.
//
// Callstack: harness > [MissingTestCapability]
//
// Called by:
//
//	Runner.runOne (executor.go)
//	unit tests (harness_test.go)
//
// What it does:
//  1. Checks each entry in test.Requires against
//     cfg.Gateway.HasCapability.
//  2. Returns the missing capability and true when
//     the test is not applicable to this lab.
//
// Example:
//
//	Test requires "hardware-offload" while lab.json
//	lists only "openflow-dataplane" -> ("hardware-offload", true).
func MissingTestCapability(test Test, cfg lab.Config) (lab.Capability, bool) {
	for _, req := range test.Requires {
		if !cfg.Gateway.HasCapability(req) {
			return req, true
		}
	}

	return "", false
}
