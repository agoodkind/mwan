package health

// Readiness tests verify interface link and address checks before health
// probing starts. For example, a provider that lists a tunnel underlay in
// RequiredInterfaces delays probes and failed-probe notifications while the
// underlay still has a tentative IPv6 address.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestValidateConfigRejectsEmptyRequiredInterface(t *testing.T) {
	t.Parallel()

	cfg := Config{
		StateFile: "/run/health",
		TargetsV4: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		TargetsV6: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		Timeout:   time.Second,
		Interval:  10 * time.Second,
		PingCount: 1,
		WANs: []WAN{
			{
				WANRef:             controller.WANRef{Name: "att", Iface: "att0"},
				RequiredInterfaces: []string{"eth0", "   "},
			},
		},
		SuccessThreshold:  1,
		FailureThreshold:  1,
		RecoveryThreshold: 1,
	}

	err := validateConfig(cfg)
	if !errors.Is(err, errEmptyRequiredInterface) {
		t.Fatalf("validateConfig error = %v, want %v", err, errEmptyRequiredInterface)
	}
}

func TestCheckLinuxInterfaceReadyRejectsMissingInterface(t *testing.T) {
	t.Parallel()

	ready, reason := checkLinuxInterfaceReady("mwan-missing0", requireAnyAddress)
	if ready || reason != "interface missing" {
		t.Fatalf(
			"checkLinuxInterfaceReady(missing) = (%t, %q), want (false, %q)",
			ready,
			reason,
			"interface missing",
		)
	}
}

func TestLinkStateUpChecksFlagsAndOperState(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name  string
		attrs netlink.LinkAttrs
		want  bool
	}{
		{
			name: "physical link up",
			attrs: netlink.LinkAttrs{
				Flags:     net.FlagUp,
				RawFlags:  unix.IFF_LOWER_UP,
				OperState: netlink.OperUp,
			},
			want: true,
		},
		{
			name: "virtual link up with unknown operstate",
			attrs: netlink.LinkAttrs{
				Flags:     net.FlagUp,
				RawFlags:  unix.IFF_LOWER_UP,
				OperState: netlink.OperUnknown,
			},
			want: true,
		},
		{
			name: "admin down",
			attrs: netlink.LinkAttrs{
				Flags:     0,
				RawFlags:  unix.IFF_LOWER_UP,
				OperState: netlink.OperUp,
			},
			want: false,
		},
		{
			name: "carrier down",
			attrs: netlink.LinkAttrs{
				Flags:     net.FlagUp,
				RawFlags:  0,
				OperState: netlink.OperUp,
			},
			want: false,
		},
		{
			name: "oper down",
			attrs: netlink.LinkAttrs{
				Flags:     net.FlagUp,
				RawFlags:  unix.IFF_LOWER_UP,
				OperState: netlink.OperDown,
			},
			want: false,
		},
		{
			name: "oper dormant",
			attrs: netlink.LinkAttrs{
				Flags:     net.FlagUp,
				RawFlags:  unix.IFF_LOWER_UP,
				OperState: netlink.OperDormant,
			},
			want: false,
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				if got := linkStateUp(&testCase.attrs); got != testCase.want {
					t.Fatalf("linkStateUp(%+v) = %t, want %t", testCase.attrs, got, testCase.want)
				}
			},
		)
	}
}

func TestAddressesReadyChecksTentativeAndFamilyRequirements(t *testing.T) {
	t.Parallel()

	v4Addr := netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("192.0.2.10")}}
	v4LinkLocal := netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("169.254.10.20")}}
	v6Addr := netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("2001:db8::10")}}
	v6Tentative := netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("2001:db8::20")},
		Flags: unix.IFA_F_TENTATIVE,
	}
	v6DADFailed := netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("2001:db8::30")},
		Flags: unix.IFA_F_DADFAILED,
	}
	v6LinkLocal := netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("fe80::1")}}
	v6LinkLocalUpper := netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("febf::1")}}
	v6LinkLocalTentative := netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("fe80::2")},
		Flags: unix.IFA_F_TENTATIVE,
	}
	v6SiteLocal := netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("fec0::1")}}

	for _, testCase := range []struct {
		name       string
		addrs      []netlink.Addr
		require    addressRequirement
		wantReady  bool
		wantReason string
	}{
		{
			name:       "empty address list is not ready",
			addrs:      nil,
			require:    requireAnyAddress,
			wantReady:  false,
			wantReason: "missing ready IP address",
		},
		{
			name:       "tentative global IPv6 alone blocks readiness",
			addrs:      []netlink.Addr{v6Tentative},
			require:    requireAnyAddress,
			wantReady:  false,
			wantReason: "tentative",
		},
		{
			name:      "ready IPv4 satisfies any-address requirement alongside tentative IPv6",
			addrs:     []netlink.Addr{v6Tentative, v4Addr},
			require:   requireAnyAddress,
			wantReady: true,
		},
		{
			name:      "ready global IPv6 satisfies IPv6 requirement alongside tentative IPv6",
			addrs:     []netlink.Addr{v6Tentative, v6Addr},
			require:   requireIPv6Address,
			wantReady: true,
		},
		{
			name:       "link local alone does not satisfy off-link requirement",
			addrs:      []netlink.Addr{v6LinkLocal, v4LinkLocal},
			require:    requireAnyAddress,
			wantReady:  false,
			wantReason: "missing ready IP address",
		},
		{
			name:       "link local fe80::/10 upper bound does not satisfy any-address requirement",
			addrs:      []netlink.Addr{v6LinkLocalUpper},
			require:    requireAnyAddress,
			wantReady:  false,
			wantReason: "missing ready IP address",
		},
		{
			name:      "address outside fe80::/10 satisfies any-address requirement",
			addrs:     []netlink.Addr{v6SiteLocal},
			require:   requireAnyAddress,
			wantReady: true,
		},
		{
			name:      "ready link-local IPv6 satisfies provider IPv6 requirement",
			addrs:     []netlink.Addr{v6LinkLocal},
			require:   requireIPv6Address,
			wantReady: true,
		},
		{
			name:      "ready link-local fe80::/10 upper bound satisfies provider IPv6 requirement",
			addrs:     []netlink.Addr{v6LinkLocalUpper},
			require:   requireIPv6Address,
			wantReady: true,
		},
		{
			name:       "tentative link-local IPv6 blocks provider IPv6 requirement",
			addrs:      []netlink.Addr{v6LinkLocalTentative},
			require:    requireIPv6Address,
			wantReady:  false,
			wantReason: "tentative",
		},
		{
			name:      "ready link-local IPv4 satisfies link-local IPv4 scope",
			addrs:     []netlink.Addr{v4LinkLocal},
			require:   requireIPv4LinkLocalAddress,
			wantReady: true,
		},
		{
			name:       "link-local IPv4 does not satisfy off-link IPv4 scope",
			addrs:      []netlink.Addr{v4LinkLocal},
			require:    requireIPv4Address,
			wantReady:  false,
			wantReason: "missing ready IPv4 address",
		},
		{
			name:       "DAD failed global IPv6 is not ready",
			addrs:      []netlink.Addr{v6DADFailed},
			require:    requireIPv6Address,
			wantReady:  false,
			wantReason: "missing ready IPv6 address",
		},
		{
			name:       "IPv4 requirement rejects IPv6 only",
			addrs:      []netlink.Addr{v6Addr},
			require:    requireIPv4Address,
			wantReady:  false,
			wantReason: "missing ready IPv4 address",
		},
		{
			name:       "IPv6 requirement rejects IPv4 only",
			addrs:      []netlink.Addr{v4Addr},
			require:    requireIPv6Address,
			wantReady:  false,
			wantReason: "missing ready IPv6 address",
		},
		{
			name:      "IPv4 requirement accepts ready IPv4",
			addrs:     []netlink.Addr{v4Addr},
			require:   requireIPv4Address,
			wantReady: true,
		},
		{
			name:      "IPv6 requirement accepts ready IPv6",
			addrs:     []netlink.Addr{v6Addr},
			require:   requireIPv6Address,
			wantReady: true,
		},
		{
			name:      "any address accepts ready IPv4",
			addrs:     []netlink.Addr{v4Addr},
			require:   requireAnyAddress,
			wantReady: true,
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				ready, reason := addressesReady(testCase.addrs, testCase.require)
				if ready != testCase.wantReady {
					t.Fatalf("ready=%t reason=%q, want %t", ready, reason, testCase.wantReady)
				}

				if testCase.wantReason != "" && !strings.Contains(reason, testCase.wantReason) {
					t.Fatalf("reason = %q, want substring %q", reason, testCase.wantReason)
				}
			},
		)
	}
}

func TestWANAddressRequirementMatchesProbeScope(t *testing.T) {
	t.Parallel()

	linkLocalV4 := Config{
		TargetsV4: []netip.Addr{netip.MustParseAddr("169.254.1.1")},
	}
	wan := WAN{WANRef: controller.WANRef{Name: "att", Iface: "att0"}}

	if got := wan.ipv4AddressRequirement(linkLocalV4); got != requireIPv4LinkLocalAddress {
		t.Fatalf(
			"link-local IPv4 target requirement = %v, want %v",
			got,
			requireIPv4LinkLocalAddress,
		)
	}

	withHTTP := linkLocalV4
	withHTTP.HTTPURLs = []string{"https://probe.example/healthz"}
	if got := wan.ipv4AddressRequirement(withHTTP); got != requireIPv4Address {
		t.Fatalf("HTTPv4 requirement = %v, want %v", got, requireIPv4Address)
	}

	offLink := Config{
		TargetsV4: []netip.Addr{
			netip.MustParseAddr("169.254.1.1"),
			netip.MustParseAddr("192.0.2.1"),
		},
	}
	if got := wan.ipv4AddressRequirement(offLink); got != requireIPv4Address {
		t.Fatalf("mixed IPv4 target requirement = %v, want %v", got, requireIPv4Address)
	}
}

func TestRunCycleDelaysProbesPerProviderUntilRequiredInterfacesAreReady(t *testing.T) {
	t.Parallel()

	readyByIface := map[string]bool{
		"enatt0":   false,
		"underlay": false,
		"encom0":   true,
	}
	probeCallsByIface := make(map[string]int)
	probeSucceedsByIface := map[string]bool{
		"enatt0": false,
		"encom0": true,
	}
	probePing := func(
		_ context.Context,
		iface string,
		_ netip.Addr,
		_ time.Duration,
	) (time.Duration, error) {
		probeCallsByIface[iface]++
		if probeSucceedsByIface[iface] {
			return time.Millisecond, nil
		}

		return 0, errors.New("probe failed")
	}
	noHTTP := func(_ context.Context, _ string, _ string, _ time.Duration) (int, error) {
		return 0, errors.New("http unavailable")
	}

	store := wanstate.New()
	listenerCalls := 0
	store.SetFailedProbeListener(func() { listenerCalls++ })

	cfg := Config{
		StateFile:         filepath.Join(t.TempDir(), "mwan-health.state"),
		TargetsV4:         []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		TargetsV6:         []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		Timeout:           time.Second,
		Interval:          10 * time.Second,
		PingCount:         1,
		SuccessThreshold:  1,
		FailureThreshold:  2,
		RecoveryThreshold: 1,
		WANs: []WAN{
			{
				WANRef:             controller.WANRef{Name: "att", Iface: "enatt0"},
				RequiredInterfaces: []string{"underlay"},
			},
			{
				WANRef: controller.WANRef{Name: "comcast", Iface: "encom0"},
			},
		},
	}

	now := time.Date(2026, time.December, 16, 0, 0, 0, 0, time.UTC)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	module := &Module{
		BaseModule: controller.NewBaseModule(moduleName),
		cfg:        cfg,
		clock:      fixedClock{now: now},
		statuses: map[string]wanStatus{
			"att":     {State: StateUnknown},
			"comcast": {State: StateUnknown},
		},
		probeV4:    probePing,
		probeV6:    probePing,
		probeHTTP4: noHTTP,
		probeHTTP6: noHTTP,
		checkInterfaceReady: func(iface string, _ addressRequirement) (bool, string) {
			if readyByIface[iface] {
				return true, ""
			}

			return false, "not ready"
		},
	}
	module.InitBase(&controller.Env{Log: log, LiveState: store}, "module", moduleName)

	// att is unready while comcast is ready: comcast probes and turns healthy, att stays unknown.
	if err := module.runCycle(context.Background(), log); err != nil {
		t.Fatalf("runCycle while att provider interface unready: %v", err)
	}

	if probeCallsByIface["enatt0"] != 0 || module.statuses["att"].State != StateUnknown ||
		probeCallsByIface["encom0"] == 0 || module.statuses["comcast"].State != StateHealthy ||
		store.Snapshot().FailedProbeEpoch != 0 || listenerCalls != 0 {
		t.Fatalf(
			"unready provider cycle: attProbes=%d attState=%s comcastProbes=%d comcastState=%s epoch=%d listener=%d",
			probeCallsByIface["enatt0"],
			module.statuses["att"].State,
			probeCallsByIface["encom0"],
			module.statuses["comcast"].State,
			store.Snapshot().FailedProbeEpoch,
			listenerCalls,
		)
	}

	// att provider interface is ready, but required underlay interface is not ready.
	readyByIface["enatt0"] = true
	if err := module.runCycle(context.Background(), log); err != nil {
		t.Fatalf("runCycle while att required interface unready: %v", err)
	}

	if probeCallsByIface["enatt0"] != 0 || module.statuses["att"].State != StateUnknown ||
		store.Snapshot().FailedProbeEpoch != 0 || listenerCalls != 0 {
		t.Fatalf(
			"unready required interface cycle: attProbes=%d state=%s epoch=%d listener=%d, want 0/unknown/0/0",
			probeCallsByIface["enatt0"],
			module.statuses["att"].State,
			store.Snapshot().FailedProbeEpoch,
			listenerCalls,
		)
	}

	// Both att interfaces are ready and the probe fails: epoch increments and listener fires.
	readyByIface["underlay"] = true
	if err := module.runCycle(context.Background(), log); err != nil {
		t.Fatalf("runCycle after all att interfaces ready (fail): %v", err)
	}

	if probeCallsByIface["enatt0"] == 0 ||
		store.Snapshot().FailedProbeEpoch != 1 || listenerCalls != 1 {
		t.Fatalf(
			"failed ready cycle: attProbes=%d epoch=%d listener=%d, want >0/1/1",
			probeCallsByIface["enatt0"],
			store.Snapshot().FailedProbeEpoch,
			listenerCalls,
		)
	}

	// Next passing cycle advances att verdict to healthy without incrementing FailedProbeEpoch.
	probeSucceedsByIface["enatt0"] = true
	if err := module.runCycle(context.Background(), log); err != nil {
		t.Fatalf("runCycle after all att interfaces ready (pass): %v", err)
	}

	if module.statuses["att"].State != StateHealthy ||
		store.Snapshot().FailedProbeEpoch != 1 || listenerCalls != 1 {
		t.Fatalf(
			"passing ready cycle: state=%s epoch=%d listener=%d, want healthy/1/1",
			module.statuses["att"].State,
			store.Snapshot().FailedProbeEpoch,
			listenerCalls,
		)
	}
}

type stepClock struct {
	now time.Time
}

func (c *stepClock) Now() time.Time {
	return c.now
}

func (c *stepClock) Advance(delta time.Duration) time.Time {
	c.now = c.now.Add(delta)

	return c.now
}

func TestRunCycleFailsHealthyWANWhenInterfaceLosesReadiness(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name      string
		dropIface string
	}{
		{name: "provider interface loses readiness", dropIface: "enatt0"},
		{name: "required interface loses readiness", dropIface: "underlay"},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				readyByIface := map[string]bool{
					"enatt0":   true,
					"underlay": true,
				}
				readyByIface[testCase.dropIface] = false

				v4Calls := 0
				v6Calls := 0
				probeV4 := func(
					_ context.Context,
					_ string,
					_ netip.Addr,
					_ time.Duration,
				) (time.Duration, error) {
					v4Calls++

					return time.Millisecond, nil
				}
				probeV6 := func(
					_ context.Context,
					_ string,
					_ netip.Addr,
					_ time.Duration,
				) (time.Duration, error) {
					v6Calls++

					return time.Millisecond, nil
				}
				noHTTP := func(_ context.Context, _ string, _ string, _ time.Duration) (int, error) {
					return 0, errors.New("http unavailable")
				}

				store := wanstate.New()
				listenerCalls := 0
				store.SetFailedProbeListener(func() { listenerCalls++ })

				clock := &stepClock{now: time.Date(2026, time.December, 18, 0, 0, 0, 0, time.UTC)}
				log := slog.New(slog.NewTextHandler(io.Discard, nil))
				module := &Module{
					BaseModule: controller.NewBaseModule(moduleName),
					cfg: Config{
						StateFile:         filepath.Join(t.TempDir(), "mwan-health.state"),
						TargetsV4:         []netip.Addr{netip.MustParseAddr("192.0.2.1")},
						TargetsV6:         []netip.Addr{netip.MustParseAddr("2001:db8::1")},
						Timeout:           time.Second,
						Interval:          10 * time.Second,
						PingCount:         1,
						SuccessThreshold:  1,
						FailureThreshold:  2,
						RecoveryThreshold: 1,
						WANs: []WAN{
							{
								WANRef:             controller.WANRef{Name: "att", Iface: "enatt0"},
								RequiredInterfaces: []string{"underlay"},
							},
						},
					},
					clock:      clock,
					statuses:   map[string]wanStatus{"att": {State: StateUnknown}},
					probeV4:    probeV4,
					probeV6:    probeV6,
					probeHTTP4: noHTTP,
					probeHTTP6: noHTTP,
					checkInterfaceReady: func(iface string, _ addressRequirement) (bool, string) {
						if readyByIface[iface] {
							return true, ""
						}

						return false, "not ready"
					},
				}
				module.InitBase(&controller.Env{Log: log, LiveState: store}, "module", moduleName)

				// While StateUnknown, an unready interface delays probes and keeps StateUnknown.
				if err := module.runCycle(context.Background(), log); err != nil {
					t.Fatalf("runCycle while unknown and unready: %v", err)
				}

				if v4Calls != 0 || v6Calls != 0 || module.statuses["att"].State != StateUnknown ||
					!module.lastProbeAt["att"].IsZero() || store.Snapshot().FailedProbeEpoch != 0 ||
					listenerCalls != 0 {
					t.Fatalf(
						"unknown unready cycle: v4=%d v6=%d state=%s lastProbe=%v epoch=%d listener=%d",
						v4Calls,
						v6Calls,
						module.statuses["att"].State,
						module.lastProbeAt["att"],
						store.Snapshot().FailedProbeEpoch,
						listenerCalls,
					)
				}

				// Becoming ready lets probes succeed and establish StateHealthy.
				readyByIface[testCase.dropIface] = true
				healthyAt := clock.Advance(10 * time.Second)
				if err := module.runCycle(context.Background(), log); err != nil {
					t.Fatalf("runCycle after ready: %v", err)
				}

				if v4Calls == 0 || v6Calls == 0 || module.statuses["att"].State != StateHealthy ||
					!module.lastTransition["att"].Equal(healthyAt) ||
					store.Snapshot().FailedProbeEpoch != 0 {
					t.Fatalf(
						"healthy cycle: v4=%d v6=%d state=%s transition=%v epoch=%d",
						v4Calls,
						v6Calls,
						module.statuses["att"].State,
						module.lastTransition["att"],
						store.Snapshot().FailedProbeEpoch,
					)
				}

				// Losing readiness after StateHealthy skips probes, counts failure, and increments epoch.
				v4Calls = 0
				v6Calls = 0
				readyByIface[testCase.dropIface] = false
				firstFailAt := clock.Advance(10 * time.Second)
				if err := module.runCycle(context.Background(), log); err != nil {
					t.Fatalf("runCycle first failure after readiness loss: %v", err)
				}

				if v4Calls != 0 || v6Calls != 0 || module.statuses["att"].State != StateHealthy ||
					module.statuses["att"].FailCount != 1 ||
					!module.lastProbeAt["att"].Equal(firstFailAt) ||
					store.Snapshot().FailedProbeEpoch != 1 || listenerCalls != 1 {
					t.Fatalf(
						"first unready failure: v4=%d v6=%d state=%s fail=%d lastProbe=%v epoch=%d listener=%d",
						v4Calls,
						v6Calls,
						module.statuses["att"].State,
						module.statuses["att"].FailCount,
						module.lastProbeAt["att"],
						store.Snapshot().FailedProbeEpoch,
						listenerCalls,
					)
				}

				// A second unready cycle reaches FailureThreshold and marks WAN and families unhealthy.
				unhealthyAt := clock.Advance(10 * time.Second)
				if err := module.runCycle(context.Background(), log); err != nil {
					t.Fatalf("runCycle second failure after readiness loss: %v", err)
				}

				snapshot := store.Snapshot()
				member := snapshot.Health["att"]
				if v4Calls != 0 || v6Calls != 0 || module.statuses["att"].State != StateUnhealthy ||
					module.statuses["att"].FailCount != 2 ||
					!module.lastProbeAt["att"].Equal(unhealthyAt) ||
					!module.lastTransition["att"].Equal(unhealthyAt) ||
					snapshot.FailedProbeEpoch != 2 || listenerCalls != 2 ||
					member.Verdict != wanstate.HealthUnhealthy ||
					member.V4Verdict != wanstate.HealthUnhealthy ||
					member.V6Verdict != wanstate.HealthUnhealthy {
					t.Fatalf(
						"second unready failure: v4=%d v6=%d state=%s fail=%d lastProbe=%v transition=%v epoch=%d listener=%d member=%+v",
						v4Calls,
						v6Calls,
						module.statuses["att"].State,
						module.statuses["att"].FailCount,
						module.lastProbeAt["att"],
						module.lastTransition["att"],
						snapshot.FailedProbeEpoch,
						listenerCalls,
						member,
					)
				}
			},
		)
	}
}

func TestRunCycleEvaluatesReadinessIndependentlyPerAddressFamily(t *testing.T) {
	t.Parallel()

	v4Ready := true
	v6Ready := false
	v4Calls := 0
	v6Calls := 0

	probeV4 := func(
		_ context.Context,
		_ string,
		_ netip.Addr,
		_ time.Duration,
	) (time.Duration, error) {
		v4Calls++

		return time.Millisecond, nil
	}
	probeV6 := func(
		_ context.Context,
		_ string,
		_ netip.Addr,
		_ time.Duration,
	) (time.Duration, error) {
		v6Calls++

		return time.Millisecond, nil
	}
	noHTTP := func(_ context.Context, _ string, _ string, _ time.Duration) (int, error) {
		return 0, errors.New("http unavailable")
	}

	store := wanstate.New()
	clock := &stepClock{now: time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	module := &Module{
		BaseModule: controller.NewBaseModule(moduleName),
		cfg: Config{
			StateFile:         filepath.Join(t.TempDir(), "mwan-health.state"),
			TargetsV4:         []netip.Addr{netip.MustParseAddr("192.0.2.1")},
			TargetsV6:         []netip.Addr{netip.MustParseAddr("2001:db8::1")},
			Timeout:           time.Second,
			Interval:          10 * time.Second,
			PingCount:         1,
			SuccessThreshold:  1,
			FailureThreshold:  2,
			RecoveryThreshold: 1,
			WANs: []WAN{
				{WANRef: controller.WANRef{Name: "att", Iface: "enatt0"}},
			},
		},
		clock:      clock,
		probeV4:    probeV4,
		probeV6:    probeV6,
		probeHTTP4: noHTTP,
		probeHTTP6: noHTTP,
		checkInterfaceReady: func(_ string, require addressRequirement) (bool, string) {
			switch require {
			case requireIPv4Address, requireIPv4LinkLocalAddress:
				if v4Ready {
					return true, ""
				}

				return false, "missing ready IPv4 address"
			case requireIPv6Address:
				if v6Ready {
					return true, ""
				}

				return false, "tentative address present"
			case requireAnyAddress:
				if v4Ready || v6Ready {
					return true, ""
				}

				return false, "missing ready IP address"
			}

			return false, "unexpected requirement"
		},
	}
	module.InitBase(&controller.Env{Log: log, LiveState: store}, "module", moduleName)
	module.initStatuses(module.cfg)

	// IPv4 is ready while IPv6 is still tentative: only IPv4 probes run.
	if err := module.runCycle(t.Context(), log); err != nil {
		t.Fatalf("runCycle with IPv4 ready and IPv6 tentative: %v", err)
	}

	member := store.Snapshot().Health["att"]
	if v4Calls != 1 || v6Calls != 0 ||
		member.Verdict != wanstate.HealthHealthy ||
		member.V4Verdict != wanstate.HealthHealthy ||
		member.V6Verdict != wanstate.HealthUnknown {
		t.Fatalf("IPv4-only ready cycle: v4=%d v6=%d member=%+v", v4Calls, v6Calls, member)
	}

	if module.needsUnknownProbe(t.Context(), log) {
		t.Fatal("needsUnknownProbe() = true while unprobed IPv6 family remains tentative")
	}

	// Completing IPv6 DAD makes needsUnknownProbe report true immediately without waiting Interval.
	v6Ready = true
	if !module.needsUnknownProbe(t.Context(), log) {
		t.Fatal("needsUnknownProbe() = false after IPv6 family became ready")
	}

	clock.Advance(2 * time.Second)
	if err := module.runCycle(t.Context(), log); err != nil {
		t.Fatalf("runCycle after IPv6 became ready: %v", err)
	}

	member = store.Snapshot().Health["att"]
	if v4Calls != 2 || v6Calls != 1 ||
		member.Verdict != wanstate.HealthHealthy ||
		member.V4Verdict != wanstate.HealthHealthy ||
		member.V6Verdict != wanstate.HealthHealthy {
		t.Fatalf("dual-stack ready cycle: v4=%d v6=%d member=%+v", v4Calls, v6Calls, member)
	}

	// Losing IPv6 readiness transitions only IPv6 to unhealthy while IPv4 remains healthy.
	v6Ready = false

	for range 2 {
		clock.Advance(10 * time.Second)
		if err := module.runCycle(t.Context(), log); err != nil {
			t.Fatalf("runCycle after IPv6 readiness loss: %v", err)
		}
	}

	member = store.Snapshot().Health["att"]
	if v4Calls != 4 || v6Calls != 1 ||
		member.Verdict != wanstate.HealthHealthy ||
		member.V4Verdict != wanstate.HealthHealthy ||
		member.V6Verdict != wanstate.HealthUnhealthy {
		t.Fatalf("after IPv6 readiness loss: v4=%d v6=%d member=%+v", v4Calls, v6Calls, member)
	}
}

func TestReconcileTracksStartupProbeWorkerAndHonorsContextCancel(t *testing.T) {
	t.Parallel()

	probeEntered := make(chan struct{}, 1)
	probeExited := make(chan struct{}, 1)

	blockingProbe := func(
		ctx context.Context,
		_ string,
		_ netip.Addr,
		_ time.Duration,
	) (time.Duration, error) {
		select {
		case probeEntered <- struct{}{}:
		default:
		}

		<-ctx.Done()
		select {
		case probeExited <- struct{}{}:
		default:
		}

		return 0, ctx.Err()
	}
	noHTTP := func(_ context.Context, _ string, _ string, _ time.Duration) (int, error) {
		return 0, errors.New("http unavailable")
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()
	module := &Module{
		BaseModule: controller.NewBaseModule(moduleName),
		cfg: Config{
			StateFile: filepath.Join(t.TempDir(), "mwan-health.state"),
			TargetsV4: []netip.Addr{
				netip.MustParseAddr("192.0.2.1"),
				netip.MustParseAddr("192.0.2.2"),
			},
			Timeout:   time.Second,
			Interval:  time.Minute,
			PingCount: 1,
			WANs: []WAN{
				{WANRef: controller.WANRef{Name: "att", Iface: "enatt0"}},
			},
			SuccessThreshold:  1,
			FailureThreshold:  1,
			RecoveryThreshold: 1,
		},
		clock: fixedClock{
			now: time.Date(2026, time.December, 18, 0, 0, 0, 0, time.UTC),
		},
		probeV4:             blockingProbe,
		probeV6:             blockingProbe,
		probeHTTP4:          noHTTP,
		probeHTTP6:          noHTTP,
		checkInterfaceReady: func(string, addressRequirement) (bool, string) { return true, "" },
	}
	module.InitBase(&controller.Env{Log: log, LiveState: store}, "module", moduleName)
	module.initStatuses(module.cfg)

	reconcileCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	reconcileDone := make(chan error, 1)
	go func() {
		reconcileDone <- module.Reconcile(reconcileCtx, log)
	}()

	select {
	case <-probeEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for startup probe worker to enter probe")
	}

	waitDone := make(chan struct{})
	go func() {
		module.Wait()
		close(waitDone)
	}()

	select {
	case <-waitDone:
		t.Fatal("Module.Wait returned while startup probe worker was still active")
	default:
	}

	cancel()

	select {
	case err := <-reconcileDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Reconcile error after cancel = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Reconcile to return on context cancellation")
	}

	select {
	case <-probeExited:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for startup probe worker to observe ctx.Done")
	}

	select {
	case <-waitDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Module.Wait to complete after startup probe cancellation")
	}
}

func TestRunCycleProbesGlobalIPv6WithLinkLocalOnlyISPInterface(t *testing.T) {
	t.Parallel()

	globalTarget := netip.MustParseAddr("2606:4700:4700::1111")
	tentativeLinkLocal := netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("fe80::1")},
		Flags: unix.IFA_F_TENTATIVE,
	}
	readyLinkLocal := netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("fe80::1")},
	}
	underlayLinkLocal := netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("fe80::99")},
	}
	underlayGlobal := netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("2001:db8::99")},
	}

	for _, testCase := range []struct {
		name               string
		httpURLs           []string
		requiredInterfaces []string
		wantHTTP6Calls     int
	}{
		{
			name:           "global TargetsV6 on link-local ISP interface",
			httpURLs:       nil,
			wantHTTP6Calls: 0,
		},
		{
			name:           "global TargetsV6 and HTTPURLs on link-local ISP interface",
			httpURLs:       []string{"https://probe.example/healthz"},
			wantHTTP6Calls: 1,
		},
		{
			name:               "tunnel underlay still requires non-link-local address",
			httpURLs:           []string{"https://probe.example/healthz"},
			requiredInterfaces: []string{"underlay0"},
			wantHTTP6Calls:     1,
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				addrsByIface := map[string][]netlink.Addr{
					"enatt0":    {tentativeLinkLocal},
					"underlay0": {underlayLinkLocal},
				}
				ping6Calls := 0
				http6Calls := 0
				var lastTarget netip.Addr
				var lastURL string

				probeV6 := func(
					_ context.Context,
					_ string,
					target netip.Addr,
					_ time.Duration,
				) (time.Duration, error) {
					ping6Calls++
					lastTarget = target

					return time.Millisecond, nil
				}
				probeHTTP6 := func(
					_ context.Context,
					_ string,
					url string,
					_ time.Duration,
				) (int, error) {
					http6Calls++
					lastURL = url

					return 200, nil
				}
				unexpectedV4 := func(
					_ context.Context,
					_ string,
					_ netip.Addr,
					_ time.Duration,
				) (time.Duration, error) {
					return 0, errors.New("unexpected IPv4 ping")
				}
				unexpectedHTTP4 := func(
					_ context.Context,
					_ string,
					_ string,
					_ time.Duration,
				) (int, error) {
					return 0, errors.New("unexpected IPv4 HTTP probe")
				}

				store := wanstate.New()
				clock := &stepClock{
					now: time.Date(2026, time.December, 19, 0, 0, 0, 0, time.UTC),
				}
				log := slog.New(slog.NewTextHandler(io.Discard, nil))
				module := &Module{
					BaseModule: controller.NewBaseModule(moduleName),
					cfg: Config{
						StateFile:         filepath.Join(t.TempDir(), "mwan-health.state"),
						TargetsV6:         []netip.Addr{globalTarget},
						HTTPURLs:          testCase.httpURLs,
						Timeout:           time.Second,
						Interval:          10 * time.Second,
						PingCount:         1,
						SuccessThreshold:  1,
						FailureThreshold:  2,
						RecoveryThreshold: 1,
						WANs: []WAN{
							{
								WANRef:             controller.WANRef{Name: "att", Iface: "enatt0"},
								RequiredInterfaces: testCase.requiredInterfaces,
							},
						},
					},
					clock:      clock,
					probeV4:    unexpectedV4,
					probeV6:    probeV6,
					probeHTTP4: unexpectedHTTP4,
					probeHTTP6: probeHTTP6,
					checkInterfaceReady: func(
						iface string,
						require addressRequirement,
					) (bool, string) {
						return addressesReady(addrsByIface[iface], require)
					},
				}
				module.InitBase(&controller.Env{Log: log, LiveState: store}, "module", moduleName)
				module.initStatuses(module.cfg)

				// Tentative fe80::1 alone delays IPv6 probes.
				if module.needsUnknownProbe(t.Context(), log) {
					t.Fatal("needsUnknownProbe() = true while fe80::1 is tentative")
				}

				if err := module.runCycle(t.Context(), log); err != nil {
					t.Fatalf("runCycle with tentative fe80::1: %v", err)
				}

				if ping6Calls != 0 || http6Calls != 0 ||
					module.statuses["att"].State != StateUnknown {
					t.Fatalf(
						"tentative fe80::1 cycle: ping6=%d http6=%d state=%s, want 0/0/unknown",
						ping6Calls,
						http6Calls,
						module.statuses["att"].State,
					)
				}

				// DAD finishes on enatt0, leaving only non-tentative fe80::1 on enatt0.
				addrsByIface["enatt0"] = []netlink.Addr{readyLinkLocal}

				if len(testCase.requiredInterfaces) > 0 {
					// Required underlay interface with only fe80::99 still blocks probes.
					if module.needsUnknownProbe(t.Context(), log) {
						t.Fatal("needsUnknownProbe() = true while underlay only has fe80::99")
					}

					if err := module.runCycle(t.Context(), log); err != nil {
						t.Fatalf("runCycle with link-local-only underlay: %v", err)
					}

					if ping6Calls != 0 || http6Calls != 0 ||
						module.statuses["att"].State != StateUnknown {
						t.Fatalf(
							"link-local underlay cycle: ping6=%d http6=%d state=%s, want 0/0/unknown",
							ping6Calls,
							http6Calls,
							module.statuses["att"].State,
						)
					}

					addrsByIface["underlay0"] = []netlink.Addr{underlayLinkLocal, underlayGlobal}
				}

				if !module.needsUnknownProbe(t.Context(), log) {
					t.Fatal("needsUnknownProbe() = false after fe80::1 became ready")
				}

				if err := module.runCycle(t.Context(), log); err != nil {
					t.Fatalf("runCycle with ready fe80::1: %v", err)
				}

				member := store.Snapshot().Health["att"]
				if ping6Calls != 1 || lastTarget != globalTarget ||
					http6Calls != testCase.wantHTTP6Calls ||
					(testCase.wantHTTP6Calls > 0 && lastURL != testCase.httpURLs[0]) ||
					module.statuses["att"].State != StateHealthy ||
					member.Verdict != wanstate.HealthHealthy ||
					member.V6Verdict != wanstate.HealthHealthy {
					t.Fatalf(
						"ready fe80::1 cycle: ping6=%d target=%v http6=%d url=%q state=%s member=%+v",
						ping6Calls,
						lastTarget,
						http6Calls,
						lastURL,
						module.statuses["att"].State,
						member,
					)
				}
			},
		)
	}
}
