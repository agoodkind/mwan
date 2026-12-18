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
	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/wanstate"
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
				WANRef:             ifmgr.WANRef{Name: "att", Iface: "att0"},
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

	for _, testCase := range []struct {
		name       string
		addrs      []netlink.Addr
		require    addressRequirement
		wantReady  bool
		wantReason string
	}{
		{
			name:       "no addresses is not ready",
			addrs:      nil,
			require:    requireAnyAddress,
			wantReady:  false,
			wantReason: "missing ready IP address",
		},
		{
			name:       "tentative global IPv6 blocks readiness",
			addrs:      []netlink.Addr{v4Addr, v6Tentative},
			require:    requireAnyAddress,
			wantReady:  false,
			wantReason: "tentative",
		},
		{
			name:       "link local alone is not ready",
			addrs:      []netlink.Addr{v6LinkLocal},
			require:    requireAnyAddress,
			wantReady:  false,
			wantReason: "missing ready IP address",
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
				WANRef:             ifmgr.WANRef{Name: "att", Iface: "enatt0"},
				RequiredInterfaces: []string{"underlay"},
			},
			{
				WANRef: ifmgr.WANRef{Name: "comcast", Iface: "encom0"},
			},
		},
	}

	now := time.Date(2026, time.December, 16, 0, 0, 0, 0, time.UTC)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	module := &Module{
		BaseModule: ifmgr.NewBaseModule(moduleName),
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
	module.InitBase(&ifmgr.Env{Log: log, LiveState: store}, "module", moduleName)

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
					BaseModule: ifmgr.NewBaseModule(moduleName),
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
								WANRef:             ifmgr.WANRef{Name: "att", Iface: "enatt0"},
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
				module.InitBase(&ifmgr.Env{Log: log, LiveState: store}, "module", moduleName)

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
