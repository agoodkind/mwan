package bgpsessions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestSessionTransportReadiness(t *testing.T) {
	origInterfaceByName := interfaceByName
	origHostAddrList := hostAddrList
	t.Cleanup(func() {
		interfaceByName = origInterfaceByName
		hostAddrList = origHostAddrList
	})

	log := slog.New(slog.DiscardHandler)
	v6Local := netip.MustParseAddr("2001:db8:1::1")
	v6LinkLocal := netip.MustParseAddr("fe80::1")
	v4Local := netip.MustParseAddr("192.0.2.1")
	v4LinkLocal := netip.MustParseAddr("169.254.10.1")

	t.Run(
		"absent interface returns empty transport",
		func(t *testing.T) {
			interfaceByName = func(string) (*net.Interface, error) {
				return nil, errors.New("no such network interface")
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				t.Fatal("hostAddrList should not run for absent interface")

				return nil, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
				},
			)
			if err != nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"\", nil)", got, err)
			}
		},
	)

	t.Run(
		"down interface returns empty transport",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: 0}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				t.Fatal("hostAddrList should not run for down interface")

				return nil, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err != nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"\", nil)", got, err)
			}
		},
	)

	t.Run(
		"up interface without local address is ready",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				t.Fatal("hostAddrList should not run without local address")

				return nil, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
				},
			)
			if err != nil || got != "index=7" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"index=7\", nil)", got, err)
			}
		},
	)

	t.Run(
		"missing IPv6 local address waits and warns",
		func(t *testing.T) {
			var logBuf bytes.Buffer
			warnLog := slog.New(
				slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}),
			)
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			var gotFamily int
			hostAddrList = func(family int) ([]netlink.Addr, error) {
				gotFamily = family

				return []netlink.Addr{
					{IPNet: &net.IPNet{IP: net.ParseIP("2001:db8:1::2")}, Flags: 0},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				warnLog,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err != nil || got != "" || gotFamily != unix.AF_INET6 {
				t.Fatalf(
					"sessionTransport = (%q, %v) family=%d, want (\"\", nil) AF_INET6",
					got,
					err,
					gotFamily,
				)
			}

			if !strings.Contains(logBuf.String(), "level=WARN") ||
				!strings.Contains(logBuf.String(), "session local address not ready") {
				t.Fatalf("expected WARN log for missing local address, got %q", logBuf.String())
			}
		},
	)

	t.Run(
		"tentative IPv6 local address waits and warns",
		func(t *testing.T) {
			var logBuf bytes.Buffer
			warnLog := slog.New(
				slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}),
			)
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet: &net.IPNet{
							IP: net.ParseIP(v6Local.String()),
						},
						Flags: unix.IFA_F_TENTATIVE,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				warnLog,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err != nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"\", nil)", got, err)
			}

			if !strings.Contains(logBuf.String(), "level=WARN") ||
				!strings.Contains(logBuf.String(), "session local address not ready") {
				t.Fatalf("expected WARN log for tentative local address, got %q", logBuf.String())
			}
		},
	)

	t.Run(
		"usable IPv6 local address on another local interface is ready",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet: &net.IPNet{
							IP: net.ParseIP(v6Local.String()),
						},
						LinkIndex: 1,
						Flags:     unix.IFA_F_PERMANENT,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err != nil || got != "index=7" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"index=7\", nil)", got, err)
			}
		},
	)

	t.Run(
		"link-local IPv6 address on another interface waits and warns",
		func(t *testing.T) {
			var logBuf bytes.Buffer
			warnLog := slog.New(
				slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}),
			)
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet: &net.IPNet{
							IP: net.ParseIP(v6LinkLocal.String()),
						},
						LinkIndex: 3,
						Flags:     unix.IFA_F_PERMANENT,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				warnLog,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6LinkLocal},
				},
			)
			if err != nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"\", nil)", got, err)
			}

			if !strings.Contains(logBuf.String(), "level=WARN") ||
				!strings.Contains(logBuf.String(), "session local address not ready") {
				t.Fatalf(
					"expected WARN log for foreign link-local address, got %q",
					logBuf.String(),
				)
			}
		},
	)

	t.Run(
		"link-local IPv6 address on matching interface is ready",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet: &net.IPNet{
							IP: net.ParseIP(v6LinkLocal.String()),
						},
						LinkIndex: 7,
						Flags:     unix.IFA_F_PERMANENT,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6LinkLocal},
				},
			)
			if err != nil || got != "index=7" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"index=7\", nil)", got, err)
			}
		},
	)

	t.Run(
		"link-local IPv4 address requires matching interface index",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 9, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet:     &net.IPNet{IP: net.ParseIP(v4LinkLocal.String())},
						LinkIndex: 2,
						Flags:     0,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v4LinkLocal},
				},
			)
			if err != nil || got != "" {
				t.Fatalf(
					"sessionTransport foreign IPv4 link-local = (%q, %v), want (\"\", nil)",
					got,
					err,
				)
			}

			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet:     &net.IPNet{IP: net.ParseIP(v4LinkLocal.String())},
						LinkIndex: 9,
						Flags:     0,
					},
				}, nil
			}

			got, err = sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v4LinkLocal},
				},
			)
			if err != nil || got != "index=9" {
				t.Fatalf(
					"sessionTransport matching IPv4 link-local = (%q, %v), want (\"index=9\", nil)",
					got,
					err,
				)
			}
		},
	)

	t.Run(
		"usable IPv4 local address queries AF_INET",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 9, Name: name, Flags: net.FlagUp}, nil
			}
			var gotFamily int
			hostAddrList = func(family int) ([]netlink.Addr, error) {
				gotFamily = family

				return []netlink.Addr{
					{IPNet: &net.IPNet{IP: net.ParseIP(v4Local.String())}, Flags: 0},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v4Local},
				},
			)
			if err != nil || got != "index=9" || gotFamily != unix.AF_INET {
				t.Fatalf(
					"sessionTransport = (%q, %v) family=%d, want (\"index=9\", nil) AF_INET",
					got,
					err,
					gotFamily,
				)
			}
		},
	)

	t.Run(
		"address read failure returns error",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return nil, errors.New("netlink failed")
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err == nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want error", got, err)
			}
		},
	)
}

type wrongModuleConfig struct{}

func (wrongModuleConfig) ModuleConfigName() string { return "wrong" }

func loopbackInterfaceName(t *testing.T) string {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}

	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			return iface.Name
		}
	}

	t.Fatal("loopback interface not found")

	return ""
}

func testSession(connID, name, iface, peer string, metric uint32, timers *bfd.Timers) Session {
	return Session{
		WANRef: controller.WANRef{ID: connectionid.ID(connID), Name: connID, Iface: iface},
		Config: bgp.SessionConfig{
			Name:             name,
			Families:         []bgp.Family{bgp.FamilyIPv6Unicast},
			RouterID:         netip.MustParseAddr("192.0.2.1"),
			LocalASN:         64512,
			RemoteASN:        64513,
			PeerAddress:      netip.MustParseAddr(peer),
			PeerPort:         179,
			KeepaliveSeconds: 1,
			HoldSeconds:      3,
			RouteMetric:      metric,
			BFD:              timers,
		},
	}
}

func TestReconfigureValidationErrors(t *testing.T) {
	iface := loopbackInterfaceName(t)
	stateFile := filepath.Join(t.TempDir(), "sessions.json")
	initial := testSession("isp-a", "peer-a", iface, "2001:db8:1::2", 101, nil)
	baseCfg := Config{
		OVSDataplane: true,
		Sessions:     []Session{initial},
		StateFile:    stateFile,
	}

	module, err := New(baseCfg)
	if err != nil {
		t.Fatal(err)
	}

	store := wanstate.New()
	log := slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		module.Wait()
	})

	if err := module.Init(ctx, &controller.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}

	if err := module.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	originalSession := module.sessions[0].session
	if !module.sessions[0].running {
		t.Fatal("initial session did not start")
	}

	err = module.Reconfigure(ctx, wrongModuleConfig{})
	if !errors.Is(err, controller.ErrReloadSettings) {
		t.Fatalf("wrong config type returned %v, want %v", err, controller.ErrReloadSettings)
	}

	badStateFile := baseCfg
	badStateFile.StateFile = filepath.Join(t.TempDir(), "other.json")
	if err := module.Reconfigure(ctx, badStateFile); !errors.Is(err, controller.ErrReloadSettings) {
		t.Fatalf("changed state_file returned %v, want %v", err, controller.ErrReloadSettings)
	}

	badDataplane := baseCfg
	badDataplane.OVSDataplane = false
	if err := module.Reconfigure(ctx, badDataplane); !errors.Is(err, controller.ErrReloadSettings) {
		t.Fatalf("changed OVSDataplane returned %v, want %v", err, controller.ErrReloadSettings)
	}

	invalidTimers := &bfd.Timers{MinTxMillis: bfd.MaxIntervalMillis + 1}
	invalidSession := testSession("isp-b", "bad-peer", iface, "2001:db8:2::2", 102, invalidTimers)
	badConfig := baseCfg
	badConfig.Sessions = []Session{initial, invalidSession}
	if err := module.Reconfigure(ctx, badConfig); err == nil {
		t.Fatal("expected error for invalid BFD interval")
	}

	if len(module.sessions) != 1 || module.sessions[0].session != originalSession ||
		!module.sessions[0].running {
		t.Fatal("failed reconfigure stopped or replaced running session")
	}
}

func TestReconfigureAddUpdateRemove(t *testing.T) {
	iface := loopbackInterfaceName(t)
	stateFile := filepath.Join(t.TempDir(), "sessions.json")
	sessionA := testSession("isp-a", "peer-a", iface, "2001:db8:1::2", 101, nil)
	timersB := &bfd.Timers{MinTxMillis: 100, MinRxMillis: 100, Multiplier: 3}
	sessionB := testSession("isp-b", "peer-b", iface, "2001:db8:2::2", 102, timersB)

	module, err := New(Config{
		OVSDataplane: true,
		Sessions:     []Session{sessionA},
		StateFile:    stateFile,
	})
	if err != nil {
		t.Fatal(err)
	}

	store := wanstate.New()
	log := slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		module.Wait()
	})

	if err := module.Init(ctx, &controller.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}

	if err := module.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	ptrA := module.sessions[0].session
	if !module.sessions[0].running {
		t.Fatal("session A did not start")
	}

	// Add session B while keeping session A unchanged.
	addCfg := Config{
		OVSDataplane: true,
		Sessions:     []Session{sessionA, sessionB},
		StateFile:    stateFile,
	}
	if err := module.Reconfigure(ctx, addCfg); err != nil {
		t.Fatalf("add reconfigure failed: %v", err)
	}

	if len(module.sessions) != 2 {
		t.Fatalf("expected 2 sessions after add, got %d", len(module.sessions))
	}

	if module.sessions[0].session != ptrA || !module.sessions[0].running {
		t.Fatal("unchanged session A restarted when adding session B")
	}

	if module.sessions[1].running {
		t.Fatal("added session B should wait for Reconcile to start")
	}

	if err := module.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	ptrB := module.sessions[1].session
	if !module.sessions[1].running {
		t.Fatal("added session B did not start after Reconcile")
	}

	if len(store.BGPSessions("isp-b")) != 1 {
		t.Fatalf("expected 1 published session for isp-b, got %+v", store.BGPSessions("isp-b"))
	}

	// Update BFD timers on session B while keeping session A unchanged.
	updatedTimers := &bfd.Timers{MinTxMillis: 250, MinRxMillis: 250, Multiplier: 5}
	sessionBUpdated := testSession("isp-b", "peer-b", iface, "2001:db8:2::2", 102, updatedTimers)
	updateCfg := Config{
		OVSDataplane: true,
		Sessions:     []Session{sessionA, sessionBUpdated},
		StateFile:    stateFile,
	}
	if err := module.Reconfigure(ctx, updateCfg); err != nil {
		t.Fatalf("update reconfigure failed: %v", err)
	}

	if module.sessions[0].session != ptrA || !module.sessions[0].running {
		t.Fatal("unchanged session A restarted when updating session B timers")
	}

	if module.sessions[1].session == ptrB || module.sessions[1].running {
		t.Fatal("updated session B was not replaced and stopped")
	}

	if err := module.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	if !module.sessions[1].running {
		t.Fatal("updated session B did not start after Reconcile")
	}

	// Remove session B and verify LiveState clears isp-b while session A stays running.
	removeCfg := Config{
		OVSDataplane: true,
		Sessions:     []Session{sessionA},
		StateFile:    stateFile,
	}
	if err := module.Reconfigure(ctx, removeCfg); err != nil {
		t.Fatalf("remove reconfigure failed: %v", err)
	}

	if len(module.sessions) != 1 || module.sessions[0].session != ptrA ||
		!module.sessions[0].running {
		t.Fatal("unchanged session A restarted when removing session B")
	}

	if got := store.BGPSessions("isp-b"); got != nil {
		t.Fatalf("removed connection isp-b still has published sessions: %+v", got)
	}

	if got := store.BGPSessions("isp-a"); len(got) != 1 {
		t.Fatalf("expected 1 published session for isp-a, got %+v", got)
	}
}

type fakeClock struct {
	now time.Time
}

func (c *fakeClock) Now() time.Time { return c.now }

type scheduledTimer struct {
	callback func()
	stopped  bool
}

type fakeRouteWriter struct {
	mu      sync.Mutex
	routes  []netif.CurrentRoute
	deleted []netif.RouteSpec
}

func (w *fakeRouteWriter) ReconcileTableRoute(
	_ context.Context,
	_ *slog.Logger,
	_ netif.RouteSpec,
) error {
	return nil
}

func (w *fakeRouteWriter) DeleteTableRoute(
	_ context.Context,
	_ *slog.Logger,
	route netif.RouteSpec,
) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.deleted = append(w.deleted, route)

	return nil
}

func (w *fakeRouteWriter) ListProtocolRoutes(
	_ context.Context,
	_ *slog.Logger,
	_ string,
	_ int,
	_ int,
) ([]netif.CurrentRoute, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	return append([]netif.CurrentRoute(nil), w.routes...), nil
}

func (w *fakeRouteWriter) ListTableRoutes(
	_ context.Context,
	_ *slog.Logger,
	_ string,
	_ int,
) ([]netif.CurrentRoute, error) {
	return nil, nil
}

func TestReconfigureStopsUnstartedSessionRetentionTimer(t *testing.T) {
	const (
		iface         = "lo"
		retainedDest  = "2001:db8:cafe::/48"
		routeMetric   = 101
		restartWindow = 30
	)

	now := time.Unix(1_700_000_000, 0)
	clk := &fakeClock{now: now}
	deadline := now.Add(restartWindow * time.Second)
	stateFile := filepath.Join(t.TempDir(), "sessions.json")
	journalBytes, err := json.Marshal(journalDocument{
		Owners: []routeOwner{{Interface: iface, Metric: routeMetric}},
		Retaining: []retention{
			{
				routeOwner: routeOwner{Interface: iface, Metric: routeMetric},
				Deadline:   deadline,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(stateFile, journalBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	writer := &fakeRouteWriter{
		routes: []netif.CurrentRoute{
			{
				Family:   "inet6",
				Dest:     retainedDest,
				Dev:      iface,
				TableID:  unix.RT_TABLE_MAIN,
				Protocol: unix.RTPROT_BGP,
				Metric:   routeMetric,
			},
		},
	}

	var timersMu sync.Mutex
	var timers []*scheduledTimer
	afterFunc := func(_ time.Duration, callback func()) func() bool {
		timersMu.Lock()
		entry := &scheduledTimer{callback: callback}
		timers = append(timers, entry)
		timersMu.Unlock()

		return func() bool {
			timersMu.Lock()
			defer timersMu.Unlock()
			wasActive := !entry.stopped
			entry.stopped = true

			return wasActive
		}
	}

	initialTimers := &bfd.Timers{MinTxMillis: 100, MinRxMillis: 100, Multiplier: 3}
	initial := testSession("isp-a", "peer-a", iface, "2001:db8:1::2", routeMetric, initialTimers)
	initial.Config.GracefulRestartSeconds = restartWindow

	module, err := New(Config{
		OVSDataplane: true,
		Sessions:     []Session{initial},
		StateFile:    stateFile,
	})
	if err != nil {
		t.Fatal(err)
	}

	module.clock = clk
	module.makeSession = func(cfg bgp.SessionConfig, log *slog.Logger) (*bgp.Session, error) {
		return bgp.NewSessionWithDependencies(
			cfg,
			log,
			bgp.SessionDependencies{
				Clock:       clk,
				AfterFunc:   afterFunc,
				RouteWriter: writer,
			},
		)
	}

	store := wanstate.New()
	log := slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		module.Wait()
	})

	if err := module.Init(ctx, &controller.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}

	timersMu.Lock()
	if len(timers) != 1 {
		timersMu.Unlock()
		t.Fatalf("expected 1 retention timer after Init, got %d", len(timers))
	}

	oldTimer := timers[0]
	timersMu.Unlock()

	// Reconfigure replaces the unstarted session before Reconcile ever starts it.
	updatedTimers := &bfd.Timers{MinTxMillis: 250, MinRxMillis: 250, Multiplier: 5}
	updated := testSession("isp-a", "peer-a", iface, "2001:db8:1::2", routeMetric, updatedTimers)
	updated.Config.GracefulRestartSeconds = restartWindow
	if err := module.Reconfigure(
		ctx,
		Config{
			OVSDataplane: true,
			Sessions:     []Session{updated},
			StateFile:    stateFile,
		},
	); err != nil {
		t.Fatalf("Reconfigure failed: %v", err)
	}

	timersMu.Lock()
	oldStopped := oldTimer.stopped
	timersMu.Unlock()
	if !oldStopped {
		// Fire the still-active old timer to observe what it deletes at its deadline.
		oldTimer.callback()
		writer.mu.Lock()
		deleted := append([]netif.RouteSpec(nil), writer.deleted...)
		writer.mu.Unlock()
		t.Fatalf(
			"old unstarted session retention timer was not stopped; firing it deleted routes: %+v",
			deleted,
		)
	}

	// Even if a raced callback runs after CancelRetention, generation guard prevents deletion.
	oldTimer.callback()
	writer.mu.Lock()
	deletedCount := len(writer.deleted)
	writer.mu.Unlock()
	if deletedCount != 0 {
		t.Fatalf("cancelled old retention timer deleted %d routes", deletedCount)
	}

	// The replacement session inherits the active journal retention deadline.
	if retained := module.sessions[0].session.State().Retained; len(retained) != 1 ||
		retained[0].String() != retainedDest {
		t.Fatalf("replacement session retained = %v, want [%s]", retained, retainedDest)
	}
}
