package health

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/core/clock"
	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/wanstate"
)

type fakeProbeClient struct {
	ping4 func(context.Context, string, netip.Addr, time.Duration) (time.Duration, error)
	ping6 func(context.Context, string, netip.Addr, time.Duration) (time.Duration, error)
	http4 func(context.Context, string, string, time.Duration) (int, error)
	http6 func(context.Context, string, string, time.Duration) (int, error)
}

func (f fakeProbeClient) Ping4(
	ctx context.Context,
	iface string,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	if f.ping4 == nil {
		return 0, errors.New("ping4 disabled")
	}

	return f.ping4(ctx, iface, target, timeout)
}

func (f fakeProbeClient) Ping6(
	ctx context.Context,
	iface string,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	if f.ping6 == nil {
		return 0, errors.New("ping6 disabled")
	}

	return f.ping6(ctx, iface, target, timeout)
}

func (f fakeProbeClient) HTTPCheck4(
	ctx context.Context,
	iface string,
	url string,
	timeout time.Duration,
) (int, error) {
	if f.http4 == nil {
		return 0, errors.New("http4 disabled")
	}

	return f.http4(ctx, iface, url, timeout)
}

func (f fakeProbeClient) HTTPCheck6(
	ctx context.Context,
	iface string,
	url string,
	timeout time.Duration,
) (int, error) {
	if f.http6 == nil {
		return 0, errors.New("http6 disabled")
	}

	return f.http6(ctx, iface, url, timeout)
}

func TestHysteresisAndLinkReadinessInMemory(t *testing.T) {
	t.Parallel()

	clk := clock.NewFake(time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC))
	store := wanstate.New()
	cfg := Config{
		TargetsV4:         []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		TargetsV6:         []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		Timeout:           time.Second,
		Interval:          time.Hour,
		PingCount:         1,
		SuccessThreshold:  1,
		FailureThreshold:  2,
		RecoveryThreshold: 2,
		WANs: []WAN{
			{
				ID:    connectionid.ID("wan-a"),
				Name:  "WAN A",
				Iface: "enwan0",
				Tier:  1,
			},
		},
	}

	mod, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var v4OK, v6OK bool
	v4OK = true
	v6OK = true

	ctx, cancel := context.WithCancel(t.Context())
	defer func() {
		cancel()
		mod.Wait()
	}()

	err = mod.InitWithDependencies(
		ctx,
		Dependencies{
			Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
			LiveState: store,
			Clock:     clk,
			Prober: fakeProbeClient{
				ping4: func(context.Context, string, netip.Addr, time.Duration) (
					time.Duration,
					error,
				) {
					if v4OK {
						return time.Millisecond, nil
					}

					return 0, errors.New("v4 down")
				},
				ping6: func(context.Context, string, netip.Addr, time.Duration) (
					time.Duration,
					error,
				) {
					if v6OK {
						return time.Millisecond, nil
					}

					return 0, errors.New("v6 down")
				},
			},
			LinkState: LinkStateReaderFunc(func(string) LinkSnapshot {
				return LinkSnapshot{
					Exists: true,
					Up:     true,
					Addrs: []LinkAddr{
						{IP: netip.MustParseAddr("192.0.2.10")},
						{IP: netip.MustParseAddr("fe80::1")},
					},
				}
			}),
		},
	)
	if err != nil {
		t.Fatalf("InitWithDependencies: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := mod.runCycle(ctx, log); err != nil {
		t.Fatalf("runCycle(1): %v", err)
	}

	if got := store.Snapshot().Health["wan-a"].Verdict; got != wanstate.HealthHealthy {
		t.Fatalf("after first passing cycle verdict = %q, want healthy", got)
	}

	v4OK, v6OK = false, false
	if err := mod.runCycle(ctx, log); err != nil {
		t.Fatalf("runCycle(2): %v", err)
	}

	if got := store.Snapshot().Health["wan-a"].Verdict; got != wanstate.HealthHealthy {
		t.Fatalf("after 1 failure (threshold 2) verdict = %q, want healthy", got)
	}

	if err := mod.runCycle(ctx, log); err != nil {
		t.Fatalf("runCycle(3): %v", err)
	}

	if got := store.Snapshot().Health["wan-a"].Verdict; got != wanstate.HealthUnhealthy {
		t.Fatalf("after 2 failures verdict = %q, want unhealthy", got)
	}
}

func TestAddressesReadyHandlesTentativeAndLinkLocal(t *testing.T) {
	t.Parallel()

	ready, reason := addressesReady(
		[]LinkAddr{{IP: netip.MustParseAddr("2001:db8::2"), Tentative: true}},
		requireIPv6Address,
	)
	if ready || reason != "tentative address present" {
		t.Fatalf(
			"tentative IPv6 = (%v, %q), want (false, tentative address present)",
			ready,
			reason,
		)
	}

	ready, reason = addressesReady(
		[]LinkAddr{{IP: netip.MustParseAddr("fe80::1")}},
		requireIPv6Address,
	)
	if !ready || reason != "" {
		t.Fatalf("link-local IPv6 on WAN = (%v, %q), want (true, \"\")", ready, reason)
	}
}
