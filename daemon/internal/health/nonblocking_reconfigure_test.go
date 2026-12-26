package health

// Non-blocking reload tests use testing/synctest to verify that Reconfigure
// returns immediately when an active probe cycle is blocked in a network probe,
// cancels the in-flight probe cycle context, and applies the pending WAN
// configuration on the next cycle.
//
// Example:
//
//	isp-a blocks probing 192.0.2.1 -> Reconfigure switches isp-a to 192.0.2.2 ->
//	Reconfigure returns immediately and cancels the blocked probe -> next cycle
//	probes 192.0.2.2 and marks isp-a healthy.

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	nonblockingTestWANID        = "isp-a"
	nonblockingTestIface        = "enwan0"
	nonblockingTestInitialIP    = "192.0.2.1"
	nonblockingTestReloadedIP   = "192.0.2.2"
	nonblockingTestProbeTimeout = time.Second
	nonblockingTestInterval     = 10 * time.Second
)

type blockingReloadProber struct {
	blockedTarget netip.Addr
	started       chan struct{}
	canceled      chan struct{}
	release       chan struct{}

	mu          sync.Mutex
	startedOnce sync.Once
	probed      []netip.Addr
}

func (prober *blockingReloadProber) Ping4(
	ctx context.Context,
	_ string,
	target netip.Addr,
	_ time.Duration,
) (time.Duration, error) {
	prober.mu.Lock()
	prober.probed = append(prober.probed, target)
	prober.mu.Unlock()

	if target == prober.blockedTarget {
		prober.startedOnce.Do(func() {
			close(prober.started)
		})

		<-ctx.Done()
		close(prober.canceled)
		<-prober.release

		return 0, ctx.Err()
	}

	return time.Millisecond, nil
}

func (prober *blockingReloadProber) Ping6(
	ctx context.Context,
	iface string,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	return prober.Ping4(ctx, iface, target, timeout)
}

func (*blockingReloadProber) InterfaceReady(string) (bool, string) {
	return true, ""
}

func (prober *blockingReloadProber) probedTargets() []netip.Addr {
	prober.mu.Lock()
	defer prober.mu.Unlock()

	return slices.Clone(prober.probed)
}

func TestHealthReconfigureWhileProbeCycleBlocked(t *testing.T) {
	t.Parallel()

	synctest.Test(
		t,
		func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			initialTarget := netip.MustParseAddr(nonblockingTestInitialIP)
			reloadedTarget := netip.MustParseAddr(nonblockingTestReloadedIP)

			prober := &blockingReloadProber{
				blockedTarget: initialTarget,
				started:       make(chan struct{}),
				canceled:      make(chan struct{}),
				release:       make(chan struct{}),
			}

			module, err := New(Config{
				Timeout:  nonblockingTestProbeTimeout,
				Interval: nonblockingTestInterval,
				WANs: []WAN{
					reloadTestWAN(
						nonblockingTestWANID,
						nonblockingTestIface,
						nonblockingTestInitialIP,
					),
				},
			})
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}

			store := wanstate.New()
			log := slog.New(slog.DiscardHandler)
			if err := module.InitWithDependencies(
				ctx,
				Dependencies{
					Log:       log,
					LiveState: store,
					Prober:    prober,
				},
			); err != nil {
				t.Fatalf("InitWithDependencies failed: %v", err)
			}

			defer func() {
				cancel()
				module.Wait()
			}()

			module.TriggerStartupProbe()
			synctest.Wait()

			select {
			case <-prober.started:
			default:
				t.Fatal("expected initial probe cycle to block in prober")
			}

			updatedCfg := Config{
				Timeout:  nonblockingTestProbeTimeout,
				Interval: nonblockingTestInterval,
				WANs: []WAN{
					reloadTestWAN(
						nonblockingTestWANID,
						nonblockingTestIface,
						nonblockingTestReloadedIP,
					),
				},
			}

			if err := module.Reconfigure(ctx, updatedCfg); err != nil {
				t.Fatalf("Reconfigure while probe cycle blocked failed: %v", err)
			}

			module.TriggerProbeIfPending()
			synctest.Wait()

			select {
			case <-prober.canceled:
			default:
				t.Fatal("expected Reconfigure to cancel in-flight probe cycle context")
			}

			close(prober.release)
			synctest.Wait()

			gotTargets := prober.probedTargets()
			wantTargets := []netip.Addr{initialTarget, reloadedTarget}
			if !slices.Equal(gotTargets, wantTargets) {
				t.Fatalf("probed targets = %v, want %v", gotTargets, wantTargets)
			}

			snap := store.Snapshot()
			healthState := snap.Health[nonblockingTestWANID]
			if healthState.Verdict != wanstate.HealthHealthy {
				t.Fatalf(
					"verdict after reload cycle = %s, want %s",
					healthState.Verdict,
					wanstate.HealthHealthy,
				)
			}
		},
	)
}
