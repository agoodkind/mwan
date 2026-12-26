package resolver

// Background worker tests use testing/synctest to verify that blocked
// systemd-resolved apply calls do not stall Controller.runLoop, stale apply
// results are discarded when newer intent is queued, runtime Reconfigure
// returns immediately, and Shutdown cancels and drains in-flight work.
//
// Example:
//
//	Reconcile queues generation 1 -> fake apply blocks -> Reconcile queues
//	generation 2 -> generation 1 fails late -> stale error is ignored and
//	generation 2 applies cleanly.

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/resolved"
)

const (
	workerTestConnID          = "isp-a"
	workerTestLinkName        = "enwan0"
	workerTestUpdatedLinkName = "enwan1"
	workerTestStateFile       = "/run/mwan/test-resolved.json"
	workerTestInitialIfIndex  = 11
	workerTestUpdatedIfIndex  = 12
	workerTestInitialDNS      = "192.0.2.53"
	workerTestReloadedDNS     = "192.0.2.54"
	workerTestReloadedDomain  = "reloaded.internal"
)

var errStaleResolverApply = errors.New("stale resolver apply failed")

func workerTestConnection(dnsAddr string, domains []string) interfaceintent.Connection {
	enabled := true

	return interfaceintent.Connection{
		ID:      connectionid.ID(workerTestConnID),
		Name:    workerTestLinkName,
		Owner:   interfaceintent.OwnerMWAN,
		Enabled: &enabled,
		IPv4: &interfaceintent.IPv4{
			Family: interfaceintent.Family{
				Enabled:       &enabled,
				DNS:           []netip.Addr{netip.MustParseAddr(dnsAddr)},
				SearchDomains: domains,
			},
		},
	}
}

func workerTestOwnedLink(ifIndex int, actualName string) netif.OwnedLinkResult {
	return netif.OwnedLinkResult{
		ConnectionID: workerTestConnID,
		ActualName:   actualName,
		IfIndex:      ifIndex,
		Status:       netif.OwnedLinkReady,
	}
}

func newWorkerTestModule(
	t *testing.T,
	ctx context.Context,
	connections []interfaceintent.Connection,
	applyFunc func(context.Context, []resolved.Intent) error,
	requestReconcile func(string),
) (*Module, *controller.Env) {
	t.Helper()

	module := &Module{
		BaseModule:    controller.NewBaseModule(moduleName),
		mu:            sync.Mutex{},
		connections:   connections,
		stateFile:     workerTestStateFile,
		ownership:     &resolved.Ownership{},
		reconcileFunc: applyFunc,
		ra:            map[string]*raSession{},
	}

	env := &controller.Env{
		Log:              slog.New(slog.DiscardHandler),
		OwnedLinks:       &controller.OwnedLinkResults{},
		RequestReconcile: requestReconcile,
	}
	env.OwnedLinks.Replace([]netif.OwnedLinkResult{
		workerTestOwnedLink(workerTestInitialIfIndex, workerTestLinkName),
	})

	if err := module.Init(ctx, env); err != nil {
		t.Fatalf("module.Init failed: %v", err)
	}

	return module, env
}

func TestResolverWorkerBlockedReplyDoesNotBlockLoop(t *testing.T) {
	t.Parallel()

	synctest.Test(
		t,
		func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			log := slog.New(slog.DiscardHandler)
			secondStarted := make(chan struct{})
			releaseSecond := make(chan struct{})

			var mu sync.Mutex
			calls := 0
			var applied [][]resolved.Intent

			applyFunc := func(applyCtx context.Context, intents []resolved.Intent) error {
				mu.Lock()
				calls++
				callNum := calls
				mu.Unlock()

				if callNum == 2 {
					close(secondStarted)
					select {
					case <-releaseSecond:
					case <-applyCtx.Done():
						return applyCtx.Err()
					}
				}

				mu.Lock()
				applied = append(applied, cloneIntents(intents))
				mu.Unlock()

				return nil
			}

			module, env := newWorkerTestModule(
				t,
				ctx,
				[]interfaceintent.Connection{workerTestConnection(workerTestInitialDNS, nil)},
				applyFunc,
				nil,
			)
			defer func() {
				if err := module.Shutdown(ctx, log); err != nil {
					t.Errorf("module.Shutdown failed: %v", err)
				}
			}()

			if err := module.Reconcile(ctx, log); err != nil {
				t.Fatalf("initial Reconcile failed: %v", err)
			}

			synctest.Wait()

			module.mu.Lock()
			confirmed := module.lastCompleted
			module.mu.Unlock()

			if confirmed == nil || confirmed.err != nil || len(confirmed.intents) != 1 ||
				confirmed.intents[0].Index != workerTestInitialIfIndex {
				t.Fatalf(
					"initial confirmed state = %+v, want clean apply on index %d",
					confirmed,
					workerTestInitialIfIndex,
				)
			}

			env.OwnedLinks.Replace([]netif.OwnedLinkResult{
				workerTestOwnedLink(workerTestUpdatedIfIndex, workerTestUpdatedLinkName),
			})

			if err := module.Reconcile(ctx, log); err != nil {
				t.Fatalf("Reconcile with updated link failed: %v", err)
			}

			synctest.Wait()

			select {
			case <-secondStarted:
			default:
				t.Fatal("expected second resolver apply call to be blocked in worker")
			}

			module.mu.Lock()
			preserved := module.lastCompleted
			running := module.workerRunning
			module.mu.Unlock()

			if !running {
				t.Fatal("expected resolver worker to remain running while apply is blocked")
			}

			if preserved == nil || preserved.err != nil || len(preserved.intents) != 1 ||
				preserved.intents[0].Index != workerTestInitialIfIndex {
				t.Fatalf(
					"confirmed state while blocked = %+v, want preserved index %d without error",
					preserved,
					workerTestInitialIfIndex,
				)
			}

			if err := module.Reconcile(ctx, log); err != nil {
				t.Fatalf("repeat Reconcile while blocked failed: %v", err)
			}

			close(releaseSecond)
			synctest.Wait()

			mu.Lock()
			totalCalls := calls
			lastApplied := applied[len(applied)-1]
			mu.Unlock()

			if totalCalls != 2 {
				t.Fatalf("apply call count = %d, want 2", totalCalls)
			}

			if len(lastApplied) != 1 || lastApplied[0].Index != workerTestUpdatedIfIndex ||
				lastApplied[0].Name != workerTestUpdatedLinkName {
				t.Fatalf(
					"last applied intent = %+v, want index %d name %q",
					lastApplied,
					workerTestUpdatedIfIndex,
					workerTestUpdatedLinkName,
				)
			}
		},
	)
}

func TestResolverWorkerDiscardsStaleResult(t *testing.T) {
	t.Parallel()

	synctest.Test(
		t,
		func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			log := slog.New(slog.DiscardHandler)
			firstStarted := make(chan struct{})
			releaseFirst := make(chan struct{})

			var mu sync.Mutex
			calls := 0
			var secondIntents []resolved.Intent
			var reconcileReasons []string

			applyFunc := func(applyCtx context.Context, intents []resolved.Intent) error {
				mu.Lock()
				calls++
				callNum := calls
				mu.Unlock()

				if callNum == 1 {
					close(firstStarted)
					select {
					case <-releaseFirst:
						return errStaleResolverApply
					case <-applyCtx.Done():
						return applyCtx.Err()
					}
				}

				mu.Lock()
				secondIntents = cloneIntents(intents)
				mu.Unlock()

				return nil
			}

			requestReconcile := func(reason string) {
				mu.Lock()
				reconcileReasons = append(reconcileReasons, reason)
				mu.Unlock()
			}

			module, env := newWorkerTestModule(
				t,
				ctx,
				[]interfaceintent.Connection{workerTestConnection(workerTestInitialDNS, nil)},
				applyFunc,
				requestReconcile,
			)
			defer func() {
				if err := module.Shutdown(ctx, log); err != nil {
					t.Errorf("module.Shutdown failed: %v", err)
				}
			}()

			if err := module.Reconcile(ctx, log); err != nil {
				t.Fatalf("generation 1 Reconcile failed: %v", err)
			}

			synctest.Wait()

			select {
			case <-firstStarted:
			default:
				t.Fatal("expected generation 1 apply to block in worker")
			}

			env.OwnedLinks.Replace([]netif.OwnedLinkResult{
				workerTestOwnedLink(workerTestUpdatedIfIndex, workerTestUpdatedLinkName),
			})

			if err := module.Reconcile(ctx, log); err != nil {
				t.Fatalf("generation 2 Reconcile failed: %v", err)
			}

			close(releaseFirst)
			synctest.Wait()

			mu.Lock()
			totalCalls := calls
			appliedSecond := secondIntents
			reasons := slices.Clone(reconcileReasons)
			mu.Unlock()

			if totalCalls != 2 {
				t.Fatalf("apply call count = %d, want 2", totalCalls)
			}

			if len(appliedSecond) != 1 || appliedSecond[0].Index != workerTestUpdatedIfIndex ||
				appliedSecond[0].Name != workerTestUpdatedLinkName {
				t.Fatalf(
					"generation 2 intent = %+v, want index %d name %q",
					appliedSecond,
					workerTestUpdatedIfIndex,
					workerTestUpdatedLinkName,
				)
			}

			if len(reasons) != 0 {
				t.Fatalf("unexpected reconcile notifications %v for discarded stale error", reasons)
			}

			if err := module.Reconcile(ctx, log); err != nil {
				t.Fatalf("post-apply Reconcile returned stale error: %v", err)
			}
		},
	)
}

func TestResolverWorkerReloadWhileBlocked(t *testing.T) {
	t.Parallel()

	synctest.Test(
		t,
		func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			log := slog.New(slog.DiscardHandler)
			firstStarted := make(chan struct{})
			releaseFirst := make(chan struct{})

			var mu sync.Mutex
			calls := 0
			var secondIntents []resolved.Intent

			applyFunc := func(applyCtx context.Context, intents []resolved.Intent) error {
				mu.Lock()
				calls++
				callNum := calls
				mu.Unlock()

				if callNum == 1 {
					close(firstStarted)
					select {
					case <-releaseFirst:
						return nil
					case <-applyCtx.Done():
						return applyCtx.Err()
					}
				}

				mu.Lock()
				secondIntents = cloneIntents(intents)
				mu.Unlock()

				return nil
			}

			module, _ := newWorkerTestModule(
				t,
				ctx,
				[]interfaceintent.Connection{workerTestConnection(workerTestInitialDNS, nil)},
				applyFunc,
				nil,
			)
			defer func() {
				if err := module.Shutdown(ctx, log); err != nil {
					t.Errorf("module.Shutdown failed: %v", err)
				}
			}()

			if err := module.Reconcile(ctx, log); err != nil {
				t.Fatalf("initial Reconcile failed: %v", err)
			}

			synctest.Wait()

			select {
			case <-firstStarted:
			default:
				t.Fatal("expected initial apply to be blocked")
			}

			reloadedCfg := Config{
				Connections: []interfaceintent.Connection{
					workerTestConnection(workerTestReloadedDNS, []string{workerTestReloadedDomain}),
				},
				StateFile: workerTestStateFile,
			}
			if err := module.Reconfigure(ctx, reloadedCfg); err != nil {
				t.Fatalf("Reconfigure while blocked failed: %v", err)
			}

			if err := module.Reconcile(ctx, log); err != nil {
				t.Fatalf("Reconcile after Reconfigure failed: %v", err)
			}

			close(releaseFirst)
			synctest.Wait()

			mu.Lock()
			totalCalls := calls
			appliedSecond := secondIntents
			mu.Unlock()

			if totalCalls != 2 {
				t.Fatalf("apply call count = %d, want 2", totalCalls)
			}

			wantDNS := netip.MustParseAddr(workerTestReloadedDNS)
			if len(appliedSecond) != 1 || len(appliedSecond[0].DNS) != 1 {
				t.Fatalf("reloaded intent = %+v, want one DNS entry", appliedSecond)
			}

			gotDNS, ok := netip.AddrFromSlice(appliedSecond[0].DNS[0].Address)
			if !ok || gotDNS != wantDNS {
				t.Fatalf("reloaded DNS = %v, want %v", gotDNS, wantDNS)
			}

			if len(appliedSecond[0].Domains) != 1 ||
				appliedSecond[0].Domains[0].Name != workerTestReloadedDomain {
				t.Fatalf(
					"reloaded domains = %+v, want [%s]",
					appliedSecond[0].Domains,
					workerTestReloadedDomain,
				)
			}
		},
	)
}

func TestResolverWorkerShutdownWhileBlocked(t *testing.T) {
	t.Parallel()

	synctest.Test(
		t,
		func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			log := slog.New(slog.DiscardHandler)
			applyStarted := make(chan struct{})
			applyCanceled := make(chan struct{})

			applyFunc := func(applyCtx context.Context, _ []resolved.Intent) error {
				close(applyStarted)
				<-applyCtx.Done()
				close(applyCanceled)

				return applyCtx.Err()
			}

			module, _ := newWorkerTestModule(
				t,
				ctx,
				[]interfaceintent.Connection{workerTestConnection(workerTestInitialDNS, nil)},
				applyFunc,
				nil,
			)

			if err := module.Reconcile(ctx, log); err != nil {
				t.Fatalf("Reconcile failed: %v", err)
			}

			synctest.Wait()

			select {
			case <-applyStarted:
			default:
				t.Fatal("expected resolver apply to start before Shutdown")
			}

			if err := module.Shutdown(ctx, log); err != nil {
				t.Fatalf("Shutdown while blocked failed: %v", err)
			}

			select {
			case <-applyCanceled:
			default:
				t.Fatal("expected Shutdown to cancel in-flight resolver apply context")
			}
		},
	)
}
