package resolver

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/sys/unix"
)

const raRetryTestTimeout = 2 * time.Second

type fakeRAClient struct {
	delivered bool
	router    netip.Addr
	ra        *ndp.RouterAdvertisement
}

func (client *fakeRAClient) ReceiveRA(
	ctx context.Context,
	_ time.Duration,
	_ bool,
) (*ndp.RouterAdvertisement, netip.Addr, error) {
	if !client.delivered {
		client.delivered = true

		return client.ra, client.router, nil
	}

	<-ctx.Done()

	return nil, netip.Addr{}, ctx.Err()
}

func (client *fakeRAClient) Close() error {
	return nil
}

func TestRASessionObserveRecoversAfterEADDRNOTAVAILBindFailure(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), raRetryTestTimeout)
	defer cancel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dnsServer := netip.MustParseAddr("2001:4860:4860::8888")
	routerAddr := netip.MustParseAddr("fe80::1")

	waitingForReady := make(chan struct{})
	linkLocalReady := make(chan struct{})
	reconcileRequested := make(chan string, 1)

	var attemptsMu sync.Mutex
	attempts := 0

	session := &raSession{
		mu:      sync.Mutex{},
		name:    "enwan0",
		index:   7,
		cancel:  nil,
		done:    nil,
		servers: map[netip.Addr]map[netip.Addr]time.Time{},
		failure: nil,
		openClient: func(iface string, _ *slog.Logger) (raClient, error) {
			attemptsMu.Lock()
			attempts++
			currentAttempt := attempts
			attemptsMu.Unlock()

			if currentAttempt == 1 {
				return nil, fmt.Errorf("ndp.Listen(%q, link-local): %w", iface, unix.EADDRNOTAVAIL)
			}

			return &fakeRAClient{
				delivered: false,
				router:    routerAddr,
				ra: &ndp.RouterAdvertisement{
					Options: []ndp.Option{
						&ndp.RecursiveDNSServer{
							Lifetime: time.Hour,
							Servers:  []netip.Addr{dnsServer},
						},
					},
				},
			}, nil
		},
		waitReady: func(waitCtx context.Context, _ *slog.Logger, _ string) error {
			close(waitingForReady)
			select {
			case <-linkLocalReady:
				return nil
			case <-waitCtx.Done():
				return waitCtx.Err()
			}
		},
	}

	requestReconcile := func(reason string) {
		select {
		case reconcileRequested <- reason:
		default:
		}
	}

	observeErrCh := make(chan error, 1)
	go func() {
		observeErrCh <- session.observe(ctx, logger, requestReconcile)
	}()

	select {
	case <-waitingForReady:
	case err := <-observeErrCh:
		t.Fatalf("raSession.observe exited instead of waiting for link-local readiness: %v", err)
	case <-ctx.Done():
		t.Fatal("raSession.observe did not enter link-local readiness wait")
	}

	close(linkLocalReady)

	select {
	case reason := <-reconcileRequested:
		if reason != "router advertisement DNS changed" {
			t.Fatalf("reconcile reason = %q, want %q", reason, "router advertisement DNS changed")
		}
	case err := <-observeErrCh:
		t.Fatalf("raSession.observe exited before delivering RA DNS update: %v", err)
	case <-ctx.Done():
		t.Fatal("raSession.observe did not deliver RA DNS update after link-local readiness")
	}

	gotServers := session.current(time.Now())
	wantServers := []netip.Addr{dnsServer}
	if !slices.Equal(gotServers, wantServers) {
		t.Fatalf("observed DNS servers = %v, want %v", gotServers, wantServers)
	}

	cancel()

	select {
	case err := <-observeErrCh:
		if err != nil {
			t.Fatalf("raSession.observe returned unexpected error on shutdown: %v", err)
		}
	case <-time.After(raRetryTestTimeout):
		t.Fatal("raSession.observe did not stop after context cancellation")
	}

	attemptsMu.Lock()
	totalAttempts := attempts
	attemptsMu.Unlock()
	if totalAttempts != 2 {
		t.Fatalf("openClient attempt count = %d, want 2", totalAttempts)
	}
}
