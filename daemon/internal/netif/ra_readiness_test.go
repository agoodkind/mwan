package netif

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const linkLocalTestTimeout = 2 * time.Second

type stubLinkLocalClient struct {
	name string
}

func (stubLinkLocalClient) Close() error { return nil }

func TestWaitLinkLocalFromEventsIgnoresTentativeAndUnblocksOnUsableAddr(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), linkLocalTestTimeout)
	defer cancel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	events := make(chan Event, 8)
	done := make(chan error, 1)

	go func() {
		done <- waitLinkLocalFromEvents(ctx, logger, "wan0", events)
	}()

	nonReadyEvents := []Event{
		{Kind: EvAddrAdded, Family: "inet", CIDR: "192.0.2.10/24", Flags: 0},
		{Kind: EvAddrAdded, Family: "inet6", CIDR: "2001:db8::1/64", Flags: 0},
		{Kind: EvAddrAdded, Family: "inet6", CIDR: "fe80::1/64", Flags: IFAFTentative},
		{Kind: EvAddrAdded, Family: "inet6", CIDR: "fe80::2/64", Flags: IFAFDADFailed},
		{Kind: EvLinkUp, Iface: "wan0"},
	}

	for _, event := range nonReadyEvents {
		events <- event
	}

	select {
	case err := <-done:
		t.Fatalf("waitLinkLocalFromEvents returned early before usable link-local: %v", err)
	default:
	}

	events <- Event{Kind: EvAddrAdded, Family: "inet6", CIDR: "fe80::1/64", Flags: 0}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("waitLinkLocalFromEvents returned unexpected error: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("waitLinkLocalFromEvents did not unblock after usable link-local event")
	}
}

func TestWaitLinkLocalFromEventsUnblocksOnResyncSnapshot(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), linkLocalTestTimeout)
	defer cancel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	events := make(chan Event, 2)
	events <- Event{
		Kind: EvResync,
		Snapshot: &Snapshot{
			Addresses: []CurrentAddr{
				{CIDR: "fe80::1/64", Family: "inet6", Flags: IFAFTentative},
			},
		},
	}
	events <- Event{
		Kind: EvResync,
		Snapshot: &Snapshot{
			Addresses: []CurrentAddr{
				{CIDR: "fe80::1/64", Family: "inet6", Flags: 0},
			},
		},
	}

	if err := waitLinkLocalFromEvents(ctx, logger, "wan0", events); err != nil {
		t.Fatalf("waitLinkLocalFromEvents returned unexpected error: %v", err)
	}
}

func TestWaitLinkLocalFromEventsHonorsContextCancel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	events := make(chan Event)
	done := make(chan error, 1)

	go func() {
		done <- waitLinkLocalFromEvents(ctx, logger, "wan0", events)
	}()

	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
	case <-time.After(linkLocalTestTimeout):
		t.Fatal("waitLinkLocalFromEvents did not return after context cancellation")
	}
}

func TestOpenWithLinkLocalRetryRecoversAfterEADDRNOTAVAIL(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), linkLocalTestTimeout)
	defer cancel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	waiting := make(chan struct{})
	ready := make(chan struct{})
	attempts := 0

	resultCh := make(chan stubLinkLocalClient, 1)
	errCh := make(chan error, 1)

	openFn := func(iface string, _ *slog.Logger) (stubLinkLocalClient, error) {
		attempts++
		if attempts == 1 {
			return stubLinkLocalClient{}, fmt.Errorf(
				"ndp.Listen(%q, link-local): %w",
				iface,
				unix.EADDRNOTAVAIL,
			)
		}

		return stubLinkLocalClient{name: "opened:" + iface}, nil
	}

	waitFn := func(waitCtx context.Context, _ *slog.Logger, _ string) error {
		close(waiting)
		select {
		case <-ready:
			return nil
		case <-waitCtx.Done():
			return waitCtx.Err()
		}
	}

	go func() {
		client, err := OpenWithLinkLocalRetry(ctx, logger, "wan0", openFn, waitFn)
		if err != nil {
			errCh <- err

			return
		}

		resultCh <- client
	}()

	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("OpenWithLinkLocalRetry did not wait for link-local readiness")
	}

	close(ready)

	select {
	case err := <-errCh:
		t.Fatalf("OpenWithLinkLocalRetry returned unexpected error: %v", err)
	case client := <-resultCh:
		if client.name != "opened:wan0" {
			t.Fatalf("client = %q, want %q", client.name, "opened:wan0")
		}
	case <-ctx.Done():
		t.Fatal("OpenWithLinkLocalRetry did not complete after readiness fired")
	}

	if attempts != 2 {
		t.Fatalf("attempt count = %d, want 2", attempts)
	}
}

func TestOpenWithLinkLocalRetryFailsImmediatelyOnNonReadinessError(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	attempts := 0
	waited := false

	openFn := func(_ string, _ *slog.Logger) (stubLinkLocalClient, error) {
		attempts++

		return stubLinkLocalClient{}, fmt.Errorf("open raw socket: %w", unix.EPERM)
	}
	waitFn := func(_ context.Context, _ *slog.Logger, _ string) error {
		waited = true

		return nil
	}

	_, err := OpenWithLinkLocalRetry(t.Context(), logger, "wan0", openFn, waitFn)
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("error = %v, want EPERM", err)
	}

	if attempts != 1 {
		t.Fatalf("attempt count = %d, want 1", attempts)
	}

	if waited {
		t.Fatal("waitReady was called for non-readiness EPERM error")
	}
}
