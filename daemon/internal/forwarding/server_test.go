package forwardingready_test

// Streaming readiness tests verify that Server pushes initial reports,
// incremental updates, and clean-stop retention reports over a Unix domain
// socket, and that Report decodes legacy boolean payloads.
//
// Example:
//
//	server.Publish(StatusReady) -> stream.Next returns StatusReady
//	server.PublishCleanStop(true, false) -> stream.Next returns Stopped with IPv4StaysInPlace=true

import (
	"context"
	"encoding/json"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/internal/forwardingready"
)

func dialStreamReady(
	t *testing.T,
	ctx context.Context,
	socketPath string,
) (*forwardingready.Stream, forwardingready.Report) {
	t.Helper()

	deadline := time.Now().Add(3 * time.Second)

	for {
		stream, report, err := forwardingready.DialStream(ctx, socketPath, testTimeout)
		if err == nil {
			return stream, report
		}

		if time.Now().After(deadline) {
			t.Fatalf("readiness server did not accept connections: %v", err)
		}

		runtime.Gosched()
	}
}

func TestServerStreamsTransitionsAndCleanStop(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "ready.sock")
	initial := forwardingready.Report{
		IPv4:             forwardingready.StatusNotDetermined,
		IPv6:             forwardingready.StatusNotDetermined,
		Stopped:          false,
		IPv4StaysInPlace: false,
		IPv6StaysInPlace: false,
	}

	srv, err := forwardingready.NewServer(initial, testTimeout)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx, socketPath) }()
	t.Cleanup(func() {
		cancel()
		if runErr := <-done; runErr != nil {
			t.Errorf("Server.Run: %v", runErr)
		}
	})

	stream, first := dialStreamReady(t, ctx, socketPath)
	defer func() { _ = stream.Close() }()

	if first != initial {
		t.Fatalf("initial report = %+v, want %+v", first, initial)
	}

	updated := forwardingready.Report{
		IPv4:             forwardingready.StatusReady,
		IPv6:             forwardingready.StatusNotDetermined,
		Stopped:          false,
		IPv4StaysInPlace: false,
		IPv6StaysInPlace: false,
	}
	srv.Publish(updated)

	got, err := stream.Next(ctx)
	if err != nil {
		t.Fatalf("stream.Next after Publish: %v", err)
	}

	if got != updated {
		t.Fatalf("published report = %+v, want %+v", got, updated)
	}

	srv.PublishCleanStop(true, false)

	stopped, err := stream.Next(ctx)
	if err != nil {
		t.Fatalf("stream.Next after PublishCleanStop: %v", err)
	}

	wantStopped := forwardingready.Report{
		IPv4:             forwardingready.StatusNotReady,
		IPv6:             forwardingready.StatusNotReady,
		Stopped:          true,
		IPv4StaysInPlace: true,
		IPv6StaysInPlace: false,
	}
	if stopped != wantStopped {
		t.Fatalf("clean stop report = %+v, want %+v", stopped, wantStopped)
	}

	if _, err := stream.Next(ctx); err == nil {
		t.Fatal("stream.Next succeeded after clean stop closed stream")
	}
}

func TestReportDecodesLegacyBooleanState(t *testing.T) {
	var report forwardingready.Report
	if err := json.Unmarshal([]byte(`{"ipv4":true,"ipv6":false}`), &report); err != nil {
		t.Fatalf("Unmarshal legacy state: %v", err)
	}

	if report.IPv4 != forwardingready.StatusReady || report.IPv6 != forwardingready.StatusNotReady {
		t.Fatalf("decoded legacy report = %+v, want ready/not_ready", report)
	}

	if got := report.State(); got != (forwardingready.State{IPv4: true, IPv6: false}) {
		t.Fatalf("report.State() = %+v, want ipv4=true ipv6=false", got)
	}
}
