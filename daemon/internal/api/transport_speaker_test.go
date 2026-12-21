package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"goodkind.io/mwan/daemon/internal/config"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

func TestTablesFromConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  *config.Config
		want []int
	}{
		{
			name: "main table without WAN sections",
			cfg:  &config.Config{},
			want: []int{unix.RT_TABLE_MAIN},
		},
		{
			name: "main and configured WAN tables",
			cfg: &config.Config{
				Daemon: config.DaemonSection{
					WAN: map[string]config.DaemonWANEntry{
						"webpass": {TableID: 200},
						"att":     {TableID: 100},
					},
				},
			},
			want: []int{unix.RT_TABLE_MAIN, 100, 200},
		},
	}

	for _, test := range tests {
		t.Run(
			test.name,
			func(t *testing.T) {
				t.Parallel()
				got := tablesFromConfig(test.cfg)
				if !reflect.DeepEqual(got, test.want) {
					t.Fatalf("tablesFromConfig() = %v, want %v", got, test.want)
				}
			},
		)
	}
}

type recordedStaleSweeper struct {
	mu           sync.Mutex
	calls        int
	called       chan struct{}
	err          error
	panicOnFirst bool
}

func (s *recordedStaleSweeper) SweepStale(context.Context) error {
	s.mu.Lock()
	s.calls++
	panicOnFirstCall := s.panicOnFirst && s.calls == 1
	s.mu.Unlock()
	s.called <- struct{}{}
	if panicOnFirstCall {
		panic("sweep failed")
	}

	return s.err
}

func (s *recordedStaleSweeper) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.calls
}

type recordedStaleSweepTicker struct {
	channel chan time.Time
	stopped bool
}

func (t *recordedStaleSweepTicker) Channel() <-chan time.Time {
	return t.channel
}

func (t *recordedStaleSweepTicker) Stop() {
	t.stopped = true
}

type recordedStaleSweepClock struct {
	mu       sync.Mutex
	interval time.Duration
	ticker   *recordedStaleSweepTicker
}

func (c *recordedStaleSweepClock) NewTicker(interval time.Duration) staleSweepTicker {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.interval = interval

	return staleSweepTicker{
		channel: c.ticker.Channel(),
		stop:    c.ticker.Stop,
	}
}

func TestStaleSweepReconcilerCallsSweepStaleOnEachTick(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sweeper := &recordedStaleSweeper{called: make(chan struct{}, 2)}
	ticker := &recordedStaleSweepTicker{channel: make(chan time.Time, 2)}
	clock := &recordedStaleSweepClock{ticker: ticker}
	reconciler := staleSweepReconciler{
		sweeper: sweeper,
		clock:   clock,
		log:     testLogger(t),
	}
	done := make(chan struct{})
	go func() {
		reconciler.run(ctx)
		close(done)
	}()

	ticker.channel <- time.Time{}
	ticker.channel <- time.Time{}

	for i := 0; i < 2; i++ {
		select {
		case <-sweeper.called:
		case <-time.After(time.Second):
			t.Fatal("periodic stale sweep did not call SweepStale")
		}
	}

	if got, want := sweeper.callCount(), 2; got != want {
		t.Fatalf("SweepStale call count = %d, want %d", got, want)
	}

	if got, want := clock.interval, staleSweepReconcileInterval; got != want {
		t.Fatalf("stale sweep reconcile interval = %s, want %s", got, want)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("periodic stale sweep did not stop after context cancellation")
	}

	if !ticker.stopped {
		t.Fatal("periodic stale sweep did not stop its ticker")
	}
}

func TestStaleSweepReconcilerContinuesAfterSweepError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sweeper := &recordedStaleSweeper{
		called: make(chan struct{}, 2),
		err:    errors.New("list routes failed"),
	}
	ticker := &recordedStaleSweepTicker{channel: make(chan time.Time, 2)}
	clock := &recordedStaleSweepClock{ticker: ticker}
	reconciler := staleSweepReconciler{
		sweeper: sweeper,
		clock:   clock,
		log:     testLogger(t),
	}
	done := make(chan struct{})
	go func() {
		reconciler.run(ctx)
		close(done)
	}()

	ticker.channel <- time.Time{}
	ticker.channel <- time.Time{}

	for i := 0; i < 2; i++ {
		select {
		case <-sweeper.called:
		case <-time.After(time.Second):
			t.Fatal("periodic stale sweep stopped after an error")
		}
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("periodic stale sweep did not stop after context cancellation")
	}
}

func TestStaleSweepReconcilerContinuesAfterSweepPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sweeper := &recordedStaleSweeper{
		called:       make(chan struct{}, 2),
		panicOnFirst: true,
	}
	ticker := &recordedStaleSweepTicker{channel: make(chan time.Time, 2)}
	clock := &recordedStaleSweepClock{ticker: ticker}
	reconciler := staleSweepReconciler{
		sweeper: sweeper,
		clock:   clock,
		log:     testLogger(t),
	}
	done := make(chan struct{})
	go func() {
		reconciler.run(ctx)
		close(done)
	}()

	ticker.channel <- time.Time{}
	select {
	case <-sweeper.called:
	case <-time.After(time.Second):
		t.Fatal("periodic stale sweep did not call SweepStale")
	}

	ticker.channel <- time.Time{}
	select {
	case <-sweeper.called:
	case <-time.After(time.Second):
		t.Fatal("periodic stale sweep stopped after a panic")
	}

	if got, want := sweeper.callCount(), 2; got != want {
		t.Fatalf("SweepStale call count = %d, want %d", got, want)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("periodic stale sweep did not stop after context cancellation")
	}
}

const transportTestDeadline = 10 * time.Second

func TestUnixListenerServesGRPCAndRemovesItsSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	listener, closeListener, err := listenUnix(t.Context(), logger, socketPath)
	if err != nil {
		t.Fatal(err)
	}

	grpcServer := grpc.NewServer()
	mwanv1.RegisterMwanDaemonServer(grpcServer, NewServer(logger, Dependencies{}))
	go func() {
		_ = grpcServer.Serve(listener)
	}()
	t.Cleanup(func() {
		grpcServer.Stop()
		closeListener()
	})

	connection, err := grpc.NewClient(
		"passthrough:///daemon",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = connection.Close()
	})

	ctx, cancel := context.WithTimeout(t.Context(), transportTestDeadline)
	defer cancel()
	response, err := mwanv1.NewMwanDaemonClient(connection).GetSystemInfo(
		ctx,
		&mwanv1.GetSystemInfoRequest{},
	)
	if err != nil {
		t.Fatal(err)
	}

	if response == nil {
		t.Fatal("GetSystemInfo returned no response")
	}

	closeListener()
	if _, err := os.Lstat(socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket path remained after cleanup: %v", err)
	}

	if connection, err := net.Dial("unix", socketPath); err == nil {
		_ = connection.Close()
		t.Fatal("Unix socket accepted a connection after cleanup")
	}
}

func TestServeConfiguredTransports(t *testing.T) {
	t.Parallel()

	t.Run(
		"empty options returns immediately",
		func(t *testing.T) {
			t.Parallel()
			logger := testLogger(t)
			srv := NewServer(logger, Dependencies{})
			if err := Serve(t.Context(), config.APISection{}, srv, logger); err != nil {
				t.Fatalf("Serve empty options: %v", err)
			}
		},
	)

	for _, tc := range []struct {
		name string
		tcp  bool
		unix bool
	}{
		{"tcp only", true, false},
		{"unix only", false, true},
		{"tcp and unix", true, true},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()
				directory := t.TempDir()
				var options config.APISection
				if tc.tcp {
					options.TCPAddr = unusedTCPAddress(t)
				}

				if tc.unix {
					options.SocketPath = filepath.Join(directory, "daemon.sock")
				}

				ctx, cancel := context.WithCancel(t.Context())
				logger := testLogger(t)
				srv := NewServer(logger, Dependencies{})
				serveDone := make(chan error, 1)
				go func() {
					serveDone <- Serve(ctx, options, srv, logger)
				}()

				reqCtx, reqCancel := context.WithTimeout(t.Context(), transportTestDeadline)
				defer reqCancel()
				if tc.tcp {
					requestTransportConfigState(t, reqCtx, "tcp", options.TCPAddr)
				}

				if tc.unix {
					requestTransportConfigState(t, reqCtx, "unix", options.SocketPath)
				}

				cancel()
				if err := <-serveDone; err != nil {
					t.Fatalf("Serve shutdown: %v", err)
				}

				if tc.tcp {
					assertTCPAddressReleased(t, options.TCPAddr)
				}

				if tc.unix {
					if _, err := os.Lstat(options.SocketPath); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("socket path remained after shutdown: %v", err)
					}
				}
			},
		)
	}
}

func TestServeClosesListenersAfterStartupFailure(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name          string
		existingFile  bool
		missingParent bool
		wantError     string
	}{
		{"existing Unix path", true, false, "unix listen"},
		{"missing Unix directory", false, true, "unix listen"},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				t.Parallel()
				socketPath := filepath.Join(t.TempDir(), "daemon.sock")
				contents := []byte("existing path")
				if test.existingFile {
					if err := os.WriteFile(socketPath, contents, 0o600); err != nil {
						t.Fatal(err)
					}
				}

				if test.missingParent {
					socketPath = filepath.Join(t.TempDir(), "missing", "daemon.sock")
				}

				tcpAddress := unusedTCPAddress(t)
				logger := testLogger(t)
				err := Serve(
					t.Context(),
					config.APISection{
						SocketPath: socketPath,
						TCPAddr:    tcpAddress,
					},
					NewServer(logger, Dependencies{}),
					logger,
				)
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("startup error = %v, want %q", err, test.wantError)
				}

				assertTCPAddressReleased(t, tcpAddress)
				if test.existingFile {
					actual, err := os.ReadFile(socketPath)
					if err != nil || !bytes.Equal(actual, contents) {
						t.Fatalf("existing path changed: %q (%v)", actual, err)
					}

					return
				}

				if _, err := os.Lstat(socketPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("socket path remained after startup failure: %v", err)
				}
			},
		)
	}
}

func TestNewBGPSpeakerDisabledAndInvalidDynamicNeighbor(t *testing.T) {
	t.Parallel()
	logger := testLogger(t)

	speaker, err := NewBGPSpeaker(t.Context(), &config.Config{}, logger, "", "")
	if err != nil || speaker != nil {
		t.Fatalf("disabled BGP speaker = (%v, %v), want (nil, nil)", speaker, err)
	}

	cfg := &config.Config{
		BGP: config.BGPSection{
			Enabled:          true,
			DynamicNeighbors: []string{"invalid-prefix"},
		},
	}
	_, err = NewBGPSpeaker(t.Context(), cfg, logger, "", "")
	if err == nil || !strings.Contains(err.Error(), "parse BGP dynamic neighbor") {
		t.Fatalf("invalid dynamic neighbor error = %v", err)
	}
}

func unusedTCPAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	return address
}

func assertTCPAddressReleased(t *testing.T, address string) {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("TCP listener remained open at %s: %v", address, err)
	}

	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
}

func requestTransportConfigState(t *testing.T, ctx context.Context, network, address string) {
	t.Helper()
	connection, err := grpc.NewClient(
		"passthrough:///daemon",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	response, err := mwanv1.NewMwanDaemonClient(connection).GetConfigState(
		ctx,
		&mwanv1.GetConfigStateRequest{},
		grpc.WaitForReady(true),
	)
	if err != nil {
		t.Fatalf("GetConfigState over %s: %v", network, err)
	}

	if response.GetConfigHash() == "" {
		t.Fatalf("GetConfigState over %s omitted the configuration hash", network)
	}
}

func TestUnixListenerPreservesExistingPath(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	contents := []byte("existing file")
	if err := os.WriteFile(socketPath, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, _, err := listenUnix(t.Context(), logger, socketPath); err == nil {
		t.Fatal("listenUnix accepted an existing file")
	}

	actual, err := os.ReadFile(socketPath)
	if err != nil {
		t.Fatal(err)
	}

	if string(actual) != string(contents) {
		t.Fatalf("existing path contents = %q", actual)
	}
}

func TestUnixListenerPreservesReplacedPath(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	listener, closeListener, err := listenUnix(t.Context(), logger, socketPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(socketPath); err != nil {
		t.Fatal(err)
	}

	contents := []byte("replacement file")
	if err := os.WriteFile(socketPath, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	closeListener()
	actual, err := os.ReadFile(socketPath)
	if err != nil {
		t.Fatal(err)
	}

	if string(actual) != string(contents) {
		t.Fatalf("replacement path contents = %q", actual)
	}
}
