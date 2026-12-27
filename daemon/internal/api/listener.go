// Package api serves the local Linux gateway gRPC API and wires the
// in-process BGP speaker.
package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"syscall"
	"time"

	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/forwarding"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

const (
	maxListenerCount       = 2
	unixSocketProbeTimeout = 500 * time.Millisecond
)

var (
	errGRPCServePanic        = errors.New("grpc serve panic")
	errNotUnixSocket         = errors.New("listener is not a Unix socket")
	errExistingPathNotSocket = errors.New("existing path is not a Unix socket")
	errUnixSocketInUse       = errors.New("another process is listening on Unix socket")
)

// NewBGPSpeaker creates and starts the embedded
// GoBGP speaker when BGP is enabled in cfg.
//
// Callstack: start > daemon > [bgp] > GoBGP
//
// Called by:
//
//	BGPService -> startOptionalBGP (service.go)
//
// Calls:
//   - newBGPSpeaker (speaker.go)
//   - configureBGPFIB (fib_reconciler.go)
//   - speaker.Start (in ibgp)
//
// What it does:
//  1. Returns nil when cfg.BGP.Enabled is false.
//  2. Builds the speaker and attaches kernel FIB
//     tables for learned routes.
//  3. Starts GoBGP and returns the speaker.
//
// Example:
//
//	With [bgp] enabled = true in config.toml,
//	startup launches GoBGP wired to kernel FIBs.
func NewBGPSpeaker(
	ctx context.Context,
	cfg *config.Config,
	preserved forwarding.State,
	logger *slog.Logger,
) (*ibgp.Speaker, error) {
	if !cfg.BGP.Enabled {
		return nil, nil
	}

	speaker, err := newBGPSpeaker(cfg, preserved, logger)
	if err != nil {
		return nil, err
	}

	configureBGPFIB(ctx, cfg, speaker, logger)

	if err := speaker.Start(ctx); err != nil {
		logger.ErrorContext(ctx, "bgp speaker start failed", "error", err)

		return nil, fmt.Errorf("bgp speaker start: %w", err)
	}

	logger.InfoContext(
		ctx,
		"bgp speaker started",
		"asn",
		cfg.BGP.ASN,
		"router_id",
		cfg.BGP.RouterID,
	)

	return speaker, nil
}

// Serve binds TCP and Unix listeners and serves
// MwanDaemon gRPC requests until ctx cancels.
//
// Callstack: start > daemon > [api] > gRPC
//
// Called by:
//
//	APIService -> startAPIServer (service.go)
//
// Calls:
//   - listenUnix (listener.go)
//   - mwanv1.RegisterMwanDaemonServer
//   - serveListener (listener.go, goroutine)
//   - waitForListeners (listener.go)
//
// What it does:
//  1. Returns nil when both addresses are empty.
//  2. Opens configured TCP and Unix listeners
//     and registers the gRPC service.
//  3. Serves each listener in its own goroutine
//     and calls GracefulStop when ctx cancels.
//
// Example:
//
//	Serving on [::]:50052 and
//	/run/mwan-daemon.sock runs until SIGTERM.
func Serve(
	ctx context.Context,
	options config.APISection,
	srv *Server,
	logger *slog.Logger,
) error {
	if options.TCPAddr == "" && options.SocketPath == "" {
		return nil
	}

	var listenConfig net.ListenConfig
	var tcpLis net.Listener
	if options.TCPAddr != "" {
		var err error
		tcpLis, err = listenConfig.Listen(ctx, "tcp", options.TCPAddr)
		if err != nil {
			logger.ErrorContext(ctx, "tcp listen", "error", err, "tcp_addr", options.TCPAddr)

			return fmt.Errorf("tcp listen %s: %w", options.TCPAddr, err)
		}
		defer tcpLis.Close()
	}

	var unixLis net.Listener
	if options.SocketPath != "" {
		var closeUnix func()
		var err error
		unixLis, closeUnix, err = listenUnix(ctx, logger, options.SocketPath)
		if err != nil {
			return err
		}
		defer closeUnix()
	}

	grpcServer := grpc.NewServer(
		grpc.StatsHandler(newTraceStatsHandler(logger, &mwanv1.MwanDaemon_ServiceDesc)),
	)
	mwanv1.RegisterMwanDaemonServer(grpcServer, srv)
	if options.Debug {
		reflection.Register(grpcServer)
		logger.InfoContext(ctx, "gRPC reflection enabled (debug mode)")
	}

	type namedListener struct {
		name     string
		listener net.Listener
	}
	listeners := make([]namedListener, 0, maxListenerCount)
	if tcpLis != nil {
		listeners = append(listeners, namedListener{name: "tcp", listener: tcpLis})
	}

	if unixLis != nil {
		listeners = append(listeners, namedListener{name: "unix", listener: unixLis})
	}

	errCh := make(chan error, len(listeners))
	for _, entry := range listeners {
		go serveListener(ctx, grpcServer, entry.name, entry.listener, errCh, logger)
	}

	return waitForListeners(ctx, grpcServer, errCh, len(listeners), logger)
}

func serveListener(
	ctx context.Context,
	grpcServer *grpc.Server,
	name string,
	lis net.Listener,
	errCh chan<- error,
	logger *slog.Logger,
) {
	defer func() {
		if recovered := recover(); recovered != nil {
			recoveredErr := fmt.Errorf("%w: %s: %v", errGRPCServePanic, name, recovered)
			logger.ErrorContext(ctx, "grpc serve panic", "listener", name, "error", recoveredErr)
			errCh <- recoveredErr
		}
	}()
	errCh <- grpcServer.Serve(lis)
}

func waitForListeners(
	ctx context.Context,
	grpcServer *grpc.Server,
	errCh <-chan error,
	count int,
	logger *slog.Logger,
) error {
	select {
	case <-ctx.Done():
		grpcServer.GracefulStop()

		for range count {
			if err := <-errCh; err != nil {
				logger.ErrorContext(ctx, "grpc after graceful stop", "error", err)

				return fmt.Errorf("grpc after graceful stop: %w", err)
			}
		}

		return nil
	case err := <-errCh:
		if err != nil {
			grpcServer.GracefulStop()

			for range count - 1 {
				if drainErr := <-errCh; drainErr != nil {
					logger.DebugContext(ctx, "drained listener error", "error", drainErr)
				}
			}

			logger.ErrorContext(ctx, "grpc serve", "error", err)

			return fmt.Errorf("grpc serve: %w", err)
		}

		for range count - 1 {
			if nextErr := <-errCh; nextErr != nil {
				logger.ErrorContext(ctx, "grpc serve", "error", nextErr)

				return fmt.Errorf("grpc serve: %w", nextErr)
			}
		}

		return nil
	}
}

// prepareUnixSocketPath checks path before binding a
// Unix listener and removes stale sockets.
//
// Callstack: start > daemon > [api] > gRPC
//
// Called by:
//
//	listenUnix (listener.go)
//
// What it does:
//  1. Returns nil when path does not exist so
//     binding proceeds directly.
//  2. Fails without deleting path when an
//     existing entry is not a Unix socket.
//  3. Probes an existing Unix socket with a short
//     dial; fails when an active listener answers
//     and removes path on ECONNREFUSED.
//
// Example:
//
//	After SIGKILL leaves /run/mwan-daemon.sock
//	on disk, startup probes it, gets
//	ECONNREFUSED, removes it, and binds again.
func prepareUnixSocketPath(
	ctx context.Context,
	logger *slog.Logger,
	path string,
) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		logger.ErrorContext(ctx, "unix socket stat failed", "error", err, "socket_path", path)

		return fmt.Errorf("unix listen %s: inspect existing path: %w", path, err)
	}

	if info.Mode()&os.ModeSocket == 0 {
		wrappedErr := fmt.Errorf("unix listen %s: %w", path, errExistingPathNotSocket)
		logger.ErrorContext(ctx, "unix listen failed", "error", wrappedErr, "socket_path", path)

		return wrappedErr
	}

	dialer := net.Dialer{Timeout: unixSocketProbeTimeout}
	conn, dialErr := dialer.DialContext(ctx, "unix", path)
	if dialErr == nil {
		_ = conn.Close()
		wrappedErr := fmt.Errorf("unix listen %s: %w", path, errUnixSocketInUse)
		logger.ErrorContext(ctx, "unix listen failed", "error", wrappedErr, "socket_path", path)

		return wrappedErr
	}

	if !errors.Is(dialErr, syscall.ECONNREFUSED) {
		wrappedErr := fmt.Errorf("unix listen %s: probe existing socket: %w", path, dialErr)
		logger.ErrorContext(ctx, "unix listen failed", "error", wrappedErr, "socket_path", path)

		return wrappedErr
	}

	if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		wrappedErr := fmt.Errorf("unix listen %s: remove stale socket: %w", path, removeErr)
		logger.ErrorContext(ctx, "unix listen failed", "error", wrappedErr, "socket_path", path)

		return wrappedErr
	}

	logger.WarnContext(ctx, "removed stale unix socket", "socket_path", path)

	return nil
}

func listenUnix(
	ctx context.Context,
	logger *slog.Logger,
	path string,
) (net.Listener, func(), error) {
	if err := prepareUnixSocketPath(ctx, logger, path); err != nil {
		return nil, nil, err
	}

	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(ctx, "unix", path)
	if err != nil {
		logger.Error("unix listen failed", "error", err, "socket_path", path)

		return nil, nil, fmt.Errorf("unix listen %s: %w", path, err)
	}

	unixListener, ok := listener.(*net.UnixListener)
	if !ok {
		_ = listener.Close()
		err := fmt.Errorf("%w: %q", errNotUnixSocket, path)
		logger.Error("unix listener setup failed", "error", err, "socket_path", path)

		return nil, nil, err
	}

	// Disable Go's automatic unlink so cleanup only removes the inode this listener created.
	unixListener.SetUnlinkOnClose(false)

	created, err := os.Lstat(path)
	if err != nil {
		_ = listener.Close()
		wrappedErr := fmt.Errorf("inspect created socket: %w", err)
		logger.Error("unix listener setup failed", "error", wrappedErr, "socket_path", path)

		return nil, nil, wrappedErr
	}

	closeListener := func() {
		_ = listener.Close()
		current, statErr := os.Lstat(path)
		if statErr == nil && current.Mode()&os.ModeSocket != 0 && os.SameFile(created, current) {
			_ = os.Remove(path)
		}
	}

	return listener, closeListener, nil
}
