// Package grpc binds TCP and Unix gRPC listeners and translates MwanDaemon
// protobuf RPC calls into core/api handler invocations.
package grpc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"syscall"
	"time"

	"goodkind.io/mwan/core/config"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	googlegrpc "google.golang.org/grpc"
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

// Serve binds configured TCP and Unix listeners and serves MwanDaemon gRPC
// requests until ctx cancels.
//
// Callers pass a Server backed by core/api.Service and listener settings from
// config.APISection. Serve stops gracefully when ctx is canceled or when any
// listener exits with an error.
//
// Example:
//
//	When both TCPAddr and SocketPath are empty, Serve returns nil
//	without opening any listener socket.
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

	grpcServer := googlegrpc.NewServer(
		googlegrpc.StatsHandler(newTraceStatsHandler(logger, &mwanv1.MwanDaemon_ServiceDesc)),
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
		go func(name string, lis net.Listener) {
			defer func() {
				if recovered := recover(); recovered != nil {
					recoveredErr := fmt.Errorf("%w: %s: %v", errGRPCServePanic, name, recovered)
					logger.Error("grpc serve panic", "listener", name, "error", recoveredErr)
					errCh <- recoveredErr
				}
			}()
			errCh <- grpcServer.Serve(lis)
		}(
			entry.name,
			entry.listener,
		)
	}

	return waitForListeners(ctx, grpcServer, errCh, len(listeners), logger)
}

func waitForListeners(
	ctx context.Context,
	grpcServer *googlegrpc.Server,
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
