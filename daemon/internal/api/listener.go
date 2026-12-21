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

	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/config"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

const maxListenerCount = 2

var (
	errGRPCServePanic = errors.New("grpc serve panic")
	errNotUnixSocket  = errors.New("listener is not a Unix socket")
)

// NewBGPSpeaker initializes and starts the in-process GoBGP speaker during
// daemon runtime startup when BGP is enabled in cfg.
//
// When cfg.BGP.Enabled is false, NewBGPSpeaker returns (nil, nil). Otherwise
// it constructs the speaker, applies networkPath and schemaDir to configure
// per-provider FIB tables, starts the speaker, and logs any failure before
// returning a wrapped error.
//
// Example:
//
//	Input:  config.toml with [bgp] enabled=true, asn=65001, router_id=10.0.0.1
//	Output: started GoBGP Speaker wired to per-provider kernel FIB tables.
func NewBGPSpeaker(
	ctx context.Context,
	cfg *config.Config,
	logger *slog.Logger,
	networkPath string,
	schemaDir string,
) (*ibgp.Speaker, error) {
	if !cfg.BGP.Enabled {
		return nil, nil
	}

	speaker, err := newBGPSpeaker(cfg, logger)
	if err != nil {
		return nil, err
	}

	if speaker == nil {
		return nil, nil
	}

	if err := configureBGPFIB(ctx, cfg, speaker, logger, networkPath, schemaDir); err != nil {
		return nil, err
	}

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

// Serve binds the configured TCP and Unix domain listeners and serves
// MwanDaemon gRPC requests until ctx is canceled or a listener fails.
//
// When both options.TCPAddr and options.SocketPath are empty, Serve returns
// nil immediately. When ctx is canceled, Serve calls grpcServer.GracefulStop
// and drains every listener goroutine; listener startup or serve errors are
// logged through logger and returned wrapped.
//
// Example:
//
//	Input:  TCPAddr [::]:50052 and SocketPath /run/mwan-daemon.sock
//	Output: MwanDaemon gRPC served on both listeners until SIGTERM.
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

func listenUnix(
	ctx context.Context,
	logger *slog.Logger,
	path string,
) (net.Listener, func(), error) {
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
