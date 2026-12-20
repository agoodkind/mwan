// Package api serves the local Linux gateway gRPC API and wires the in-process BGP speaker.
package api

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/config"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

// NewBGPSpeaker returns nil without error when BGP is disabled in cfg.
func NewBGPSpeaker(
	ctx context.Context,
	cfg *config.Config,
	logger *slog.Logger,
	networkPath string,
	schemaDir string,
) (*bgp.Speaker, error) {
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

// Serve returns immediately when both TCPAddr and SocketPath are empty.
func Serve(
	ctx context.Context,
	options config.APISection,
	srv *Server,
	logger *slog.Logger,
) error {
	if options.TCPAddr == "" && options.SocketPath == "" {
		return nil
	}

	var tcpLis net.Listener
	if options.TCPAddr != "" {
		var err error
		tcpLis, err = net.Listen("tcp", options.TCPAddr)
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
		unixLis, closeUnix, err = listenUnix(logger, options.SocketPath)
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
	listeners := make([]namedListener, 0, 2)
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
					recoveredErr := fmt.Errorf("panic: %v", recovered)
					logger.ErrorContext(
						ctx,
						"grpc serve panic",
						"listener",
						name,
						"error",
						recoveredErr,
					)
					errCh <- fmt.Errorf("grpc serve %s panic: %v", name, recovered)
				}
			}()
			errCh <- grpcServer.Serve(lis)
		}(entry.name, entry.listener)
	}

	select {
	case <-ctx.Done():
		grpcServer.GracefulStop()
		for range listeners {
			if err := <-errCh; err != nil {
				logger.ErrorContext(ctx, "grpc after graceful stop", "error", err)
				return fmt.Errorf("grpc after graceful stop: %w", err)
			}
		}
		return nil
	case err := <-errCh:
		if err != nil {
			grpcServer.GracefulStop()
			for i := 1; i < len(listeners); i++ {
				<-errCh
			}
			logger.ErrorContext(ctx, "grpc serve", "error", err)
			return fmt.Errorf("grpc serve: %w", err)
		}
		for i := 1; i < len(listeners); i++ {
			if nextErr := <-errCh; nextErr != nil {
				logger.ErrorContext(ctx, "grpc serve", "error", nextErr)
				return fmt.Errorf("grpc serve: %w", nextErr)
			}
		}
		return nil
	}
}

func listenUnix(logger *slog.Logger, path string) (net.Listener, func(), error) {
	listener, err := net.Listen("unix", path)
	if err != nil {
		logger.Error("unix listen failed", "error", err, "socket_path", path)
		return nil, nil, fmt.Errorf("unix listen %s: %w", path, err)
	}

	unixListener, ok := listener.(*net.UnixListener)
	if !ok {
		_ = listener.Close()
		err := fmt.Errorf("listener for %q is not a Unix socket", path)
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
