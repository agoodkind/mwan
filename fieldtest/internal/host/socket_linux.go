//go:build linux

package host

// Linux namespace UDP socket opener for loadgen packet streams.
//
// Example:
//
//	ListenPacket(ctx, "probe", "udp4", "10.0.0.2:41001") opens an unconnected
//	net.PacketConn bound inside Linux network namespace "probe".

import (
	"context"
	"fmt"
	"log/slog"
	"net"
)

// ListenPacket opens an unconnected [net.PacketConn]
// inside Linux network namespace nsName.
//
// Callstack: loadgen > [host]
//
// Called by:
//
//	harness (executor.go, harness.go)
//
// What it does:
//  1. Switches the OS thread into nsName.
//  2. Binds an unconnected UDP socket at network/addr.
//
// Example:
//
//	ListenPacket(ctx, "isp", "udp4", "198.51.100.2:42001")
//	returns a PacketConn bound on nic1 in namespace "isp".
func ListenPacket(
	ctx context.Context,
	nsName string,
	network string,
	addr string,
) (net.PacketConn, error) {
	var conn net.PacketConn
	err := runInNamespace(
		nsName,
		func() error {
			cfg := net.ListenConfig{
				Control:         nil,
				KeepAlive:       0,
				KeepAliveConfig: net.KeepAliveConfig{Enable: false, Idle: 0, Interval: 0, Count: 0},
			}
			opened, listenErr := cfg.ListenPacket(ctx, network, addr)
			if listenErr != nil {
				slog.Error(
					"listen packet in namespace failed",
					"ns",
					nsName,
					"addr",
					addr,
					"err",
					listenErr,
				)

				return fmt.Errorf("listen %s: %w", addr, listenErr)
			}

			conn = opened

			return nil
		},
	)
	if err != nil {
		slog.Error("run listen in namespace failed", "ns", nsName, "err", err)

		return nil, fmt.Errorf("listen %s in %s: %w", addr, nsName, err)
	}

	return conn, nil
}
