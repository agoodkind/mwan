// Package gateway communicates with mwan-daemon
// over gRPC and runs bounded SSH commands for
// network.json install and daemon restart.
//
// Example:
//
//	gateway.New("192.168.1.2:50051",
//	"root@192.168.1.2", logger) opens a gRPC
//	client to mwan-daemon.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

const (
	networkJSONPath  = "/etc/mwan/network.json"
	sshTimeout       = 30 * time.Second
	healthTimeout    = 2 * time.Minute
	healthPollPeriod = 500 * time.Millisecond
)

var errMetricsUnavailable = errors.New("gateway card metrics unavailable")

// Client implements runner.Gateway over gRPC
// and native Go SSH.
type Client struct {
	conn   *grpc.ClientConn
	rpc    mwanv1.MwanDaemonClient
	ssh    SSHConfig
	logger *slog.Logger
}

// New dials mwan-daemon over gRPC and stores
// explicit SSHConfig arguments for network.json
// install and daemon restart.
//
// Callstack: cli > [gateway] > proto
//
// Called by:
//
//	newRunCommand (internal/cli/command_tree.go)
//
// What it does:
//  1. Opens an insecure gRPC channel to addr.
//  2. Wraps the connection in MwanDaemonClient.
//
// Example:
//
//	Connecting to "192.168.1.2:50051" prepares
//	RPC calls to mwan-daemon.
func New(
	addr string,
	sshCfg SSHConfig,
	logger *slog.Logger,
) (*Client, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		logger.Error("create gateway gRPC client failed", "addr", addr, "err", err)

		return nil, fmt.Errorf("dial gateway %s: %w", addr, err)
	}

	return &Client{
		conn:   conn,
		rpc:    mwanv1.NewMwanDaemonClient(conn),
		ssh:    sshCfg,
		logger: logger,
	}, nil
}

// Close closes the underlying gRPC connection.
//
// Callstack: cli > [gateway]
//
// Called by:
//
//	newRunCommand (internal/cli/command_tree.go)
//
// What it does:
//  1. Releases the gRPC client connection.
//
// Example:
//
//	Deferred after gateway.New returns.
func (c *Client) Close() error {
	if err := c.conn.Close(); err != nil {
		c.logger.Error("close gateway gRPC client failed", "err", err)

		return fmt.Errorf("close gateway connection: %w", err)
	}

	return nil
}

// LoadedNetworkHash reads the SHA-256 hex
// digest of network.json currently loaded in
// mwan-daemon memory.
//
// Callstack: cli > runner > [gateway]
//
// Called by:
//
//	verifyLoadedHash (internal/runner/engine.go)
//
// What it does:
//  1. Calls GetConfigState over gRPC and returns
//     LoadedNetworkHash.
//
// Example:
//
//	Returns a 64-character SHA-256 hex digest.
func (c *Client) LoadedNetworkHash(ctx context.Context) (string, error) {
	resp, err := c.rpc.GetConfigState(ctx, &mwanv1.GetConfigStateRequest{})
	if err != nil {
		c.logger.Error("GetConfigState RPC failed", "err", err)

		return "", fmt.Errorf("GetConfigState: %w", err)
	}

	return resp.GetLoadedNetworkHash(), nil
}

// WaitHealthy polls GetForwardingStatus until
// both IPv4 and IPv6 forwarding report UP.
//
// Callstack: cli > runner > [gateway]
//
// Called by:
//
//	prepareGateway (internal/runner/engine.go)
//	restartDaemonAction (internal/tests/clean_restart.go)
//
// What it does:
//  1. Polls GetForwardingStatus every 500ms up
//     to 2 minutes or ctx cancellation.
//  2. Returns nil once IPv4 and IPv6 are UP.
//
// Example:
//
//	After mwan-daemon restarts, returns nil once
//	both address families resume forwarding.
func (c *Client) WaitHealthy(ctx context.Context) error {
	waitCtx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()

	ticker := time.NewTicker(healthPollPeriod)
	defer ticker.Stop()

	for {
		resp, err := c.rpc.GetForwardingStatus(waitCtx, &mwanv1.GetForwardingStatusRequest{})
		if err == nil &&
			resp.GetIpv4() == mwanv1.ForwardingState_FORWARDING_STATE_UP &&
			resp.GetIpv6() == mwanv1.ForwardingState_FORWARDING_STATE_UP {
			return nil
		}

		select {
		case <-waitCtx.Done():
			c.logger.Error("gateway did not become healthy", "err", waitCtx.Err())

			return fmt.Errorf("wait healthy: %w", waitCtx.Err())
		case <-ticker.C:
		}
	}
}

// CardMetricsSeq returns the monotonic
// sample_sequence counter from GetCardMetrics.
//
// Callstack: cli > runner > [gateway]
//
// Called by:
//
//	runSingleMTU (internal/runner/engine.go)
//
// What it does:
//  1. Calls GetCardMetrics over gRPC.
//  2. Rejects unconfigured or unavailable card
//     metrics as an error.
//
// Example:
//
//	Returns sample_sequence 42 when card metrics
//	are active.
func (c *Client) CardMetricsSeq(ctx context.Context) (uint64, error) {
	resp, err := c.rpc.GetCardMetrics(ctx, &mwanv1.GetCardMetricsRequest{})
	if err != nil {
		c.logger.Error("GetCardMetrics RPC failed", "err", err)

		return 0, fmt.Errorf("GetCardMetrics: %w", err)
	}

	if !resp.GetConfigured() || !resp.GetAvailable() {
		c.logger.Error(
			"card metrics unavailable",
			"configured",
			resp.GetConfigured(),
			"available",
			resp.GetAvailable(),
			"err",
			errMetricsUnavailable,
		)

		return 0, errMetricsUnavailable
	}

	return resp.GetSampleSequence(), nil
}

// InstallNetwork backs up /etc/mwan/network.json
// on the gateway, writes data, and reloads
// mwan-daemon.
//
// Callstack: cli > runner > [gateway]
//
// Called by:
//
//	prepareGateway (internal/runner/engine.go)
//
// What it does:
//  1. Reads existing /etc/mwan/network.json via
//     non-interactive SSH.
//  2. Writes data to /etc/mwan/network.json and
//     reloads mwan-daemon.
//
// Example:
//
//	Returns the previous network.json bytes for
//	deferred RestoreNetwork.
func (c *Client) InstallNetwork(
	ctx context.Context,
	data []byte,
) ([]byte, error) {
	previous, err := c.runSSH(ctx, nil, "sudo", "cat", networkJSONPath)
	if err != nil {
		return nil, err
	}

	if _, err := c.runSSH(ctx, data, "sudo", "tee", networkJSONPath); err != nil {
		return nil, err
	}

	if _, err := c.runSSH(ctx, nil, "sudo", "systemctl", "reload", "mwan-daemon"); err != nil {
		c.logger.Error("reload after install failed; restoring previous network.json", "err", err)
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sshTimeout)
		defer cancel()

		if restoreErr := c.RestoreNetwork(restoreCtx, previous); restoreErr != nil {
			c.logger.Error("rollback restore network.json failed", "err", restoreErr)
		}

		return nil, err
	}

	return previous, nil
}

// RestoreNetwork writes previous bytes back to
// /etc/mwan/network.json and reloads
// mwan-daemon.
//
// Callstack: cli > runner > [gateway]
//
// Called by:
//
//	prepareGateway defer (internal/runner/engine.go)
//
// What it does:
//  1. Writes previous bytes to network.json.
//  2. Reloads mwan-daemon via systemctl.
//
// Example:
//
//	Restores the gateway's prior network.json
//	when a test exits or is canceled.
func (c *Client) RestoreNetwork(ctx context.Context, previous []byte) error {
	if _, err := c.runSSH(ctx, previous, "sudo", "tee", networkJSONPath); err != nil {
		return err
	}

	_, err := c.runSSH(ctx, nil, "sudo", "systemctl", "reload", "mwan-daemon")

	return err
}

// RestartDaemon runs systemctl restart
// mwan-daemon over non-interactive SSH.
//
// Exception: fieldtest uses SSH here because
// gRPC cannot restart mwan-daemon.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	restartDaemonAction (internal/tests/clean_restart.go)
//
// What it does:
//  1. Runs sudo systemctl restart mwan-daemon
//     over a native Go SSH session.
//
// Example:
//
//	Returns nil when systemd finishes restarting
//	mwan-daemon.
func (c *Client) RestartDaemon(ctx context.Context) error {
	_, err := c.runSSH(ctx, nil, "sudo", "systemctl", "restart", "mwan-daemon")

	return err
}
