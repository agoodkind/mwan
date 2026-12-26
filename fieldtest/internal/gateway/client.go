// Package gateway communicates with mwan-daemon
// over gRPC and runs bounded SSH commands for
// config install and daemon restart.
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

	"goodkind.io/mwan/fieldtest/internal/runner"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

const (
	configDir         = "/etc/mwan"
	networkJSONPath   = configDir + "/network.json"
	configTOMLPath    = configDir + "/config.toml"
	daemonUnit        = "mwan-daemon"
	sshDialTimeout    = 30 * time.Second
	sshSessionTimeout = 2 * time.Minute
	healthTimeout     = 2 * time.Minute
	healthPollPeriod  = 500 * time.Millisecond
)

var errMetricsUnavailable = errors.New("gateway card metrics unavailable")

// Client implements runner.Gateway over gRPC
// and native Go SSH.
type Client struct {
	conn       *grpc.ClientConn
	rpc        mwanv1.MwanDaemonClient
	ssh        SSHConfig
	logger     *slog.Logger
	pollPeriod time.Duration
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
		conn:       conn,
		rpc:        mwanv1.NewMwanDaemonClient(conn),
		ssh:        sshCfg,
		logger:     logger,
		pollPeriod: healthPollPeriod,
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

// WaitHealthy polls GetForwardingStatus and
// GetHealth until both IPv4 and IPv6 forwarding
// report UP and every configured WAN interface
// reports link up with IPv4 and IPv6 reachability.
//
// Callstack: cli > runner > [gateway]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//	restartDaemonAction (bf2_clean_restart.go)
//
// What it does:
//  1. Polls GetForwardingStatus every 500ms up
//     to 2 minutes or ctx cancellation.
//  2. Once IPv4 and IPv6 forwarding report UP,
//     calls GetHealth and verifies at least one
//     WAN interface is present with LinkUp,
//     Ipv4Reachable, and Ipv6Reachable all true.
//
// Example:
//
//	After mwan-daemon restarts with two WAN links,
//	returns nil once forwarding is UP and both
//	isp-a and isp-b report dual-stack reachability.
func (c *Client) WaitHealthy(ctx context.Context) error {
	waitCtx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()

	pollPeriod := c.pollPeriod
	if pollPeriod <= 0 {
		pollPeriod = healthPollPeriod
	}

	ticker := time.NewTicker(pollPeriod)
	defer ticker.Stop()

	for {
		if c.isHealthy(waitCtx) {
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

// CardMetrics returns one decoded
// GetCardMetrics sample including hardware
// offload counters and active alerts.
//
// Callstack: cli > runner > [gateway]
//
// Called by:
//
//	waitMetricsAdvance (internal/runner/engine.go)
//
// Calls:
//   - parseCardMetricsResponse (cardmetrics.go)
//
// What it does:
//  1. Calls GetCardMetrics over gRPC.
//  2. Rejects unconfigured or unavailable card
//     metrics as an error.
//  3. Decodes snapshot_json measured fields or
//     falls back to proto summary fields.
//
// Example:
//
//	Returns a CardMetricsSample with
//	SampleSequence 42 and ChipShareMeasured true
//	when card metrics are active.
func (c *Client) CardMetrics(ctx context.Context) (runner.CardMetricsSample, error) {
	resp, err := c.rpc.GetCardMetrics(ctx, &mwanv1.GetCardMetricsRequest{})
	if err != nil {
		c.logger.Error("GetCardMetrics RPC failed", "err", err)

		return runner.CardMetricsSample{}, fmt.Errorf("GetCardMetrics: %w", err)
	}

	return parseCardMetricsResponse(resp, c.logger)
}

// InstallConfig writes both mwan-daemon config
// files on the gateway and restarts the service.
//
// Callstack: cli > runner > [gateway]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// Calls:
//   - readState (state.go)
//   - applyState (state.go)
//   - checkBridges (bridge.go)
//
// What it does:
//  1. Reads existing network.json and config.toml
//     files and records whether mwan-daemon is
//     active.
//  2. Rejects setup when another OVS bridge
//     already contains a port required by the
//     test.
//  3. Writes the test config files and restarts
//     mwan-daemon. A reload cannot switch the
//     dataplane or update BGP settings.
//  4. Returns an Undo function that restores the
//     saved files and service state, even when
//     writing or restarting fails. Undo deletes
//     the test bridge only when that bridge did
//     not exist before the test.
//
// Example:
//
//	On a gateway without prior config files or
//	bridge br-mwan, the returned Undo deletes both
//	files, stops mwan-daemon, and deletes br-mwan.
func (c *Client) InstallConfig(
	ctx context.Context,
	config runner.GatewayConfig,
) (runner.Undo, error) {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return nil, err
	}
	defer closeShell()

	previous, err := shell.readState()
	if err != nil {
		return nil, err
	}

	previous.extraBridge, err = shell.checkBridges(config.NetworkJSON)
	if err != nil {
		return nil, err
	}

	// The setup SSH connection closes when
	// InstallConfig returns. Open a fresh connection
	// when undo runs.
	undo := func(undoCtx context.Context) error {
		undoShell, closeUndoShell, err := c.openShell(undoCtx)
		if err != nil {
			return err
		}
		defer closeUndoShell()

		return undoShell.applyState(previous)
	}

	return undo, shell.applyState(gatewayState{
		config:      config,
		running:     true,
		extraBridge: "",
	})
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
//	restartDaemonAction (bf2_clean_restart.go)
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
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	return shell.restartDaemon()
}

func (c *Client) isHealthy(ctx context.Context) bool {
	resp, err := c.rpc.GetForwardingStatus(ctx, &mwanv1.GetForwardingStatusRequest{})
	if err != nil {
		return false
	}

	if resp.GetIpv4() != mwanv1.ForwardingState_FORWARDING_STATE_UP ||
		resp.GetIpv6() != mwanv1.ForwardingState_FORWARDING_STATE_UP {
		return false
	}

	health, err := c.rpc.GetHealth(ctx, &mwanv1.GetHealthRequest{})
	if err != nil {
		return false
	}

	return allWANsHealthy(health.GetWanInterfaces())
}

func allWANsHealthy(wans []*mwanv1.WANStatus) bool {
	if len(wans) == 0 {
		return false
	}

	for _, wan := range wans {
		if !wan.GetLinkUp() || !wan.GetIpv4Reachable() || !wan.GetIpv6Reachable() {
			return false
		}
	}

	return true
}
