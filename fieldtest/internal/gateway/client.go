// Package gateway talks to mwan-daemon over gRPC after
// verifying that the management route uses the
// configured management interface and that the loaded
// network.json SHA-256 matches lab.json.
//
// Example:
//
//	Dial checks that the route to 192.0.2.10:50051
//	exits ens1f1 and confirms GetConfigState reports
//	the exact network_config_sha256 from lab.json.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"goodkind.io/mwan/fieldtest/internal/lab"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

const defaultPollInterval = 50 * time.Millisecond

var (
	// ErrConfigHashMismatch reports that the gateway's
	// loaded_network_hash differs from lab.json.
	ErrConfigHashMismatch = errors.New("gateway loaded_network_hash does not match lab.json")
	// ErrMetricsNotConfigured reports that GetCardMetrics
	// is disabled or unavailable on the gateway.
	ErrMetricsNotConfigured = errors.New("gateway card metrics are not configured or available")
	// ErrUnexpectedCounterGap reports a gap or drop in
	// gateway metrics outside an explicit restart window.
	ErrUnexpectedCounterGap = errors.New("unexpected gateway metrics counter gap")
	// ErrInvalidConfig reports missing gRPC client inputs.
	ErrInvalidConfig = errors.New("invalid gateway client configuration")
)

// RouteChecker verifies that traffic to grpcAddress
// leaves the load host over wantInterface.
type RouteChecker func(grpcAddress string, wantInterface string) error

// Client wraps a MwanDaemonClient with route checking,
// loaded_network_hash verification, and gap tracking.
type Client struct {
	rpc          mwanv1.MwanDaemonClient
	conn         *grpc.ClientConn
	pollInterval time.Duration

	mu             sync.Mutex
	hasSample      bool
	lastSequence   uint64
	restartWindow  bool
	allowedGapSeen bool
}

func newClient(rpc mwanv1.MwanDaemonClient) *Client {
	return &Client{
		rpc:            rpc,
		conn:           nil,
		pollInterval:   defaultPollInterval,
		mu:             sync.Mutex{},
		hasSample:      false,
		lastSequence:   0,
		restartWindow:  false,
		allowedGapSeen: false,
	}
}

// Dial verifies the management route, connects to
// mwan-daemon over gRPC, and verifies the loaded
// network.json hash against cfg.
//
// Callstack: harness > [gateway]
//
// What it does:
//  1. Verifies the route to cfg.GRPCAddress uses
//     cfg.ManagementInterface before opening a socket.
//  2. Opens an insecure gRPC client connection.
//  3. Calls GetConfigState and fails if
//     loaded_network_hash differs from lab.json.
//
// Example gateway config:
//
//	{"grpc_address": "192.0.2.10:50051", "management_interface": "ens1f1"}
func Dial(
	ctx context.Context,
	cfg lab.GatewayConfig,
	routeCheck RouteChecker,
) (*Client, error) {
	if routeCheck == nil {
		slog.Error("gateway route checker is nil", "err", ErrInvalidConfig)

		return nil, fmt.Errorf("%w: route checker is required", ErrInvalidConfig)
	}

	if err := routeCheck(cfg.GRPCAddress, cfg.ManagementInterface); err != nil {
		slog.Error(
			"gateway management route check failed",
			"grpc_address",
			cfg.GRPCAddress,
			"management_interface",
			cfg.ManagementInterface,
			"err",
			err,
		)

		return nil, fmt.Errorf("verify management route: %w", err)
	}

	conn, err := grpc.NewClient(
		cfg.GRPCAddress,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		slog.Error("dial gateway gRPC failed", "addr", cfg.GRPCAddress, "err", err)

		return nil, fmt.Errorf("dial gateway %s: %w", cfg.GRPCAddress, err)
	}

	client := newClient(mwanv1.NewMwanDaemonClient(conn))
	client.conn = conn

	if err := client.VerifyLoadedHash(ctx, cfg.NetworkConfigSHA256); err != nil {
		_ = conn.Close()

		return nil, err
	}

	return client, nil
}

// Close closes the underlying gRPC connection when
// owned by Client.
//
// Callstack: harness > [gateway]
//
// Called by:
//
//	deferred cleanup in Runner
//
// What it does:
//  1. Closes the gRPC ClientConn if non-nil.
//
// Example:
//
//	Closing a Dialed client releases its TCP socket.
func (client *Client) Close() error {
	if client == nil || client.conn == nil {
		return nil
	}

	if err := client.conn.Close(); err != nil {
		slog.Error("close gateway gRPC connection failed", "err", err)

		return fmt.Errorf("close gateway connection: %w", err)
	}

	return nil
}

// VerifyLoadedHash queries GetConfigState and confirms
// loaded_network_hash equals wantHash.
//
// Callstack: harness > [gateway]
//
// Called by:
//
//	Dial (client.go)
//	T.WaitGatewayHealthy (harness/harness.go)
//
// What it does:
//  1. Calls MwanDaemon.GetConfigState over gRPC.
//  2. Compares loaded_network_hash case-insensitively
//     against wantHash and fails on mismatch.
//
// Example:
//
//	If mwan-daemon loaded a stale network.json,
//	VerifyLoadedHash returns ErrConfigHashMismatch.
func (client *Client) VerifyLoadedHash(ctx context.Context, wantHash string) error {
	resp, err := client.rpc.GetConfigState(ctx, &mwanv1.GetConfigStateRequest{})
	if err != nil {
		slog.Error("GetConfigState RPC failed", "err", err)

		return fmt.Errorf("get config state: %w", err)
	}

	got := strings.ToLower(strings.TrimSpace(resp.GetLoadedNetworkHash()))
	want := strings.ToLower(strings.TrimSpace(wantHash))
	if got == "" || got != want {
		slog.Error(
			"gateway loaded network hash mismatch",
			"got",
			got,
			"want",
			want,
			"err",
			ErrConfigHashMismatch,
		)

		return fmt.Errorf("%w: got %q want %q", ErrConfigHashMismatch, got, want)
	}

	return nil
}

// GetOVSRules reads the installed OpenFlow rules and
// counters from mwan-daemon.
//
// Callstack: harness > [gateway]
//
// What it does:
//  1. Invokes MwanDaemon.GetOVSRules over gRPC.
//
// Example response:
//
//	{"configured": true, "bridge": "br-wan"}
func (client *Client) GetOVSRules(ctx context.Context) (*mwanv1.GetOVSRulesResponse, error) {
	resp, err := client.rpc.GetOVSRules(ctx, &mwanv1.GetOVSRulesRequest{})
	if err != nil {
		slog.Error("GetOVSRules RPC failed", "err", err)

		return nil, fmt.Errorf("get ovs rules: %w", err)
	}

	return resp, nil
}

// GetHealth reads WAN reachability and BGP summary
// state from mwan-daemon.
//
// Callstack: harness > [gateway]
//
// What it does:
//  1. Invokes MwanDaemon.GetHealth over gRPC.
//
// Example response:
//
//	{"ipv4_ok": true, "ipv6_ok": true}
func (client *Client) GetHealth(ctx context.Context) (*mwanv1.GetHealthResponse, error) {
	resp, err := client.rpc.GetHealth(ctx, &mwanv1.GetHealthRequest{})
	if err != nil {
		slog.Error("GetHealth RPC failed", "err", err)

		return nil, fmt.Errorf("get health: %w", err)
	}

	return resp, nil
}

// BeginRestartWindow marks an explicit gateway restart
// window during which one metrics gap is allowed.
//
// Callstack: harness > [gateway]
//
// Called by:
//
//	T.BeginRestartWindow (harness/harness.go)
//
// What it does:
//  1. Sets restartWindow true under lock.
//
// Example:
//
//	Called right before restarting mwan-daemon so
//	the expected gRPC gap does not fail the run.
func (client *Client) BeginRestartWindow() {
	client.mu.Lock()
	defer client.mu.Unlock()

	client.restartWindow = true
}

// EndRestartWindow closes the explicit restart window
// once mwan-daemon is healthy again.
//
// Callstack: harness > [gateway]
//
// Called by:
//
//	T.WaitGatewayHealthy (harness/harness.go)
//
// What it does:
//  1. Clears restartWindow under lock.
//
// Example:
//
//	Any metrics gap observed after EndRestartWindow
//	fails with ErrUnexpectedCounterGap.
func (client *Client) EndRestartWindow() {
	client.mu.Lock()
	defer client.mu.Unlock()

	client.restartWindow = false
}

// ReadCardMetrics queries GetCardMetrics and enforces
// sample_sequence continuity outside restart windows.
//
// Callstack: harness > [gateway]
//
// Called by:
//
//	WaitFreshCardMetrics (client.go)
//	defaultDetectCapabilities (harness/executor.go)
//
// What it does:
//  1. Queries MwanDaemon.GetCardMetrics over gRPC.
//  2. Treats RPC errors or unavailable metrics as
//     ErrUnexpectedCounterGap unless restartWindow is
//     active.
//  3. Rejects sample_sequence jumps greater than 1 or
//     resets outside an explicit restart window.
//
// Example:
//
//	If sample_sequence jumps from 10 to 13 outside a
//	restart window, ReadCardMetrics returns
//	ErrUnexpectedCounterGap.
func (client *Client) ReadCardMetrics(
	ctx context.Context,
) (*mwanv1.GetCardMetricsResponse, error) {
	resp, err := client.rpc.GetCardMetrics(ctx, &mwanv1.GetCardMetricsRequest{})
	if err != nil {
		client.mu.Lock()
		inRestart := client.restartWindow
		if inRestart {
			client.allowedGapSeen = true
		}

		client.mu.Unlock()

		if inRestart {
			return nil, fmt.Errorf("gateway metrics unavailable during restart: %w", err)
		}

		slog.Error("GetCardMetrics RPC failed outside restart", "err", err)

		return nil, fmt.Errorf("%w: %w", ErrUnexpectedCounterGap, err)
	}

	if !resp.GetConfigured() || !resp.GetAvailable() {
		slog.Error(
			"gateway card metrics unavailable",
			"configured",
			resp.GetConfigured(),
			"available",
			resp.GetAvailable(),
			"err",
			ErrMetricsNotConfigured,
		)

		return nil, ErrMetricsNotConfigured
	}

	seq := resp.GetSampleSequence()
	client.mu.Lock()
	defer client.mu.Unlock()

	if client.hasSample {
		isGap := seq > client.lastSequence+1 || seq < client.lastSequence
		if isGap && !client.restartWindow && !client.allowedGapSeen {
			slog.Error(
				"gateway card metrics sequence gap",
				"previous",
				client.lastSequence,
				"current",
				seq,
				"err",
				ErrUnexpectedCounterGap,
			)

			return nil, fmt.Errorf(
				"%w: sample_sequence jumped from %d to %d",
				ErrUnexpectedCounterGap,
				client.lastSequence,
				seq,
			)
		}

		if client.allowedGapSeen && !client.restartWindow {
			client.allowedGapSeen = false
		}
	}

	client.hasSample = true
	client.lastSequence = seq

	return resp, nil
}

// WaitFreshCardMetrics waits until sample_sequence in
// GetCardMetrics rises requiredIncreases times before
// ctx expires.
//
// Callstack: harness > preflight > [gateway]
//
// What it does:
//  1. Reads an initial sample to establish baseline.
//  2. Polls on ticker until sample_sequence strictly
//     increases requiredIncreases times.
//  3. Returns ctx.Err() if the deadline expires first.
//
// Example sequence progression for requiredIncreases 2:
//
//	{"sample_sequence": 10} -> {"sample_sequence": 11} -> {"sample_sequence": 12}
func (client *Client) WaitFreshCardMetrics(
	ctx context.Context,
	requiredIncreases int,
) (*mwanv1.GetCardMetricsResponse, error) {
	if requiredIncreases <= 0 {
		slog.Error("invalid requiredIncreases", "value", requiredIncreases, "err", ErrInvalidConfig)

		return nil, fmt.Errorf("%w: requiredIncreases must be positive", ErrInvalidConfig)
	}

	first, err := client.ReadCardMetrics(ctx)
	if err != nil {
		return nil, err
	}

	lastSeq := first.GetSampleSequence()
	increases := 0
	ticker := time.NewTicker(client.pollInterval)
	defer ticker.Stop()

	for increases < requiredIncreases {
		select {
		case <-ctx.Done():
			slog.Error("timed out waiting for fresh card metrics", "err", ctx.Err())

			return nil, fmt.Errorf("wait for fresh card metrics: %w", ctx.Err())
		case <-ticker.C:
			sample, sampleErr := client.ReadCardMetrics(ctx)
			if sampleErr != nil {
				return nil, sampleErr
			}

			if sample.GetSampleSequence() > lastSeq {
				lastSeq = sample.GetSampleSequence()
				increases++
				first = sample
			}
		}
	}

	return first, nil
}
