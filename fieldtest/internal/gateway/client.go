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
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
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
	daemonBinPath     = "/usr/local/bin/mwan-daemon"
	yangSchemaDir     = "/usr/local/share/wanconfig/yang"
	daemonUnit        = "mwan-daemon"
	ovsVSwitchdUnit   = "ovs-vswitchd.service"
	sshDialTimeout    = 30 * time.Second
	sshSessionTimeout = 2 * time.Minute
	healthTimeout     = 2 * time.Minute
	healthPollPeriod  = 500 * time.Millisecond
)

var (
	errMetricsUnavailable = errors.New("gateway card metrics unavailable")
	errBridgeNameEmpty    = errors.New("OVS bridge name is required")
)

// Client implements runner.Gateway over gRPC
// and native Go SSH.
type Client struct {
	conn         *grpc.ClientConn
	rpc          mwanv1.MwanDaemonClient
	ssh          SSHConfig
	logger       *slog.Logger
	pollPeriod   time.Duration
	mu           sync.Mutex
	expectedWANs []string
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
		conn:         conn,
		rpc:          mwanv1.NewMwanDaemonClient(conn),
		ssh:          sshCfg,
		logger:       logger,
		pollPeriod:   healthPollPeriod,
		mu:           sync.Mutex{},
		expectedWANs: nil,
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
//	restartDaemonAction (ovs/clean_restart.go)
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

	var lastWANs []*mwanv1.WANStatus

	for {
		healthy, wans := c.isHealthy(waitCtx)
		if healthy {
			return nil
		}

		if wans != nil {
			lastWANs = wans
		}

		select {
		case <-waitCtx.Done():
			c.logger.Error(
				"gateway did not become healthy",
				"wan_interfaces",
				formatWANSummary(lastWANs),
				"expected_wans",
				c.getExpectedWANs(),
				"err",
				waitCtx.Err(),
			)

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
	quiet := runner.IsQuietCardMetrics(ctx)

	resp, err := c.rpc.GetCardMetrics(ctx, &mwanv1.GetCardMetricsRequest{})
	if err != nil {
		if quiet {
			c.logger.Debug("GetCardMetrics RPC failed", "err", err)
		} else {
			c.logger.Error("GetCardMetrics RPC failed", "err", err)
		}

		return runner.CardMetricsSample{}, fmt.Errorf("GetCardMetrics: %w", err)
	}

	if quiet {
		return parseCardMetricsResponseWithQuiet(resp, c.logger, true)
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
	wans, err := extractWANInterfaces(config.NetworkJSON)
	if err != nil {
		c.logger.Error("extract WAN interfaces from network.json failed", "err", err)

		return nil, err
	}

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

	if err := shell.applyState(gatewayState{
		config:      config,
		running:     true,
		extraBridge: "",
	}); err != nil {
		return undo, err
	}

	c.setExpectedWANs(wans)

	return undo, nil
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
//	restartDaemonAction (ovs/clean_restart.go)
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

// CheckNetwork validates networkJSON against the
// installed YANG schema by running mwan-daemon
// check-network over non-interactive SSH on a
// temporary file and removing that file before
// returning.
//
// Exception: fieldtest uses SSH here because
// gRPC does not expose offline check-network
// validation.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	verifyIndirectRejectDHCPAction (ovs/indirect_reject_dhcp.go)
//
// What it does:
//  1. Writes networkJSON to a temporary file on
//     the gateway.
//  2. Runs mwan-daemon check-network against
//     the installed YANG schema directory and
//     removes the temporary file afterward.
//
// Example:
//
//	Passing an indirect group bucket with
//	${dhcpv4:isp} returns a non-nil error with
//	the rejection reason in its text.
func (c *Client) CheckNetwork(ctx context.Context, networkJSON []byte) (string, error) {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return "", err
	}
	defer closeShell()

	return shell.checkNetwork(networkJSON)
}

// ReloadDaemon optionally writes updated config
// files on the gateway and runs systemctl reload
// mwan-daemon over non-interactive SSH, verifying
// that the daemon MainPID does not change.
//
// Exception: fieldtest uses SSH here because
// gRPC does not expose config-file replacement
// or SIGHUP reload signaling.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newCTFlushNoOpAction (ovs/noop_ct_flush.go)
//
// What it does:
//  1. Parses WAN interfaces when config provides
//     replacement NetworkJSON bytes.
//  2. Writes any non-empty NetworkJSON or
//     ConfigTOML bytes and executes sudo
//     systemctl reload mwan-daemon on one SSH
//     session while checking MainPID stability.
//
// Example:
//
//	Passing a comment-only ConfigTOML update
//	sends SIGHUP to mwan-daemon and verifies the
//	same PID remains active after READY=1.
func (c *Client) ReloadDaemon(
	ctx context.Context,
	config *runner.GatewayConfig,
) error {
	var wans []string

	if config != nil && len(config.NetworkJSON) > 0 {
		var err error

		wans, err = extractWANInterfaces(config.NetworkJSON)
		if err != nil {
			c.logger.Error("extract WAN interfaces for reload failed", "err", err)

			return err
		}
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	if err := shell.reloadDaemon(config); err != nil {
		return err
	}

	if len(wans) > 0 {
		c.setExpectedWANs(wans)
	}

	return nil
}

// StopDaemon runs systemctl stop mwan-daemon
// over non-interactive SSH.
//
// Exception: fieldtest uses SSH here because
// gRPC cannot stop mwan-daemon.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	test actions that verify daemon shutdown
//
// What it does:
//  1. Runs sudo systemctl stop mwan-daemon over
//     a native Go SSH session.
//
// Example:
//
//	Returns nil once systemd stops mwan-daemon.
func (c *Client) StopDaemon(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	return shell.stopDaemon()
}

// KillDaemon sends SIGKILL to the main
// mwan-daemon process over non-interactive SSH.
//
// Exception: fieldtest uses SSH here because
// gRPC cannot terminate mwan-daemon abruptly.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newSigkillCrashAction (ovs/sigkill_crash.go)
//
// What it does:
//  1. Runs sudo systemctl kill -s SIGKILL
//     --kill-whom=main mwan-daemon over SSH.
//
// Example:
//
//	Returns nil once systemd delivers SIGKILL to
//	the mwan-daemon main PID.
func (c *Client) KillDaemon(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	return shell.killDaemon()
}

// FreezeDaemon sends SIGSTOP to the main
// mwan-daemon process over non-interactive SSH.
//
// Exception: fieldtest uses SSH here because
// gRPC cannot pause the mwan-daemon process.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	test actions that simulate a wedged daemon
//
// What it does:
//  1. Runs sudo systemctl kill -s SIGSTOP
//     --kill-whom=main mwan-daemon over SSH.
//
// Example:
//
//	Returns nil once systemd delivers SIGSTOP to
//	the mwan-daemon main PID.
func (c *Client) FreezeDaemon(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	return shell.freezeDaemon()
}

// ThawDaemon sends SIGCONT to the main
// mwan-daemon process over non-interactive SSH.
//
// Exception: fieldtest uses SSH here because a
// frozen mwan-daemon cannot serve gRPC.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	test actions that resume a frozen daemon
//
// What it does:
//  1. Runs sudo systemctl kill -s SIGCONT
//     --kill-whom=main mwan-daemon over SSH.
//
// Example:
//
//	Returns nil once systemd delivers SIGCONT to
//	the mwan-daemon main PID.
func (c *Client) ThawDaemon(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	return shell.thawDaemon()
}

// RestartOVS runs systemctl restart
// ovs-vswitchd.service over non-interactive SSH.
//
// Exception: fieldtest uses SSH here because
// gRPC cannot restart ovs-vswitchd.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newOVSVSwitchdRestartAction (ovs/vswitchd_restart.go)
//
// What it does:
//  1. Runs sudo systemctl restart
//     ovs-vswitchd.service over SSH.
//
// Example:
//
//	Returns nil when systemd finishes restarting
//	ovs-vswitchd.service.
func (c *Client) RestartOVS(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	return shell.restartOVS()
}

// BGPStatus reads daemon-wide BGP announcement
// and per-peer session state over gRPC.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	test actions that verify BGP peer sessions
//
// What it does:
//  1. Calls GetBGPStatus over gRPC.
//  2. Copies announcement flags and each peer's
//     address, AFI, state, and established flag.
//
// Example:
//
//	Returns BGPStatus with Announcing true and
//	AllEstablished true when all peers are up.
func (c *Client) BGPStatus(ctx context.Context) (runner.BGPStatus, error) {
	resp, err := c.rpc.GetBGPStatus(ctx, &mwanv1.GetBGPStatusRequest{})
	if err != nil {
		c.logger.Error("GetBGPStatus RPC failed", "err", err)

		return runner.BGPStatus{
			Announcing:     false,
			AllEstablished: false,
			Peers:          nil,
		}, fmt.Errorf("GetBGPStatus: %w", err)
	}

	protoPeers := resp.GetPeers()
	peers := make([]runner.BGPPeerStatus, 0, len(protoPeers))

	for _, peer := range protoPeers {
		peers = append(
			peers,
			runner.BGPPeerStatus{
				Address:      peer.GetAddress(),
				AFI:          peer.GetAfi(),
				SessionState: peer.GetSessionState(),
				Established:  peer.GetEstablished(),
			},
		)
	}

	return runner.BGPStatus{
		Announcing:     resp.GetAnnouncing(),
		AllEstablished: resp.GetAllEstablished(),
		Peers:          peers,
	}, nil
}

// ProviderStatuses reads per-WAN health and
// eligibility states from GetStatus over gRPC.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	waitProviderHealth (internal/tests/ovs/multi_isp_common.go)
//
// What it does:
//  1. Calls GetStatus over gRPC.
//  2. Copies each provider's name, interface,
//     link state, and IPv4/IPv6 health flags.
//
// Example:
//
//	Returns ProviderStatus entries for isp-a and
//	isp-b reporting IPv4Healthy and IPv6Healthy.
func (c *Client) ProviderStatuses(ctx context.Context) ([]runner.ProviderStatus, error) {
	resp, err := c.rpc.GetStatus(ctx, &mwanv1.GetStatusRequest{})
	if err != nil {
		c.logger.Error("GetStatus RPC failed", "err", err)

		return nil, fmt.Errorf("GetStatus: %w", err)
	}

	protoProviders := resp.GetProviders()
	statuses := make([]runner.ProviderStatus, 0, len(protoProviders))

	for _, provider := range protoProviders {
		statuses = append(
			statuses,
			runner.ProviderStatus{
				Name:          provider.GetName(),
				InterfaceName: provider.GetInterfaceName(),
				LinkUp:        provider.GetLinkUp(),
				IPv4Healthy:   provider.GetIpv4Healthy(),
				IPv6Healthy:   provider.GetIpv6Healthy(),
				IPv4Eligible:  provider.GetIpv4Eligible(),
				IPv6Eligible:  provider.GetIpv6Eligible(),
			},
		)
	}

	return statuses, nil
}

// DumpFlows returns the OpenFlow 1.5 flow table
// of bridge over non-interactive SSH.
//
// Exception: fieldtest uses SSH here because
// gRPC does not expose raw OpenFlow flow dumps.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	waitOpenFlowCondition (internal/tests/ovs/prefix_withdrawal.go)
//
// What it does:
//  1. Rejects an empty bridge name.
//  2. Runs sudo ovs-ofctl -O OpenFlow15
//     dump-flows <bridge> over SSH and returns
//     stdout.
//
// Example:
//
//	DumpFlows(ctx, "br-mwan") returns the active
//	OpenFlow rules installed on br-mwan.
func (c *Client) DumpFlows(ctx context.Context, bridge string) (string, error) {
	if strings.TrimSpace(bridge) == "" {
		c.logger.Error("dump flows bridge name empty", "err", errBridgeNameEmpty)

		return "", errBridgeNameEmpty
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return "", err
	}
	defer closeShell()

	output, err := shell.dumpFlows(bridge)
	if err != nil {
		return "", err
	}

	return string(output), nil
}

func (c *Client) setExpectedWANs(wans []string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.expectedWANs = slices.Clone(wans)
}

func (c *Client) getExpectedWANs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return slices.Clone(c.expectedWANs)
}

func (c *Client) isHealthy(ctx context.Context) (bool, []*mwanv1.WANStatus) {
	resp, err := c.rpc.GetForwardingStatus(ctx, &mwanv1.GetForwardingStatusRequest{})
	if err != nil {
		return false, nil
	}

	if resp.GetIpv4() != mwanv1.ForwardingState_FORWARDING_STATE_UP ||
		resp.GetIpv6() != mwanv1.ForwardingState_FORWARDING_STATE_UP {
		return false, nil
	}

	health, err := c.rpc.GetHealth(ctx, &mwanv1.GetHealthRequest{})
	if err != nil {
		return false, nil
	}

	wans := health.GetWanInterfaces()

	return expectedWANsHealthy(wans, c.getExpectedWANs()), wans
}

type networkInterfacesDoc struct {
	Interfaces struct {
		Interface []struct {
			Name string    `json:"name"`
			WAN  *struct{} `json:"goodkind-mwan-steering:wan"`
		} `json:"interface"`
	} `json:"ietf-interfaces:interfaces"`
}

func extractWANInterfaces(networkJSON []byte) ([]string, error) {
	var doc networkInterfacesDoc
	if err := json.Unmarshal(networkJSON, &doc); err != nil {
		slog.Error("parse network.json WAN interfaces failed", "err", err)

		return nil, fmt.Errorf("parse network.json WAN interfaces: %w", err)
	}

	var wans []string

	for _, iface := range doc.Interfaces.Interface {
		if iface.WAN != nil && iface.Name != "" {
			wans = append(wans, iface.Name)
		}
	}

	return wans, nil
}

func wanHealthy(wan *mwanv1.WANStatus) bool {
	return wan.GetLinkUp() && wan.GetIpv4Reachable() && wan.GetIpv6Reachable()
}

func expectedWANsHealthy(wans []*mwanv1.WANStatus, expected []string) bool {
	if len(expected) == 0 {
		return allWANsHealthy(wans)
	}

	statusByName := make(map[string]*mwanv1.WANStatus, len(wans))
	for _, wan := range wans {
		statusByName[wan.GetName()] = wan
	}

	for _, name := range expected {
		wan, ok := statusByName[name]
		if !ok || !wanHealthy(wan) {
			return false
		}
	}

	return true
}

func allWANsHealthy(wans []*mwanv1.WANStatus) bool {
	if len(wans) == 0 {
		return false
	}

	for _, wan := range wans {
		if !wanHealthy(wan) {
			return false
		}
	}

	return true
}

func formatWANSummary(wans []*mwanv1.WANStatus) string {
	if len(wans) == 0 {
		return "none"
	}

	parts := make([]string, 0, len(wans))
	for _, wan := range wans {
		parts = append(
			parts,
			fmt.Sprintf(
				"%s(link=%t,v4=%t,v6=%t)",
				wan.GetName(),
				wan.GetLinkUp(),
				wan.GetIpv4Reachable(),
				wan.GetIpv6Reachable(),
			),
		)
	}

	return strings.Join(parts, ", ")
}
