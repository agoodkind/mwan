package ovs

// After a failed WAN health check, the OVS module reads tunnel neighbor state
// from the running ovs-vswitchd process over its Unix JSON-RPC control socket.
// Comparing the current snapshot with the previous snapshot tells the worker
// whether OVS learned a tunnel far-end hardware address again since the last
// check, avoiding unnecessary table-0 refreshes while an ISP stays down.
//
// Example:
//
//	ovs-vswitchd reports vxlan0 targeting 192.0.2.1 with MAC 02:00:00:00:00:99
//	after an earlier check saw 192.0.2.1 absent -> shouldRefreshTable0 returns true

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"goodkind.io/mwan/daemon/internal/ovsconfig"
)

const (
	ovsPIDFileName        = "ovs-vswitchd.pid"
	ovsTunnelFlowToken    = "flow"
	ovsNeighborStaleToken = "STALE"
	ovsRouteNotFoundToken = "Not found"
	ovsMinNeighborFields  = 3
	ovsRouteFieldCount    = 2
	ovsIPv4HostPrefix     = "/32"
	ovsIPv6HostPrefix     = "/128"
)

var (
	errTunnelControlPID   = errors.New("invalid ovs-vswitchd PID")
	errTunnelControlReply = errors.New("invalid ovs-vswitchd JSON-RPC reply")
	errTunnelControlRPC   = errors.New("ovs-vswitchd JSON-RPC error")
)

type tunnelEndpointState struct {
	known bool
	mac   string
}

type neighborKey struct {
	bridge string
	ip     netip.Addr
}

type tunnelNeighborSnapshot struct {
	initialized    bool
	hasTunnels     bool
	endpoints      map[string]tunnelEndpointState
	otherEntries   map[neighborKey]string
	revReconfigure uint64
}

func (s tunnelNeighborSnapshot) anyKnown() bool {
	for _, endpoint := range s.endpoints {
		if endpoint.known {
			return true
		}
	}

	return false
}

func shouldRefreshTable0(
	prev tunnelNeighborSnapshot,
	curr tunnelNeighborSnapshot,
	hadAllHealthy bool,
) bool {
	if !curr.hasTunnels {
		return false
	}

	if !prev.initialized {
		return !hadAllHealthy && curr.anyKnown()
	}

	if !curr.anyKnown() {
		return false
	}

	for name, endpoint := range curr.endpoints {
		if !endpoint.known {
			continue
		}

		previous := prev.endpoints[name]
		if !previous.known || previous.mac != endpoint.mac {
			return true
		}
	}

	if curr.revReconfigure > prev.revReconfigure {
		delta := curr.revReconfigure - prev.revReconfigure
		if delta > unrelatedNeighborChanges(prev, curr) {
			return true
		}
	}

	return false
}

func unrelatedNeighborChanges(prev, curr tunnelNeighborSnapshot) uint64 {
	var changes uint64

	for key, prevMAC := range prev.otherEntries {
		currMAC, ok := curr.otherEntries[key]
		if !ok || currMAC != prevMAC {
			changes++
		}
	}

	for key := range curr.otherEntries {
		if _, ok := prev.otherEntries[key]; !ok {
			changes++
		}
	}

	return changes
}

type listedTunnel struct {
	name string
	src  string
	dst  string
}

type tunnelTarget struct {
	found  bool
	ip     netip.Addr
	device string
}

type ovsRPCRequest struct {
	ID     int      `json:"id"`
	Method string   `json:"method"`
	Params []string `json:"params"`
}

type ovsRPCReply struct {
	ID     int             `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

type ovsControlClient struct {
	conn   net.Conn
	enc    *json.Encoder
	dec    *json.Decoder
	nextID int
}

func readOVSTunnelState(
	ctx context.Context,
	settings ovsconfig.Config,
) (tunnelNeighborSnapshot, error) {
	var empty tunnelNeighborSnapshot

	socketPath, err := ovsControlSocketPath(ctx, settings)
	if err != nil {
		return empty, err
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, tunnelStateTimeout(settings))
	defer cancel()

	client, err := dialOVSControl(timeoutCtx, socketPath)
	if err != nil {
		return empty, err
	}

	defer closeOVSControlConn(ctx, client.conn, "OVS control socket close failed")

	onCancel := func() {
		closeOVSControlConn(ctx, client.conn, "OVS control cancellation close failed")
	}
	stop := context.AfterFunc(timeoutCtx, onCancel)
	defer stop()

	return queryOVSTunnelState(timeoutCtx, client, settings)
}

func readOVSRevReconfigure(ctx context.Context, settings ovsconfig.Config) (uint64, error) {
	socketPath, err := ovsControlSocketPath(ctx, settings)
	if err != nil {
		return 0, err
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, tunnelStateTimeout(settings))
	defer cancel()

	client, err := dialOVSControl(timeoutCtx, socketPath)
	if err != nil {
		return 0, err
	}

	defer closeOVSControlConn(ctx, client.conn, "OVS control socket close failed")

	onCancel := func() {
		closeOVSControlConn(ctx, client.conn, "OVS control cancellation close failed")
	}
	stop := context.AfterFunc(timeoutCtx, onCancel)
	defer stop()

	return readRevReconfigureCounter(timeoutCtx, client)
}

func closeOVSControlConn(ctx context.Context, conn net.Conn, message string) {
	closeErr := conn.Close()
	if closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		slog.DebugContext(ctx, message, "err", closeErr)
	}
}

func queryOVSTunnelState(
	ctx context.Context,
	client *ovsControlClient,
	settings ovsconfig.Config,
) (tunnelNeighborSnapshot, error) {
	var empty tunnelNeighborSnapshot

	tunnelsOutput, rpcErr, err := client.call(ctx, "ofproto/list-tunnels", []string{})
	if err != nil {
		return empty, err
	}

	if rpcErr != "" {
		slog.ErrorContext(ctx, "ofproto/list-tunnels returned an error", "error", rpcErr)

		return empty, fmt.Errorf("%w: ofproto/list-tunnels: %s", errTunnelControlRPC, rpcErr)
	}

	configured := configuredPortSet(settings.Ports)
	tunnels := parseListTunnels(tunnelsOutput, configured)
	if len(tunnels) == 0 {
		return empty, nil
	}

	targets, err := resolveTunnelTargets(ctx, client, tunnels)
	if err != nil {
		return empty, err
	}

	neighborsOutput, rpcErr, err := client.call(ctx, "tnl/neigh/show", []string{})
	if err != nil {
		return empty, err
	}

	if rpcErr != "" {
		slog.ErrorContext(ctx, "tnl/neigh/show returned an error", "error", rpcErr)

		return empty, fmt.Errorf("%w: tnl/neigh/show: %s", errTunnelControlRPC, rpcErr)
	}

	revCount, err := readRevReconfigureCounter(ctx, client)
	if err != nil {
		return empty, err
	}

	neighbors := parseTunnelNeighbors(neighborsOutput)

	return buildTunnelSnapshot(tunnels, targets, neighbors, settings.Bridge, revCount), nil
}

func resolveTunnelTargets(
	ctx context.Context,
	client *ovsControlClient,
	tunnels []listedTunnel,
) (map[string]tunnelTarget, error) {
	targets := make(map[string]tunnelTarget, len(tunnels))

	for _, tunnel := range tunnels {
		if tunnel.dst == ovsTunnelFlowToken {
			continue
		}

		target, err := lookupTunnelTarget(ctx, client, tunnel)
		if err != nil {
			return nil, err
		}

		targets[tunnel.name] = target
	}

	return targets, nil
}

func readRevReconfigureCounter(ctx context.Context, client *ovsControlClient) (uint64, error) {
	revOutput, rpcErr, err := client.call(ctx, "coverage/read-counter", []string{"rev_reconfigure"})
	if err != nil {
		return 0, err
	}

	if rpcErr != "" {
		slog.ErrorContext(ctx, "coverage/read-counter returned an error", "error", rpcErr)

		return 0, fmt.Errorf("%w: coverage/read-counter: %s", errTunnelControlRPC, rpcErr)
	}

	revCount, err := strconv.ParseUint(strings.TrimSpace(revOutput), 10, 64)
	if err != nil {
		slog.ErrorContext(ctx, "parse rev_reconfigure failed", "output", revOutput, "err", err)

		return 0, fmt.Errorf("parse rev_reconfigure counter: %w", err)
	}

	return revCount, nil
}

// ControlSocketPath resolves the ovs-vswitchd appctl Unix socket path during
// OVS tunnel-state inspection and runtime tests.
//
// It reads ovs-vswitchd.pid beside the configured OpenFlow socket (or OVSDB
// socket when OpenFlow.Socket is empty), verifies the PID is a positive
// integer, and returns the matching .ctl socket path. It returns an error if
// the PID file is unreadable or does not contain a valid positive PID.
//
// For example, when ovs-vswitchd runs with PID 412 under /run/openvswitch:
//
//   - Reads /run/openvswitch/ovs-vswitchd.pid containing "412".
//   - Returns /run/openvswitch/ovs-vswitchd.412.ctl for appctl commands.
func ControlSocketPath(ctx context.Context, settings ovsconfig.Config) (string, error) {
	return ovsControlSocketPath(ctx, settings)
}

func ovsControlSocketPath(ctx context.Context, settings ovsconfig.Config) (string, error) {
	socketSpec := settings.Socket
	if settings.OpenFlow != nil && settings.OpenFlow.Socket != "" {
		socketSpec = settings.OpenFlow.Socket
	}

	dir := filepath.Dir(strings.TrimPrefix(socketSpec, "unix:"))
	pidPath := filepath.Join(dir, ovsPIDFileName)

	rawPID, err := os.ReadFile(pidPath)
	if err != nil {
		slog.ErrorContext(ctx, "OVS PID file read failed", "path", pidPath, "err", err)

		return "", fmt.Errorf("read %s: %w", pidPath, err)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || pid <= 0 {
		slog.ErrorContext(ctx, "invalid OVS PID", "path", pidPath, "err", errTunnelControlPID)

		return "", fmt.Errorf("%w in %s", errTunnelControlPID, pidPath)
	}

	return filepath.Join(dir, fmt.Sprintf("ovs-vswitchd.%d.ctl", pid)), nil
}

func tunnelStateTimeout(settings ovsconfig.Config) time.Duration {
	millis := settings.TimeoutMillis
	if settings.OpenFlow != nil && settings.OpenFlow.UpdateTimeoutMillis > 0 {
		millis = settings.OpenFlow.UpdateTimeoutMillis
	}

	if millis == 0 {
		millis = ovsconfig.DefaultUpdateTimeoutMillis
	}

	return time.Duration(millis) * time.Millisecond
}

func dialOVSControl(ctx context.Context, socketPath string) (*ovsControlClient, error) {
	var dialer net.Dialer

	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		slog.ErrorContext(ctx, "OVS control socket dial failed", "socket", socketPath, "err", err)

		return nil, fmt.Errorf("dial OVS control socket %s: %w", socketPath, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			closeOVSControlConn(ctx, conn, "OVS control socket close after deadline failure")
			slog.ErrorContext(ctx, "OVS control socket deadline failed", "err", err)

			return nil, fmt.Errorf("set OVS control socket deadline: %w", err)
		}
	}

	return &ovsControlClient{
		conn:   conn,
		enc:    json.NewEncoder(conn),
		dec:    json.NewDecoder(conn),
		nextID: 1,
	}, nil
}

func (c *ovsControlClient) call(
	ctx context.Context,
	method string,
	params []string,
) (string, string, error) {
	req := ovsRPCRequest{
		ID:     c.nextID,
		Method: method,
		Params: params,
	}
	c.nextID++

	if err := c.enc.Encode(req); err != nil {
		slog.ErrorContext(ctx, "OVS control JSON-RPC encode failed", "method", method, "err", err)

		return "", "", fmt.Errorf("encode OVS control request %s: %w", method, err)
	}

	var reply ovsRPCReply
	if err := c.dec.Decode(&reply); err != nil {
		slog.ErrorContext(ctx, "OVS control JSON-RPC decode failed", "method", method, "err", err)

		return "", "", fmt.Errorf("decode OVS control reply %s: %w", method, err)
	}

	if len(reply.Error) > 0 && string(reply.Error) != "null" {
		return "", decodeJSONStringOrRaw(reply.Error), nil
	}

	if len(reply.Result) == 0 || string(reply.Result) == "null" {
		return "", "", nil
	}

	var result string
	if err := json.Unmarshal(reply.Result, &result); err != nil {
		slog.ErrorContext(ctx, "OVS control reply invalid", "method", method, "err", err)

		return "", "", fmt.Errorf("%w for %s: %w", errTunnelControlReply, method, err)
	}

	return result, "", nil
}

func decodeJSONStringOrRaw(raw json.RawMessage) string {
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return text
	}

	return string(raw)
}

func configuredPortSet(ports []ovsconfig.Port) map[string]struct{} {
	set := make(map[string]struct{}, len(ports))
	for _, port := range ports {
		set[port.Name] = struct{}{}
	}

	return set
}

func parseListTunnels(output string, configured map[string]struct{}) []listedTunnel {
	var tunnels []listedTunnel

	for line := range strings.SplitSeq(output, "\n") {
		tunnel, ok := parseListTunnelLine(line, configured)
		if !ok {
			continue
		}

		tunnels = append(tunnels, tunnel)
	}

	return tunnels
}

func parseListTunnelLine(line string, configured map[string]struct{}) (listedTunnel, bool) {
	var empty listedTunnel

	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "port ") {
		return empty, false
	}

	_, afterColon, found := strings.Cut(trimmed, ": ")
	if !found {
		return empty, false
	}

	name, rest, found := strings.Cut(afterColon, " (")
	if !found {
		return empty, false
	}

	if _, exists := configured[name]; !exists {
		return empty, false
	}

	inside := strings.TrimSuffix(rest, ")")
	_, afterType, found := strings.Cut(inside, ": ")
	if !found {
		return empty, false
	}

	matchExpr, _, _ := strings.Cut(afterType, ",")
	src, dst, found := strings.Cut(strings.TrimSpace(matchExpr), "->")
	if !found {
		return empty, false
	}

	return listedTunnel{
		name: name,
		src:  strings.TrimSpace(src),
		dst:  strings.TrimSpace(dst),
	}, true
}

func parseTunnelDestAddr(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}

	return addr.Unmap(), true
}

func lookupTunnelTarget(
	ctx context.Context,
	client *ovsControlClient,
	tunnel listedTunnel,
) (tunnelTarget, error) {
	var empty tunnelTarget

	dstAddr, valid := parseTunnelDestAddr(tunnel.dst)
	if !valid {
		return empty, nil
	}

	prefix := ovsIPv6HostPrefix
	if dstAddr.Is4() {
		prefix = ovsIPv4HostPrefix
	}

	params := []string{dstAddr.String() + prefix}
	if tunnel.src != ovsTunnelFlowToken {
		if srcAddr, srcErr := netip.ParseAddr(tunnel.src); srcErr == nil {
			srcAddr = srcAddr.Unmap()
			if !srcAddr.IsUnspecified() {
				params = append(params, "src="+srcAddr.String())
			}
		}
	}

	output, rpcErr, err := client.call(ctx, "ovs/route/lookup", params)
	if err != nil {
		return empty, err
	}

	if rpcErr != "" {
		if strings.Contains(rpcErr, ovsRouteNotFoundToken) {
			return empty, nil
		}

		slog.ErrorContext(ctx, "ovs/route/lookup failed", "port", tunnel.name, "error", rpcErr)
		lookupErr := fmt.Errorf("%w: route lookup %s: %s", errTunnelControlRPC, tunnel.name, rpcErr)

		return empty, lookupErr
	}

	return parseRouteLookup(output, dstAddr), nil
}

type routeLookupField string

const (
	routeLookupGateway routeLookupField = "gateway"
	routeLookupDev     routeLookupField = "dev"
)

func parseRouteLookup(output string, fallback netip.Addr) tunnelTarget {
	target := tunnelTarget{
		found:  true,
		ip:     fallback.Unmap(),
		device: "",
	}

	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < ovsRouteFieldCount {
			continue
		}

		switch routeLookupField(fields[0]) {
		case routeLookupGateway:
			if gw, err := netip.ParseAddr(fields[1]); err == nil && !gw.IsUnspecified() {
				target.ip = gw.Unmap()
			}
		case routeLookupDev:
			target.device = fields[1]
		}
	}

	return target
}

func parseTunnelNeighbors(output string) map[neighborKey]string {
	entries := make(map[neighborKey]string)

	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < ovsMinNeighborFields {
			continue
		}

		addr, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}

		if hasStaleNeighborFlag(fields[ovsMinNeighborFields:]) {
			continue
		}

		key := neighborKey{
			bridge: fields[2],
			ip:     addr.Unmap(),
		}
		entries[key] = strings.ToLower(fields[1])
	}

	return entries
}

func hasStaleNeighborFlag(flags []string) bool {
	for _, flag := range flags {
		if strings.EqualFold(flag, ovsNeighborStaleToken) {
			return true
		}
	}

	return false
}

func buildTunnelSnapshot(
	tunnels []listedTunnel,
	targets map[string]tunnelTarget,
	neighbors map[neighborKey]string,
	bridge string,
	revReconfigure uint64,
) tunnelNeighborSnapshot {
	endpoints := make(map[string]tunnelEndpointState, len(tunnels))
	matchedKeys := make(map[neighborKey]struct{})

	for _, tunnel := range tunnels {
		if tunnel.dst == ovsTunnelFlowToken {
			matchFlowTunnelNeighbors(tunnel.name, bridge, neighbors, endpoints, matchedKeys)

			continue
		}

		target := targets[tunnel.name]
		if !target.found {
			endpoints[tunnel.name] = tunnelEndpointState{known: false, mac: ""}

			continue
		}

		key, mac, ok := findNeighborForTarget(target, bridge, neighbors)
		if !ok {
			endpoints[tunnel.name] = tunnelEndpointState{known: false, mac: ""}

			continue
		}

		matchedKeys[key] = struct{}{}
		endpoints[tunnel.name] = tunnelEndpointState{known: true, mac: mac}
	}

	otherEntries := make(map[neighborKey]string)

	for key, mac := range neighbors {
		if _, matched := matchedKeys[key]; !matched {
			otherEntries[key] = mac
		}
	}

	return tunnelNeighborSnapshot{
		initialized:    false,
		hasTunnels:     true,
		endpoints:      endpoints,
		otherEntries:   otherEntries,
		revReconfigure: revReconfigure,
	}
}

func matchFlowTunnelNeighbors(
	portName string,
	bridge string,
	neighbors map[neighborKey]string,
	endpoints map[string]tunnelEndpointState,
	matchedKeys map[neighborKey]struct{},
) {
	found := false

	for key, mac := range neighbors {
		if key.bridge != bridge {
			continue
		}

		found = true
		matchedKeys[key] = struct{}{}
		endpoints[portName+"/"+key.ip.String()] = tunnelEndpointState{known: true, mac: mac}
	}

	if !found {
		endpoints[portName] = tunnelEndpointState{known: false, mac: ""}
	}
}

func findNeighborForTarget(
	target tunnelTarget,
	bridge string,
	neighbors map[neighborKey]string,
) (neighborKey, string, bool) {
	if target.device != "" {
		key := neighborKey{bridge: target.device, ip: target.ip}
		if mac, ok := neighbors[key]; ok {
			return key, mac, true
		}
	}

	if bridge != "" && bridge != target.device {
		key := neighborKey{bridge: bridge, ip: target.ip}
		if mac, ok := neighbors[key]; ok {
			return key, mac, true
		}
	}

	for key, mac := range neighbors {
		if key.ip == target.ip {
			return key, mac, true
		}
	}

	var empty neighborKey

	return empty, "", false
}
