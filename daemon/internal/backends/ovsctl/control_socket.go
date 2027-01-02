package ovsctl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"goodkind.io/mwan/core/ovsconfig"
)

const (
	defaultTunnelControlExpiry = 5 * time.Second
)

// ErrTunnelControlPID is returned when the ovs-vswitchd PID file does not
// contain a positive integer PID.
var ErrTunnelControlPID = errors.New("invalid ovs-vswitchd PID")

var errTunnelControlPID = ErrTunnelControlPID

// PIDFileName is the filename of the ovs-vswitchd PID file.
const PIDFileName = ovsPIDFileName

// ControlSocketPath resolves the active ovs-vswitchd Unix control socket path
// from the PID file beside the configured OpenFlow socket.
//
// What it does:
//  1. Reads the ovs-vswitchd PID file next to the
//     configured OpenFlow socket.
//  2. Formats the matching ovs-vswitchd.<pid>.ctl path.
//
// Example:
//
//	PID 1234 -> /run/openvswitch/ovs-vswitchd.1234.ctl
func ControlSocketPath(ctx context.Context, settings ovsconfig.Config) (string, error) {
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

// ReadOVSTunnelNeighbors reads learned tunnel neighbors from the active
// ovs-vswitchd control socket using settings' timeout.
//
// What it does:
//  1. Resolves the active ovs-vswitchd control socket.
//  2. Queries tunnel neighbor entries and parses each
//     destination IP to MAC mapping.
//
// Example:
//
//	tunnel peer 192.0.2.1 -> {192.0.2.1: mac}
func ReadOVSTunnelNeighbors(
	ctx context.Context,
	settings ovsconfig.Config,
) (map[netip.Addr]string, error) {
	ctlPath, err := ControlSocketPath(ctx, settings)
	if err != nil {
		return nil, err
	}

	timeout := defaultTunnelControlExpiry
	if settings.TimeoutMillis > 0 {
		timeout = time.Duration(settings.TimeoutMillis) * time.Millisecond
	}

	readCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	entries, err := ReadTunnelNeighbors(readCtx, ctlPath)
	if err != nil {
		slog.WarnContext(ctx, "OVS tunnel neighbor read failed", "socket", ctlPath, "err", err)

		return nil, fmt.Errorf("read OVS tunnel neighbors: %w", err)
	}

	return entries, nil
}
