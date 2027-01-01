// Package ovsctl provides a bounded JSON-RPC Unix control socket client for
// ovs-vswitchd appctl commands with explicit deadlines and size limits.
//
// Example:
//
//	Input:  socket "/run/openvswitch/ovs-vswitchd.412.ctl", method "metrics/show", params ["-d"]
//	Output: raw text response string from ovs-vswitchd
package ovsctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

const (
	ovsPIDFileName             = "ovs-vswitchd.pid"
	maxOVSControlResponseBytes = 16 << 20
	ovsControlRequestID        = 1
)

var (
	// ErrDeadlineRequired indicates Call ran without a context deadline.
	ErrDeadlineRequired = errors.New("set a deadline for reading OVS control socket")
	// ErrInvalidPID indicates ovs-vswitchd.pid was missing or malformed.
	ErrInvalidPID = errors.New("invalid ovs-vswitchd PID")
	// ErrRejected indicates ovs-vswitchd returned a JSON-RPC error string.
	ErrRejected = errors.New("ovs-vswitchd rejected control socket command")
	// ErrInvalidResponse indicates the control socket reply could not be decoded.
	ErrInvalidResponse = errors.New("invalid ovs-vswitchd control socket response")
	// ErrResponseTooLarge indicates the reply exceeded maxOVSControlResponseBytes.
	ErrResponseTooLarge = errors.New("ovs-vswitchd control socket response exceeded limit")
)

// ResolveSocket locates ovs-vswitchd.<pid>.ctl beside the configured OVSDB or
// OpenFlow Unix socket.
//
// Example:
//
//	Input:  OVS config with socket "/run/openvswitch/db.sock" and PID 412
//	Output: "/run/openvswitch/ovs-vswitchd.412.ctl"
func ResolveSocket(ctx context.Context, settings *ovsconfig.Config) (string, error) {
	if settings == nil {
		return "", fmt.Errorf("%w: missing OVS config", ErrInvalidPID)
	}

	socketSpec := settings.Socket
	if settings.OpenFlow != nil && settings.OpenFlow.Socket != "" {
		socketSpec = settings.OpenFlow.Socket
	}

	if socketSpec == "" {
		return "", fmt.Errorf("%w: empty OVS socket path", ErrInvalidPID)
	}

	dir := filepath.Dir(strings.TrimPrefix(socketSpec, "unix:"))
	pidPath := filepath.Join(dir, ovsPIDFileName)

	rawPID, err := os.ReadFile(pidPath)
	if err != nil {
		slog.WarnContext(ctx, "ovsctl: read OVS PID file failed", "path", pidPath, "err", err)

		return "", fmt.Errorf("read %s: %w", pidPath, err)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || pid <= 0 {
		slog.WarnContext(ctx, "ovsctl: invalid OVS PID", "path", pidPath, "err", ErrInvalidPID)

		return "", fmt.Errorf("%w in %s", ErrInvalidPID, pidPath)
	}

	return filepath.Join(dir, fmt.Sprintf("ovs-vswitchd.%d.ctl", pid)), nil
}

// Call sends one JSON-RPC 1.0 appctl request over socket and returns the raw
// string result within the deadline set on ctx.
//
// Example:
//
//	Input:  ctx with 1s deadline, socket path, method "dpctl/ct-get-nconns", nil params
//	Output: "1200\n"
func Call(ctx context.Context, socket, method string, params []string) (string, error) {
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		return "", ErrDeadlineRequired
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		slog.WarnContext(
			ctx,
			"ovsctl: connect failed",
			"socket",
			socket,
			"method",
			method,
			"err",
			err,
		)

		return "", fmt.Errorf("connect OVS control socket %s: %w", socket, err)
	}

	defer func() { _ = conn.Close() }()

	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	if err := conn.SetDeadline(deadline); err != nil {
		slog.WarnContext(ctx, "ovsctl: set deadline failed", "err", err)

		return "", fmt.Errorf("set OVS control deadline: %w", err)
	}

	if params == nil {
		params = []string{}
	}

	request := struct {
		Method string   `json:"method"`
		Params []string `json:"params"`
		ID     int      `json:"id"`
	}{
		Method: method,
		Params: params,
		ID:     ovsControlRequestID,
	}

	if err := json.NewEncoder(conn).Encode(request); err != nil {
		slog.WarnContext(ctx, "ovsctl: send request failed", "method", method, "err", err)

		return "", fmt.Errorf("send OVS control %s: %w", method, err)
	}

	return readReply(ctx, conn, method)
}

func readReply(ctx context.Context, conn net.Conn, method string) (string, error) {
	limited := &io.LimitedReader{R: conn, N: maxOVSControlResponseBytes + 1}

	var response struct {
		Result *string `json:"result"`
		Error  *string `json:"error"`
		ID     int     `json:"id"`
	}

	if err := json.NewDecoder(limited).Decode(&response); err != nil {
		slog.WarnContext(ctx, "ovsctl: decode reply failed", "method", method, "err", err)
		if limited.N == 0 {
			return "", fmt.Errorf(
				"%w: %s exceeded %d bytes",
				ErrResponseTooLarge,
				method,
				maxOVSControlResponseBytes,
			)
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("read OVS control %s: %w", method, ctxErr)
		}

		return "", fmt.Errorf("%w: decode %s response: %w", ErrInvalidResponse, method, err)
	}

	if limited.N == 0 {
		return "", fmt.Errorf(
			"%w: %s exceeded %d bytes",
			ErrResponseTooLarge,
			method,
			maxOVSControlResponseBytes,
		)
	}

	if response.ID != ovsControlRequestID {
		return "", fmt.Errorf(
			"%w: mismatched id %d for %s",
			ErrInvalidResponse,
			response.ID,
			method,
		)
	}

	if response.Error != nil {
		return "", fmt.Errorf("%w: %s: %s", ErrRejected, method, *response.Error)
	}

	if response.Result == nil {
		return "", fmt.Errorf("%w: missing result for %s", ErrInvalidResponse, method)
	}

	return *response.Result, nil
}
