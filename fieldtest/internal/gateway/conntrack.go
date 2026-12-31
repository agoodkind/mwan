package gateway

// OVS includes per-direction offload flags in verbose connection dumps.
// For example, a tracked UDP reply in hardware has reply_offloaded:yes.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

var errInvalidObservation = errors.New("OVS returned an invalid value")

// OpenConntrackSession reuses one SSH connection for observations and cleanup.
//
// The caller closes the session after checking the switch process and releasing
// the test connections.
//
// Example:
//
//	A test reads the switch process ID before and after it removes UDP connections.
func (c *Client) OpenConntrackSession(ctx context.Context) (runner.ConntrackSession, error) {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return runner.ConntrackSession{}, err
	}

	return runner.ConntrackSession{
		VSwitchdPID: shell.vswitchdPID,
		Dump:        shell.dumpConntrack,
		ReleaseUDP:  shell.releaseUDP,
		Close:       closeShell,
	}, nil
}

func (s *remoteShell) vswitchdPID() (int, error) {
	raw, err := s.run(nil, "sudo", "cat", "/run/openvswitch/ovs-vswitchd.pid")
	if err != nil {
		return 0, err
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		slog.Error(
			"Invalid ovs-vswitchd process ID",
			"value",
			string(raw),
			"err",
			errInvalidObservation,
		)

		return 0, fmt.Errorf("%w for ovs-vswitchd PID: %q", errInvalidObservation, raw)
	}

	return pid, nil
}

func (s *remoteShell) dumpConntrack() (string, error) {
	raw, err := s.run(nil, "sudo", "ovs-appctl", "dpctl/dump-conntrack", "-m")

	return string(raw), err
}

func (s *remoteShell) releaseUDP(zone uint16, source netip.AddrPort, destinationPort uint16) error {
	if !source.IsValid() || source.Addr().IsUnspecified() || source.Addr().Zone() != "" ||
		source.Port() == 0 || destinationPort == 0 {
		slog.Error(
			"Invalid UDP connection filter",
			"source",
			source,
			"port",
			destinationPort,
			"err",
			errInvalidObservation,
		)

		return fmt.Errorf(
			"%w for UDP source %s or destination port %d",
			errInvalidObservation,
			source,
			destinationPort,
		)
	}

	field := "ct_nw_src"
	if source.Addr().Is6() {
		field = "ct_ipv6_src"
	}

	match := fmt.Sprintf(
		"%s=%s,ct_nw_proto=17,ct_tp_src=%d,ct_tp_dst=%d",
		field,
		source.Addr(),
		source.Port(),
		destinationPort,
	)
	_, err := s.run(
		nil,
		"sudo",
		"ovs-appctl",
		"dpctl/flush-conntrack",
		fmt.Sprintf("zone=%d", zone),
		match,
	)

	return err
}
