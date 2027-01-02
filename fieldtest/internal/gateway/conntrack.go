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
	"time"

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
	deadline, ok := ctx.Deadline()
	if !ok {
		return runner.ConntrackSession{}, errInvalidObservation
	}

	// Cleanup still needs a live connection after a canceled load.
	lifetime := time.Until(deadline) + sshSessionTimeout
	shell, closeShell, err := c.openShellFor(context.WithoutCancel(ctx), lifetime)
	if err != nil {
		return runner.ConntrackSession{}, err
	}

	return runner.ConntrackSession{
		VSwitchdPID: shell.vswitchdPID,
		Dump:        shell.dumpConntrack,
		Counts:      shell.conntrackCounts,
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

// Reading totals avoids dumping every connection
// while the test varies the number of destinations.
func (s *remoteShell) conntrackCounts() (runner.CTCounts, error) {
	active, err := s.run(nil, "sudo", "ovs-appctl", "dpctl/ct-get-nconns")
	if err != nil {
		return runner.CTCounts{}, err
	}

	stats, err := s.run(nil, "sudo", "ovs-appctl", "dpctl/offload-stats-show")
	if err != nil {
		return runner.CTCounts{}, err
	}

	return parseConntrackCounts(string(active), string(stats))
}

func parseConntrackCounts(active, stats string) (runner.CTCounts, error) {
	var counts runner.CTCounts

	total, err := parseCTCount(active)
	if err != nil {
		return runner.CTCounts{}, err
	}

	counts.Active = total

	// Queue rows repeat these counters. Only the
	// Total rows cover all processing threads.
	wanted := map[string]*int{
		"Total CT bi-dir Connections": &counts.Both,
		"Total Enqueued offloads":     &counts.Pending,
	}

	for line := range strings.Lines(stats) {
		label, raw, hasColon := strings.Cut(line, ":")
		key := strings.Join(strings.Fields(label), " ")

		field, ok := wanted[key]
		if !ok {
			continue
		}

		if !hasColon || field == nil {
			slog.Error(
				"Malformed or duplicate switch total",
				"counter",
				key,
				"err",
				errInvalidObservation,
			)

			return runner.CTCounts{}, fmt.Errorf(
				"%w: malformed or duplicate %s",
				errInvalidObservation,
				key,
			)
		}

		value, err := parseCTCount(raw)
		if err != nil {
			return runner.CTCounts{}, err
		}

		*field = value
		wanted[key] = nil
	}

	for key, field := range wanted {
		if field != nil {
			slog.Error("Missing switch total", "counter", key, "err", errInvalidObservation)

			return runner.CTCounts{}, fmt.Errorf("%w: missing %s", errInvalidObservation, key)
		}
	}

	return counts, nil
}

func parseCTCount(raw string) (int, error) {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value < 0 {
		slog.Error("Invalid switch counter", "value", raw, "err", err)

		if err != nil {
			return 0, fmt.Errorf("%w: invalid counter %q: %w", errInvalidObservation, raw, err)
		}

		return 0, fmt.Errorf("%w: negative counter %q", errInvalidObservation, raw)
	}

	return value, nil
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
