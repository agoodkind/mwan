package gateway

// Linux can disable an uplink while OpenFlow still
// reports it as live. Reading both states over one
// management connection distinguishes the stale
// port from a failed Linux command. For example,
// disabling p0 should move probes to p1.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	physicalLinkTimeout = 5 * time.Second
	physicalLinkPoll    = 200 * time.Millisecond
	pingDeadline        = "5"
	pingSpacing         = "0.02"
)

var (
	errPhysicalLink = errors.New(
		"the Linux port does not match the requested administrative state",
	)
	errPhysicalState = errors.New("OpenFlow did not report a recognized port state")
	errPhysicalProbe = errors.New(
		"physical path requires an IPv4 destination and a positive packet count",
	)
)

// SetPhysicalLink changes the Linux device itself.
//
// OpenFlow mod-port would bypass the link event
// that the watch-port test needs to exercise.
//
// Example:
//
//	For "p0" and false, Linux clears IFF_UP.
func (c *Client) SetPhysicalLink(ctx context.Context, port string, linkUp bool) error {
	if err := c.validatePortName(port); err != nil {
		return err
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}

	defer closeShell()

	state := "down"
	if linkUp {
		state = "up"
	}

	_, err = shell.run(nil, "sudo", "ip", "link", "set", "dev", port, state)
	if err != nil {
		slog.Error("set Linux link failed", "port", port, "state", state, "err", err)

		return fmt.Errorf("set Linux link %s %s: %w", port, state, err)
	}

	return nil
}

// CheckPhysicalLink confirms the Linux flag first.
//
// It returns the observed OpenFlow state even if
// OVS missed the change. That lets the caller
// measure where packets actually went.
//
// Example:
//
//	A disabled "p0" that still reports LIVE
//	returns true, nil.
func (c *Client) CheckPhysicalLink(
	ctx context.Context,
	bridge string,
	port string,
	linkUp bool,
) (bool, error) {
	if err := c.validateOVSBridgeName(bridge); err != nil {
		return false, err
	}

	if err := c.validatePortName(port); err != nil {
		return false, err
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return false, err
	}

	defer closeShell()

	data, err := shell.run(nil, "ip", "-j", "link", "show", "dev", port)
	if err != nil {
		slog.Error("read Linux link failed", "port", port, "err", err)

		return false, fmt.Errorf("read Linux link %s: %w", port, err)
	}

	var links []struct {
		Name  string   `json:"ifname"`
		Flags []string `json:"flags"`
	}

	if err := json.Unmarshal(data, &links); err != nil {
		slog.Error("decode Linux link failed", "port", port, "err", err)

		return false, fmt.Errorf("decode Linux link %s: %w", port, err)
	}

	if len(links) != 1 || links[0].Name != port || len(links[0].Flags) == 0 ||
		slices.Contains(links[0].Flags, "UP") != linkUp {
		slog.Error(
			"unexpected Linux link state",
			"port",
			port,
			"up",
			linkUp,
			"err",
			errPhysicalLink,
		)

		return false, fmt.Errorf("%w: %s want up=%t, got %s", errPhysicalLink, port, linkUp, data)
	}

	deadline := time.NewTimer(physicalLinkTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(physicalLinkPoll)
	defer ticker.Stop()

	for {
		raw, err := shell.run(
			nil,
			"sudo",
			"ovs-ofctl",
			"-O",
			"OpenFlow15",
			"dump-ports-desc",
			bridge,
			port,
		)
		if err != nil {
			slog.Error("read OpenFlow port failed", "port", port, "err", err)

			return false, fmt.Errorf("read OpenFlow port %s: %w", port, err)
		}

		live, err := physicalPortLive(string(raw), port)
		if err != nil || live == linkUp {
			return live, err
		}

		select {
		case <-ctx.Done():
			slog.Error("link check canceled", "port", port, "err", ctx.Err())

			return false, fmt.Errorf("check port %s: %w", port, ctx.Err())
		case <-deadline.C:
			return live, nil
		case <-ticker.C:
		}
	}
}

func physicalPortLive(raw, port string) (bool, error) {
	matched := false

	for line := range strings.SplitSeq(raw, "\n") {
		if strings.Contains(line, "): addr:") {
			matched = strings.Contains(line, "("+port+"): addr:")
		}

		if !matched {
			continue
		}

		state, found := strings.CutPrefix(strings.TrimSpace(line), "state:")
		if found {
			if strings.TrimSpace(state) == "LIVE" {
				return true, nil
			}

			if strings.TrimSpace(state) == "LINK_DOWN" {
				return false, nil
			}

			break
		}
	}

	slog.Error("unknown OpenFlow state", "port", port, "err", errPhysicalState)

	return false, fmt.Errorf("%w: %s in %q", errPhysicalState, port, raw)
}

// ProbePhysicalPath sends from a card Sub-Function
// so either physical cable can serve as the output.
//
// A deadline and a count make ping fail on loss.
//
// Example:
//
//	For "10.0.0.98", the report includes both
//	ports before and after 64 probes.
func (c *Client) ProbePhysicalPath(
	ctx context.Context,
	source string,
	target netip.Addr,
	ports []string,
	count int,
) (runner.PhysicalPathReport, error) {
	var report runner.PhysicalPathReport
	if err := c.validatePortName(source); err != nil {
		return report, err
	}

	for _, port := range ports {
		if err := c.validatePortName(port); err != nil {
			return report, err
		}
	}

	if len(ports) == 0 || !target.Is4() || count <= 0 {
		return report, errPhysicalProbe
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return report, err
	}

	defer closeShell()

	report.Before, err = shell.portPhyCounters(ports)
	if err != nil {
		return report, err
	}

	ping, probeErr := shell.run(
		nil,
		"sudo",
		"ping",
		"-4",
		"-n",
		"-q",
		"-I",
		source,
		"-c",
		strconv.Itoa(count),
		"-w",
		pingDeadline,
		"-i",
		pingSpacing,
		target.String(),
	)
	c.logger.Info(
		"card probe results",
		"target",
		target,
		"summary",
		strings.TrimSpace(string(ping)),
	)
	report.After, err = shell.portPhyCounters(ports)
	if err != nil {
		slog.Error("read wire counters after ping failed", "err", err)

		return report, errors.Join(probeErr, err)
	}

	raw, err := shell.run(nil, "sudo", "ovs-appctl", "dpctl/dump-flows", "-m", "--names")
	if err != nil {
		slog.Error("read hardware flows after ping failed", "err", err)

		return report, errors.Join(probeErr, err)
	}

	report.Datapath = string(raw)
	if probeErr != nil {
		slog.Error("card ping failed", "target", target, "err", probeErr)

		return report, fmt.Errorf("ping %s from %s: %w", target, source, probeErr)
	}

	return report, nil
}
