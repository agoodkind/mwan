package gateway

// MWAN-883 checks the switch directly while
// mwan-daemon cannot refresh the rules. For
// example, tnl/neigh/show can report a peer
// even while OVS still drops packets to it.

import (
	"context"
	"errors"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type tunnelMonitor struct {
	shell *remoteShell
}

// WithTunnelMonitor runs the probe on one SSH
// connection to the gateway.
//
// Canceling the context closes the connection
// even during a flow dump.
//
// Example:
//
//	The probe reads the neighbor table before
//	and after the peer resumes answering ARP.
func (c *Client) WithTunnelMonitor(
	ctx context.Context,
	probe func(runner.TunnelMonitor) error,
) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	return probe(&tunnelMonitor{shell: shell})
}

func (m *tunnelMonitor) Neighbors() (string, error) {
	out, err := m.shell.run(nil, "sudo", "ovs-appctl", "tnl/neigh/show")

	return string(out), err
}

func (m *tunnelMonitor) FlushNeighbors() error {
	_, err := m.shell.run(nil, "sudo", "ovs-appctl", "tnl/neigh/flush")

	return err
}

func (m *tunnelMonitor) Flows() (string, error) {
	out, err := m.shell.run(nil, "sudo", "ovs-appctl", "dpctl/dump-flows", "-m", "--names")

	return string(out), err
}

// WaitForSweep waits for OVS to revalidate
// the cached flows.
//
// The peer stays silent while the switch
// finishes checking the drop action.
//
// Example:
//
//	The probe waits after its second request
//	before announcing the peer address.
func (m *tunnelMonitor) WaitForSweep() error {
	_, err := m.shell.run(nil, "sudo", "ovs-appctl", "--timeout=5", "revalidator/wait")

	return err
}

var errTunnelDaemonActive = errors.New("cannot confirm mwan-daemon stayed inactive")

// StoppedSince identifies this specific stop.
//
// A restart during the probe could refresh
// the rule and hide a stale drop in the switch.
//
// Example:
//
//	The probe rejects a changed timestamp
//	even if the daemon stops again.
func (m *tunnelMonitor) StoppedSince() (string, error) {
	out, err := m.shell.run(
		nil,
		"systemctl",
		"show",
		"-p",
		"ActiveState",
		"-p",
		"InactiveEnterTimestampMonotonic",
		"mwan-daemon",
	)
	if err != nil {
		return "", err
	}

	var stamp string
	var inactive bool

	for field := range strings.FieldsSeq(string(out)) {
		if field == "ActiveState=inactive" {
			inactive = true
		}

		if value, ok := strings.CutPrefix(field, "InactiveEnterTimestampMonotonic="); ok {
			stamp = value
		}
	}

	if !inactive || stamp == "" || stamp == "0" {
		return "", errTunnelDaemonActive
	}

	return stamp, nil
}
