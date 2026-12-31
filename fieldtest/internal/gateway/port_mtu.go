package gateway

// A reload can acknowledge the previous healthy
// configuration before both physical ports have
// changed. Wait for OVS to report the requested
// value on each port before sampling traffic.

import (
	"context"
	"fmt"
	"strconv"
)

// WaitPortMTUs observes actual port MTUs in one
// OVSDB transaction.
//
// A reload can return while p0 still uses the previous MTU.
//
// Example:
//
//	The 1500-byte run waits for both ports.
func (c *Client) WaitPortMTUs(ctx context.Context, mtu int, ports ...string) error {
	args := []string{"sudo", "ovs-vsctl", "--timeout=15"}

	for _, port := range ports {
		if err := c.validatePortName(port); err != nil {
			return err
		}

		args = append(args, "--", "wait-until", "Interface", port, "mtu="+strconv.Itoa(mtu))
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	if _, err := shell.run(nil, args...); err != nil {
		c.logger.Error("wait for physical port MTUs failed", "mtu", mtu, "err", err)

		return fmt.Errorf("wait for port MTU %d on %v: %w", mtu, ports, err)
	}

	return nil
}
