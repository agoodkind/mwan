package gateway

// Physical port counter reads run ethtool -S over a single SSH session on the
// BlueField-2 gateway and extract the mlx5 physical-wire counters
// rx_packets_phy and tx_packets_phy for each requested port.
//
// Example:
//
//	PortPhyCounters(ctx, []string{"p0", "p1"}) runs sudo ethtool -S p0 and
//	sudo ethtool -S p1 over one SSH connection and returns both ports'
//	rx_packets_phy and tx_packets_phy values.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	ethtoolRxPacketsPhyKey = "rx_packets_phy"
	ethtoolTxPacketsPhyKey = "tx_packets_phy"
)

var (
	errPortListEmpty         = errors.New("physical port list is empty")
	errPortNameInvalid       = errors.New("physical port name contains invalid characters")
	errEthtoolOutputEmpty    = errors.New("ethtool -S returned empty output")
	errEthtoolCounterMissing = errors.New("ethtool -S output is missing required physical counter")
	errEthtoolCounterInvalid = errors.New("ethtool -S output has invalid physical counter value")
)

// PortPhyCounters reads rx_packets_phy and tx_packets_phy from ethtool -S for
// every port in ports over a single SSH connection. It fails loudly if any port
// returns empty output or omits either physical counter.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newPhysicalWireEgressAction (ovs/physical_wire_egress.go)
//
// Example:
//
//	PortPhyCounters(ctx, []string{"p0", "p1"}) returns physical wire RX and TX
//	packet totals for BlueField-2 WAN port p0 and LAN port p1.
func (c *Client) PortPhyCounters(
	ctx context.Context,
	ports []string,
) (map[string]runner.PortPhyCounters, error) {
	if len(ports) == 0 {
		c.logger.Error("physical port list empty", "err", errPortListEmpty)

		return nil, errPortListEmpty
	}

	for _, port := range ports {
		if err := c.validatePortName(port); err != nil {
			return nil, err
		}
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return nil, err
	}
	defer closeShell()

	return shell.portPhyCounters(ports)
}

func (s *remoteShell) portPhyCounters(ports []string) (map[string]runner.PortPhyCounters, error) {
	result := make(map[string]runner.PortPhyCounters, len(ports))
	for _, port := range ports {
		output, err := s.run(nil, "sudo", "ethtool", "-S", port)
		if err != nil {
			return nil, fmt.Errorf("ethtool -S %s: %w", port, err)
		}

		counters, err := parseEthtoolPhyCounters(string(output))
		if err != nil {
			s.logger.Error("parse ethtool physical counters failed", "port", port, "err", err)

			return nil, fmt.Errorf("parse ethtool -S %s: %w", port, err)
		}

		result[port] = counters
	}

	return result, nil
}

func parseEthtoolPhyCounters(output string) (runner.PortPhyCounters, error) {
	if strings.TrimSpace(output) == "" {
		return runner.PortPhyCounters{}, errEthtoolOutputEmpty
	}

	var counters runner.PortPhyCounters
	var foundRx bool
	var foundTx bool

	for line := range strings.SplitSeq(output, "\n") {
		key, rawVal, hasColon := strings.Cut(line, ":")
		if !hasColon {
			continue
		}

		trimmedKey := strings.TrimSpace(key)
		if trimmedKey != ethtoolRxPacketsPhyKey && trimmedKey != ethtoolTxPacketsPhyKey {
			continue
		}

		val, err := strconv.ParseUint(strings.TrimSpace(rawVal), 10, 64)
		if err != nil {
			slog.Error(
				"invalid ethtool physical counter value",
				"key",
				trimmedKey,
				"value",
				strings.TrimSpace(rawVal),
				"err",
				err,
			)

			return runner.PortPhyCounters{}, fmt.Errorf(
				"%w (%s=%q): %w",
				errEthtoolCounterInvalid,
				trimmedKey,
				strings.TrimSpace(rawVal),
				err,
			)
		}

		if trimmedKey == ethtoolRxPacketsPhyKey {
			counters.RxPacketsPhy = val
			foundRx = true
		} else {
			counters.TxPacketsPhy = val
			foundTx = true
		}
	}

	if !foundRx {
		slog.Error(
			"ethtool output missing physical counter",
			"key",
			ethtoolRxPacketsPhyKey,
			"err",
			errEthtoolCounterMissing,
		)

		return runner.PortPhyCounters{}, fmt.Errorf(
			"%w: %s",
			errEthtoolCounterMissing,
			ethtoolRxPacketsPhyKey,
		)
	}

	if !foundTx {
		slog.Error(
			"ethtool output missing physical counter",
			"key",
			ethtoolTxPacketsPhyKey,
			"err",
			errEthtoolCounterMissing,
		)

		return runner.PortPhyCounters{}, fmt.Errorf(
			"%w: %s",
			errEthtoolCounterMissing,
			ethtoolTxPacketsPhyKey,
		)
	}

	return counters, nil
}

func (c *Client) validatePortName(port string) error {
	if port == "" {
		c.logger.Error("empty physical port name", "err", errPortNameInvalid)

		return errPortNameInvalid
	}

	for idx := range len(port) {
		ch := port[idx]
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		isDigit := ch >= '0' && ch <= '9'
		if !isLower && !isUpper && !isDigit && ch != '-' && ch != '_' && ch != '.' {
			c.logger.Error("invalid physical port name", "port", port, "err", errPortNameInvalid)

			return fmt.Errorf("%w: %q", errPortNameInvalid, port)
		}
	}

	return nil
}
