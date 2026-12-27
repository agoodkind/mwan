package gateway

// Open vSwitch tuning operations read other_config keys and apply Poll Mode
// Driver (PMD) CPU masks and DPDK RX queue counts on the BlueField-2 gateway
// over SSH. Clearing pmd-cpu-mask removes the key so OVS returns to its
// baseline single-core default.
//
// Example:
//
//	SetPMDCores(ctx, "0xc0", 2) pins two OVS-DOCA PMD threads to cpu6 and cpu7
//	and sets options:n_rxq=2 on DPDK ports p0 and p1.

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	ovsNoWaitFlag    = "--no-wait"
	ovsPMDCPUMaskKey = "pmd-cpu-mask"
	ovsDPDKPortWAN   = "p0"
	ovsDPDKPortLAN   = "p1"
	minPMDRXQueues   = 1
)

var (
	errOVSOtherConfigKeyInvalid = errors.New("OVS other_config key contains invalid characters")
	errPMDMaskInvalid           = errors.New("PMD CPU mask must be empty or a hexadecimal value")
	errPMDRXQueuesInvalid       = errors.New("PMD RX queue count must be at least 1")
)

// GetOVSOtherConfig reads one key from the
// Open_vSwitch other_config map on the gateway
// over SSH. It returns an empty string when the
// key is unset.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newPMDCoreScalingAction (ovs/pmd_scaling.go)
//
// What it does:
//  1. Validates key characters before running
//     ovs-vsctl.
//  2. Runs ovs-vsctl --if-exists get
//     Open_vSwitch . other_config:<key> over SSH.
//  3. Trims whitespace and surrounding quotes.
//
// Example:
//
//	GetOVSOtherConfig(ctx, "pmd-cpu-mask") returns
//	"0x80" when set or "" when unset.
func (c *Client) GetOVSOtherConfig(ctx context.Context, key string) (string, error) {
	if err := c.validateOVSConfigKey(key); err != nil {
		return "", err
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return "", err
	}
	defer closeShell()

	output, err := shell.run(
		nil,
		"sudo",
		"ovs-vsctl",
		ovsTimeoutFlag,
		"--if-exists",
		"get",
		"Open_vSwitch",
		".",
		"other_config:"+key,
	)
	if err != nil {
		return "", err
	}

	return parseOVSConfigValue(string(output)), nil
}

// SetPMDCores updates OVS other_config:pmd-cpu-mask
// and sets options:n_rxq on DPDK ports p0 and p1
// over SSH. Passing an empty mask removes
// pmd-cpu-mask to restore the card baseline.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newPMDCoreScalingAction (ovs/pmd_scaling.go)
//
// What it does:
//  1. Validates mask syntax and requires rxq >= 1.
//  2. Sets or removes other_config:pmd-cpu-mask
//     with ovs-vsctl --no-wait.
//  3. Sets options:n_rxq=<rxq> on ports p0 and p1.
//
// Example:
//
//	SetPMDCores(ctx, "", 1) clears pmd-cpu-mask
//	and restores options:n_rxq=1 on p0 and p1.
func (c *Client) SetPMDCores(ctx context.Context, mask string, rxq int) error {
	if err := c.validatePMDMask(mask); err != nil {
		return err
	}

	if rxq < minPMDRXQueues {
		c.logger.Error("invalid PMD RX queue count", "rxq", rxq, "err", errPMDRXQueuesInvalid)

		return fmt.Errorf("%w: %d", errPMDRXQueuesInvalid, rxq)
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	if mask == "" {
		if _, err := shell.run(
			nil,
			"sudo",
			"ovs-vsctl",
			ovsTimeoutFlag,
			ovsNoWaitFlag,
			"--if-exists",
			"remove",
			"Open_vSwitch",
			".",
			"other_config",
			ovsPMDCPUMaskKey,
		); err != nil {
			return err
		}
	} else {
		if _, err := shell.run(
			nil,
			"sudo",
			"ovs-vsctl",
			ovsTimeoutFlag,
			ovsNoWaitFlag,
			"set",
			"Open_vSwitch",
			".",
			"other_config:"+ovsPMDCPUMaskKey+"="+mask,
		); err != nil {
			return err
		}
	}

	rxqOption := "options:n_rxq=" + strconv.Itoa(rxq)

	for _, port := range []string{ovsDPDKPortWAN, ovsDPDKPortLAN} {
		if _, err := shell.run(
			nil,
			"sudo",
			"ovs-vsctl",
			ovsTimeoutFlag,
			ovsNoWaitFlag,
			"--if-exists",
			"set",
			"Interface",
			port,
			rxqOption,
		); err != nil {
			return err
		}
	}

	return nil
}

func parseOVSConfigValue(raw string) string {
	trimmed := strings.TrimSpace(raw)

	return strings.Trim(trimmed, "\"")
}

func (c *Client) validateOVSConfigKey(key string) error {
	if key == "" {
		c.logger.Error("empty OVS other_config key", "err", errOVSOtherConfigKeyInvalid)

		return errOVSOtherConfigKeyInvalid
	}

	for idx := range len(key) {
		ch := key[idx]
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		isDigit := ch >= '0' && ch <= '9'
		if !isLower && !isUpper && !isDigit && ch != '-' && ch != '_' {
			c.logger.Error(
				"invalid OVS other_config key",
				"key",
				key,
				"err",
				errOVSOtherConfigKeyInvalid,
			)

			return fmt.Errorf("%w: %q", errOVSOtherConfigKeyInvalid, key)
		}
	}

	return nil
}

func (c *Client) validatePMDMask(mask string) error {
	if mask == "" {
		return nil
	}

	hexPart := strings.TrimPrefix(mask, "0x")
	hexPart = strings.TrimPrefix(hexPart, "0X")
	if hexPart == "" {
		c.logger.Error("invalid PMD CPU mask", "mask", mask, "err", errPMDMaskInvalid)

		return fmt.Errorf("%w: %q", errPMDMaskInvalid, mask)
	}

	for idx := range len(hexPart) {
		ch := hexPart[idx]
		isDigit := ch >= '0' && ch <= '9'
		isLowerHex := ch >= 'a' && ch <= 'f'
		isUpperHex := ch >= 'A' && ch <= 'F'
		if !isDigit && !isLowerHex && !isUpperHex {
			c.logger.Error("invalid PMD CPU mask", "mask", mask, "err", errPMDMaskInvalid)

			return fmt.Errorf("%w: %q", errPMDMaskInvalid, mask)
		}
	}

	return nil
}
