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
	ovsVSwitchdLog   = "/var/log/openvswitch/ovs-vswitchd.log"
	minPMDRXQueues   = 1
	minOVSLogLines   = 1
	maxOVSLogLines   = 20000
)

var (
	errOVSOtherConfigKeyInvalid = errors.New("OVS other_config key contains invalid characters")
	errOVSOtherConfigValInvalid = errors.New("OVS other_config value contains invalid characters")
	errOVSBridgeInvalid         = errors.New("OVS bridge name contains invalid characters")
	errOVSInterfaceInvalid      = errors.New("OVS interface name contains invalid characters")
	errOVSFlowsEmpty            = errors.New("OVS flow list is empty")
	errOVSGroupsEmpty           = errors.New("OVS group list is empty")
	errOVSLogLinesInvalid       = errors.New("OVS log line count out of range")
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

// GetOVSInterfaceOption reads one key from an OVS Interface options map over
// SSH. It returns an empty string when the interface or key is unset.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	verifyCPIsolationSettings (ovs/cp_isolation_gpr.go)
//
// Example:
//
//	GetOVSInterfaceOption(ctx, "p0", "n_rxq") returns "2" when options:n_rxq=2
//	is set on DPDK port p0.
func (c *Client) GetOVSInterfaceOption(
	ctx context.Context,
	iface string,
	key string,
) (string, error) {
	if err := c.validateOVSInterfaceName(iface); err != nil {
		return "", err
	}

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
		"Interface",
		iface,
		"options:"+key,
	)
	if err != nil {
		return "", err
	}

	return parseOVSConfigValue(string(output)), nil
}

// SetOVSOtherConfig sets or removes one key in Open_vSwitch other_config over
// SSH. Passing an empty value removes the key from other_config.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newUnidirUDPFreezeAction (ovs/unidir_udp_freeze.go)
//
// Example:
//
//	SetOVSOtherConfig(ctx, "hw-offload-ct-unidir-udp-enabled", "true") enables
//	unidirectional UDP offload before restarting ovs-vswitchd.
func (c *Client) SetOVSOtherConfig(ctx context.Context, key, value string) error {
	if err := c.validateOVSConfigKey(key); err != nil {
		return err
	}

	if err := c.validateOVSConfigValue(value); err != nil {
		return err
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	if value == "" {
		_, err = shell.run(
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
			key,
		)

		return err
	}

	_, err = shell.run(
		nil,
		"sudo",
		"ovs-vsctl",
		ovsTimeoutFlag,
		ovsNoWaitFlag,
		"set",
		"Open_vSwitch",
		".",
		"other_config:"+key+"="+value,
	)

	return err
}

// DumpGroups returns the OpenFlow 1.5 group table of bridge over
// non-interactive SSH.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newM14UnidirUDPFreezeAction (ovs/m14_unidir_udp_freeze.go)
//
// Example:
//
//	DumpGroups(ctx, "br-mwan") returns the active OpenFlow select groups
//	installed on br-mwan.
func (c *Client) DumpGroups(ctx context.Context, bridge string) (string, error) {
	if err := c.validateOVSBridgeName(bridge); err != nil {
		return "", err
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return "", err
	}
	defer closeShell()

	output, err := shell.run(nil, "sudo", "ovs-ofctl", "-O", "OpenFlow15", "dump-groups", bridge)
	if err != nil {
		return "", err
	}

	return string(output), nil
}

// RestoreOVSGroups installs OpenFlow groups on bridge with groupLines using
// ovs-ofctl add-groups over SSH stdin.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newM14UnidirUDPFreezeAction (ovs/m14_unidir_udp_freeze.go)
//
// Example:
//
//	RestoreOVSGroups(ctx, "br-mwan", savedGroups) reinstalls OpenFlow select
//	groups before restoring flows after an ovs-vswitchd restart.
func (c *Client) RestoreOVSGroups(ctx context.Context, bridge string, groupLines []string) error {
	if err := c.validateOVSBridgeName(bridge); err != nil {
		return err
	}

	if len(groupLines) == 0 {
		c.logger.Error("restore OVS groups called with empty group list", "err", errOVSGroupsEmpty)

		return errOVSGroupsEmpty
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	payload := []byte(strings.Join(groupLines, "\n") + "\n")
	_, err = shell.run(payload, "sudo", "ovs-ofctl", "-O", "OpenFlow15", "add-groups", bridge, "-")

	return err
}

// RestoreOVSFlows installs OpenFlow rules on bridge with flowLines using
// ovs-ofctl add-flows over SSH stdin.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newUnidirUDPFreezeAction (ovs/unidir_udp_freeze.go)
//
// Example:
//
//	RestoreOVSFlows(ctx, "br-mwan", savedFlows) reinstalls OpenFlow rules after
//	an ovs-vswitchd restart while mwan-daemon is stopped.
func (c *Client) RestoreOVSFlows(ctx context.Context, bridge string, flowLines []string) error {
	if err := c.validateOVSBridgeName(bridge); err != nil {
		return err
	}

	if len(flowLines) == 0 {
		c.logger.Error("restore OVS flows called with empty flow list", "err", errOVSFlowsEmpty)

		return errOVSFlowsEmpty
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	payload := []byte(strings.Join(flowLines, "\n") + "\n")
	_, err = shell.run(payload, "sudo", "ovs-ofctl", "-O", "OpenFlow15", "add-flows", bridge, "-")

	return err
}

// ReadOVSLogTail reads the last lines from
// /var/log/openvswitch/ovs-vswitchd.log on the gateway over SSH.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newUnidirUDPFreezeAction (ovs/unidir_udp_freeze.go)
//
// Example:
//
//	ReadOVSLogTail(ctx, 2000) returns the last 2,000 log lines for CQE ERR and
//	ovs_rcu blocked inspection.
func (c *Client) ReadOVSLogTail(ctx context.Context, lines int) (string, error) {
	if lines < minOVSLogLines || lines > maxOVSLogLines {
		c.logger.Error("invalid OVS log line count", "lines", lines, "err", errOVSLogLinesInvalid)

		return "", fmt.Errorf("%w: %d", errOVSLogLinesInvalid, lines)
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return "", err
	}
	defer closeShell()

	output, err := shell.run(nil, "sudo", "tail", "-n", strconv.Itoa(lines), ovsVSwitchdLog)
	if err != nil {
		return "", err
	}

	return string(output), nil
}

// FlushDatapathFlows evicts all active OVS datapath
// flows (both dp:doca and dp:ovs) via ovs-appctl
// dpctl/del-flows over SSH so subsequent sessions
// start with a cold datapath cache.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newColdTCPDPHashAction (ovs/cold_tcp_dp_hash.go)
//
// Example:
//
//	FlushDatapathFlows(ctx) clears cached select-group
//	and translation entries before opening a cold TCP
//	session.
func (c *Client) FlushDatapathFlows(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	_, err = shell.run(nil, "sudo", "ovs-appctl", "dpctl/del-flows")

	return err
}

// DumpDatapathFlows returns the active OVS datapath
// flow table with offload metadata via ovs-appctl
// dpctl/dump-flows -m over SSH.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newColdTCPDPHashAction (ovs/cold_tcp_dp_hash.go)
//
// Example:
//
//	DumpDatapathFlows(ctx) returns flow lines showing
//	offloaded:yes, dp:doca, and actions:hash(sym_l4(0)).
func (c *Client) DumpDatapathFlows(ctx context.Context) (string, error) {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return "", err
	}
	defer closeShell()

	output, err := shell.run(nil, "sudo", "ovs-appctl", "dpctl/dump-flows", "-m")
	if err != nil {
		return "", err
	}

	return string(output), nil
}

// SetOVSPortState sets the OpenFlow port administrative state of port on bridge
// to up or down using ovs-ofctl -O OpenFlow15 mod-port over SSH.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	runSelectWatchPhases (ovs/watch_port_group.go)
//
// Example:
//
//	SetOVSPortState(ctx, "br-mwan", "en3f0pf0sf12", false) sets PORT_DOWN on
//	en3f0pf0sf12 so OpenFlow watch_port and watch_group buckets mark it down.
func (c *Client) SetOVSPortState(
	ctx context.Context,
	bridge string,
	port string,
	linkUp bool,
) error {
	if err := c.validateOVSBridgeName(bridge); err != nil {
		return err
	}

	if err := c.validateOVSInterfaceName(port); err != nil {
		return err
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	action := "down"
	if linkUp {
		action = "up"
	}

	_, err = shell.run(
		nil,
		"sudo",
		"ovs-ofctl",
		"-O",
		"OpenFlow15",
		"mod-port",
		bridge,
		port,
		action,
	)

	return err
}

// DumpConntrack returns the active OVS userspace
// connection-tracking table via ovs-appctl
// dpctl/dump-conntrack over SSH.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newCTFlushNoOpAction (ovs/noop_ct_flush.go)
//
// Example:
//
//	DumpConntrack(ctx) returns tcp conntrack lines
//	showing orig, reply, zone, and mark fields.
func (c *Client) DumpConntrack(ctx context.Context) (string, error) {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return "", err
	}
	defer closeShell()

	output, err := shell.run(nil, "sudo", "ovs-appctl", "dpctl/dump-conntrack")
	if err != nil {
		return "", err
	}

	return string(output), nil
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

func (c *Client) validateOVSConfigValue(value string) error {
	for idx := range len(value) {
		ch := value[idx]
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		isDigit := ch >= '0' && ch <= '9'
		if !isLower && !isUpper && !isDigit && ch != '-' && ch != '_' && ch != '.' {
			c.logger.Error(
				"invalid OVS other_config value",
				"value",
				value,
				"err",
				errOVSOtherConfigValInvalid,
			)

			return fmt.Errorf("%w: %q", errOVSOtherConfigValInvalid, value)
		}
	}

	return nil
}

func (c *Client) validateOVSBridgeName(bridge string) error {
	if bridge == "" {
		c.logger.Error("empty OVS bridge name", "err", errOVSBridgeInvalid)

		return errOVSBridgeInvalid
	}

	for idx := range len(bridge) {
		ch := bridge[idx]
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		isDigit := ch >= '0' && ch <= '9'
		if !isLower && !isUpper && !isDigit && ch != '-' && ch != '_' {
			c.logger.Error("invalid OVS bridge name", "bridge", bridge, "err", errOVSBridgeInvalid)

			return fmt.Errorf("%w: %q", errOVSBridgeInvalid, bridge)
		}
	}

	return nil
}

func (c *Client) validateOVSInterfaceName(iface string) error {
	if iface == "" {
		c.logger.Error("empty OVS interface name", "err", errOVSInterfaceInvalid)

		return errOVSInterfaceInvalid
	}

	for idx := range len(iface) {
		ch := iface[idx]
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		isDigit := ch >= '0' && ch <= '9'
		if !isLower && !isUpper && !isDigit && ch != '-' && ch != '_' && ch != '.' {
			c.logger.Error(
				"invalid OVS interface name",
				"iface",
				iface,
				"err",
				errOVSInterfaceInvalid,
			)

			return fmt.Errorf("%w: %q", errOVSInterfaceInvalid, iface)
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
