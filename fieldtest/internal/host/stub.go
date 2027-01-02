//go:build !linux

// Package host provides a non-Linux stub so
// mwan-fieldtest compiles on macOS while
// failing clearly at runtime on non-Linux hosts.
//
// Example:
//
//	Running a hardware test on macOS returns
//	"fieldtest host operations require Linux".
package host

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

var errLinuxOnly = errors.New("fieldtest host operations require Linux")

// LinuxHost stubs runner.Host on non-Linux
// platforms.
type LinuxHost struct {
	logger *slog.Logger
}

// New constructs a non-Linux stub Host.
//
// Callstack: cli > [host]
//
// Called by:
//
//	newRunCommand (internal/cli/command_tree.go)
//
// What it does:
//  1. Stores logger on a stub LinuxHost value.
//
// Example:
//
//	Every method returns an error stating Linux
//	is required.
func New(logger *slog.Logger) *LinuxHost {
	return &LinuxHost{logger: logger}
}

// VerifyMgmtRoute returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns "fieldtest host operations require
//	Linux".
func (h *LinuxHost) VerifyMgmtRoute(_ string, _ []string) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// SetupNetwork returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns nil and errLinuxOnly.
func (h *LinuxHost) SetupNetwork(_ context.Context, _ []runner.HostPort) (runner.Undo, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return nil, errLinuxOnly
}

// StartBIRD returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns nil and errLinuxOnly.
func (h *LinuxHost) StartBIRD(_ context.Context, _ string, _ []byte) (runner.Undo, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return nil, errLinuxOnly
}

// ReconfigureBIRD returns errLinuxOnly.
//
// Callstack: cli > runner > tests > [host]
//
// Called by:
//
//	newBGPPrefixWithdrawalAction (internal/tests/ovs/prefix_withdrawal.go)
//	newBGPCommunityRemovalAction (internal/tests/ovs/remove_community.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) ReconfigureBIRD(_ context.Context, _ string, _ []byte) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// StartDHCPv4Server returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns nil and errLinuxOnly.
func (h *LinuxHost) StartDHCPv4Server(
	_ context.Context,
	_ runner.DHCPv4ServerSpec,
) (runner.Undo, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return nil, errLinuxOnly
}

// SetDHCPv4Delay logs errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	slowDHCPRestartAction (internal/tests/ovs/slow_dhcp_restart.go)
//
// What it does:
//  1. Logs errLinuxOnly on non-Linux hosts.
//
// Example:
//
//	Logs that host operations require Linux.
func (h *LinuxHost) SetDHCPv4Delay(_ time.Duration) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)
}

// SetDHCPv4ClientIP logs errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	dhcpLeasePrefixChangeAction (internal/tests/ovs/dhcp_lease_prefix_change.go)
//
// What it does:
//  1. Logs errLinuxOnly on non-Linux hosts.
//
// Example:
//
//	Logs that host operations require Linux.
func (h *LinuxHost) SetDHCPv4ClientIP(_ netip.Addr) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)
}

// WaitDHCPv4ClientIP returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	dhcpLeasePrefixChangeAction (internal/tests/ovs/dhcp_lease_prefix_change.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) WaitDHCPv4ClientIP(_ context.Context, _ netip.Addr) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// WaitDHCPv4Renewal returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	newCTFlushNoOpAction (internal/tests/ovs/noop_ct_flush.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) WaitDHCPv4Renewal(_ context.Context, _ netip.Addr) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// StartDHCPv6Server returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns nil and errLinuxOnly.
func (h *LinuxHost) StartDHCPv6Server(
	_ context.Context,
	_ runner.DHCPv6ServerSpec,
) (runner.Undo, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return nil, errLinuxOnly
}

// SetDHCPv6Prefix logs errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	dhcpLeasePrefixChangeAction (internal/tests/ovs/dhcp_lease_prefix_change.go)
//
// What it does:
//  1. Logs errLinuxOnly on non-Linux hosts.
//
// Example:
//
//	Logs that host operations require Linux.
func (h *LinuxHost) SetDHCPv6Prefix(_ netip.Prefix) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)
}

// WaitDHCPv6Prefix returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	dhcpLeasePrefixChangeAction (internal/tests/ovs/dhcp_lease_prefix_change.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) WaitDHCPv6Prefix(_ context.Context, _ netip.Prefix) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// WaitRoute returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runSingleMTU (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly.
func (h *LinuxHost) WaitRoute(_ context.Context, _ string, _ netip.Prefix) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// LinkSpeedMbps returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	verifyLinkSpeeds (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns 0 and errLinuxOnly.
func (h *LinuxHost) LinkSpeedMbps(_ string, _ string) (uint32, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return 0, errLinuxOnly
}

// SetMTU returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	applyLinkMTUs (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns 0 and errLinuxOnly.
func (h *LinuxHost) SetMTU(_ string, _ string, _ int) (int, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return 0, errLinuxOnly
}

// SetLinkMAC returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	table0RefreshTunnelAction (internal/tests/ovs/table0_refresh.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) SetLinkMAC(_ context.Context, _ string, _ string, _ string) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// SetLoopbackAddr returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	table0RefreshVLANAction (internal/tests/ovs/table0_refresh.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) SetLoopbackAddr(
	_ context.Context,
	_ string,
	_ netip.Prefix,
	_ bool,
) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// LinkCounters returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	readLinkCounters (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns empty LinkStats and errLinuxOnly.
func (h *LinuxHost) LinkCounters(_ string, _ string) (runner.LinkStats, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return runner.LinkStats{
		TxPackets: 0,
		RxPackets: 0,
		TxBytes:   0,
		RxBytes:   0,
		TxDrops:   0,
		RxDrops:   0,
	}, errLinuxOnly
}

// ResourceSnapshot returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runSingleMTU (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns an empty HostResourceSnapshot and
//	errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) ResourceSnapshot() (runner.HostResourceSnapshot, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return runner.HostResourceSnapshot{
		TotalTicks:    0,
		IdleTicks:     0,
		MemTotalBytes: 0,
		MemUsedBytes:  0,
	}, errLinuxOnly
}

// WatchRoute returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runSingleMTU (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns nil channel and errLinuxOnly.
func (h *LinuxHost) WatchRoute(
	_ context.Context,
	_ string,
	_ netip.Prefix,
) (<-chan runner.RouteEvent, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return nil, errLinuxOnly
}

// RunStreams returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runTrafficAndAction (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns nil reports and errLinuxOnly.
func (h *LinuxHost) RunStreams(
	_ context.Context,
	_ []runner.Stream,
	_ int,
	_ chan<- struct{},
	_ <-chan struct{},
) ([]runner.StreamReport, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return nil, errLinuxOnly
}

// RunThroughput returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runSingleMTU (internal/runner/engine.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns an empty ThroughputReport and
//	errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) RunThroughput(
	_ context.Context,
	_ runner.ThroughputSpec,
	_ int,
) (runner.ThroughputReport, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return runner.ThroughputReport{
		Protocol:          "",
		DurationSeconds:   0,
		UploadMbps:        0,
		DownloadMbps:      0,
		TotalMbps:         0,
		UploadPPS:         0,
		DownloadPPS:       0,
		TotalPPS:          0,
		UploadRetransmits: 0,
		UDPLostPackets:    0,
		UDPPackets:        0,
		Phases:            nil,
	}, errLinuxOnly
}

// SendAndVerifyICMPv6Error returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	icmpv6ErrorsAction (internal/tests/ovs/icmpv6_errors.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) SendAndVerifyICMPv6Error(
	_ context.Context,
	_ runner.ICMPv6ErrorSpec,
) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// SendICMPv6ErrorFlood returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	icmpv6ErrorsAction (internal/tests/ovs/icmpv6_errors.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) SendICMPv6ErrorFlood(
	_ context.Context,
	_ runner.ICMPv6ErrorSpec,
	_ int,
	_ time.Duration,
) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// SendAndVerifyFragmentedUDP returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	fragmentationAction (internal/tests/ovs/fragmentation.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) SendAndVerifyFragmentedUDP(
	_ context.Context,
	_ runner.FragmentedUDPSpec,
) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// SendMultiTupleUDP returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	cardAlertsAction (internal/tests/ovs/card_alerts.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) SendMultiTupleUDP(
	_ context.Context,
	_ runner.MultiTupleUDPSpec,
) error {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return errLinuxOnly
}

// RunUDPEchoBurst returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runUnidirUDPBurstAndVerifyLogs (internal/tests/ovs/unidir_udp_freeze.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns an empty UDPEchoBurstReport and
//	errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) RunUDPEchoBurst(
	_ context.Context,
	_ runner.UDPEchoBurstSpec,
) (runner.UDPEchoBurstReport, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return runner.UDPEchoBurstReport{
		Attempted:     0,
		Replied:       0,
		TimedOut:      0,
		RepliesPerSec: 0,
	}, errLinuxOnly
}

// RunWeightedLB returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	multiISPWeightedLBAction (internal/tests/ovs/multi_isp_weighted_lb.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns an empty WeightedLBReport and
//	errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) RunWeightedLB(
	_ context.Context,
	_ runner.WeightedLBSpec,
) (runner.WeightedLBReport, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return runner.WeightedLBReport{
		TotalSent:       0,
		SendErrors:      0,
		TotalReceived:   0,
		Lost:            0,
		RepliesReceived: 0,
		WrongSrc:        0,
		WrongDst:        0,
		WrongTTL:        0,
		Targets:         nil,
	}, errLinuxOnly
}

// RunTCPChurn returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	connectionChurnAction (internal/tests/ovs/connection_churn.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns an empty TCPChurnReport and
//	errLinuxOnly on non-Linux hosts.
func (h *LinuxHost) RunTCPChurn(
	_ context.Context,
	_ runner.TCPChurnSpec,
) (runner.TCPChurnReport, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return runner.TCPChurnReport{
		Attempted:            0,
		Succeeded:            0,
		Failed:               0,
		ObservedPeers:        0,
		UniqueNATPorts:       0,
		WrongSrcIP:           0,
		PrivateSrcIPLeaks:    0,
		ConcurrentCollisions: 0,
		MaxConcurrentActive:  0,
	}, errLinuxOnly
}

// RunColdTCP returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	newColdTCPDPHashAction (internal/tests/ovs/cold_tcp_dp_hash.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly.
//
// Example:
//
//	Returns an empty ColdTCPReport and errLinuxOnly on
//	non-Linux hosts.
func (h *LinuxHost) RunColdTCP(
	_ context.Context,
	_ runner.ColdTCPSpec,
) (runner.ColdTCPReport, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return runner.ColdTCPReport{
		Attempted:   0,
		Succeeded:   0,
		Failed:      0,
		ResetErrors: 0,
		WrongSrcIP:  0,
		Targets:     nil,
	}, errLinuxOnly
}

// OpenActiveTCP returns errLinuxOnly.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	newCTFlushActiveTCPAction (internal/tests/ovs/ct_flush_active_tcp.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly on non-Linux hosts.
//
// Example:
//
//	Returns nil and errLinuxOnly on macOS.
func (h *LinuxHost) OpenActiveTCP(
	_ context.Context,
	_ runner.ActiveTCPSpec,
) (*runner.ActiveTCPHandle, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return nil, errLinuxOnly
}

// ProbeTCPConnect returns errLinuxOnly.
//
// Callstack: cli > runner > tests > [host]
//
// Called by:
//
//	verifyCardHostFirewallAction (ops/card_host_firewall.go)
//
// What it does:
//  1. Logs and returns errLinuxOnly on non-Linux hosts.
//
// Example:
//
//	Returns false and errLinuxOnly on macOS.
func (h *LinuxHost) ProbeTCPConnect(
	_ context.Context,
	_ string,
	_ netip.Addr,
	_ netip.AddrPort,
	_ time.Duration,
) (bool, error) {
	h.logger.Error("unsupported platform", "err", errLinuxOnly)

	return false, errLinuxOnly
}
