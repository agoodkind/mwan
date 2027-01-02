// Package tests registers the concrete gateway
// fieldtest scenarios and looks them up by ID.
//
// Example:
//
//	tests.All() returns bf2-clean-restart and
//	all other registered OVS scenarios.
package tests

import (
	"net/netip"
	"slices"

	"goodkind.io/mwan/fieldtest/internal/runner"
	"goodkind.io/mwan/fieldtest/internal/tests/ovs"
)

// All returns the registered fieldtest scenarios
// in display order.
//
// Callstack: cli > [tests]
//
// Called by:
//
//	newListCommand and newRunCommand (command_tree.go)
//
// Calls:
//   - ovs.CleanRestart (ovs/clean_restart.go)
//   - ovs.BGPReturnRouting (ovs/return_routing.go)
//   - ovs.BGPCommunityPinning (ovs/community_pinning.go)
//   - ovs.DSCPVLANSteering (ovs/dscp_vlan_steering.go)
//   - ovs.IPv41to1DNAT (ovs/ipv4_1to1_dnat.go)
//   - ovs.IPv41to1DNATSpeed (ovs/dnat_speed.go)
//   - ovs.SingleISPVXLANSpeed (ovs/vxlan_speed.go)
//   - ovs.BridgeCeiling (ovs/bridge_ceiling.go)
//   - ovs.IPv6CTCeiling (ovs/tracked_destinations.go)
//   - ovs.UDPBothWays (ovs/udp_both_ways.go)
//   - ovs.TCPBothWays (ovs/tcp_both_ways.go)
//   - ovs.ICMPv6ErrorOffload (ovs/icmpv6_errors.go)
//   - ovs.IPFragmentation (ovs/fragmentation.go)
//   - ovs.Table0RefreshVLAN (ovs/table0_refresh.go)
//   - ovs.Table0RefreshTunnel (ovs/table0_refresh.go)
//   - ovs.TunnelNeighborRecovery (ovs/tunnel_neighbor.go)
//   - ovs.SlowDHCPRestart (ovs/slow_dhcp_restart.go)
//   - ovs.DHCPLeasePrefixChange (ovs/dhcp_lease_prefix_change.go)
//   - ovs.BFDFrozenCard (ovs/bfd_frozen_card.go)
//   - ovs.CardAlerts (ovs/card_alerts.go)
//   - ovs.MultiISPWeightedLB (ovs/weighted_lb.go)
//   - ovs.MultiISPFailover (ovs/isp_failover.go)
//   - ovs.MultiISPFailback (ovs/isp_failover.go)
//   - ovs.MultiISPDegradedSpeed (ovs/degraded_speed.go)
//   - ovs.PerFamilyFailover (ovs/per_family_failover.go)
//   - ovs.InboundReturnPinning (ovs/inbound_return_pinning.go)
//   - ovs.ConnectionChurnNATPorts (ovs/connection_churn.go)
//   - ovs.IPv6NPTv6TCPSpeed (ovs/speed_benchmarks.go)
//   - ovs.IPv6NPTv6UDPSpeed (ovs/speed_benchmarks.go)
//   - ovs.IPv4TCPUnidirectionalSpeed (ovs/speed_benchmarks.go)
//   - ovs.IPv4UDPUnidirectionalSpeed (ovs/speed_benchmarks.go)
//   - ovs.PacketSizeMixSpeed (ovs/packet_size_mix_speed.go)
//   - ovs.SustainedSoak (ovs/sustained_soak.go)
//   - ovs.SustainedSoakMidrunOutage (ovs/soak_midrun_outage.go)
//   - ovs.BGPPrefixWithdrawal (ovs/prefix_withdrawal.go)
//   - ovs.BGPCommunityRemoval (ovs/remove_community.go)
//   - ovs.BFDSigkillCrash (ovs/sigkill_crash.go)
//   - ovs.VSwitchdRestart (ovs/vswitchd_restart.go)
//   - ovs.LiveBinaryUpgrade (ovs/binary_upgrade.go)
//   - ovs.UnhealthyISPRestart (ovs/unhealthy_restart.go)
//   - ovs.FullCardReboot (ovs/reboot_card.go)
//   - ovs.PMDCoreScaling (ovs/pmd_scaling.go)
//   - ovs.PMDScaling56Cores (ovs/m13_pmd_scaling.go)
//   - ovs.UnidirUDPOffloadFreeze (ovs/unidir_udp_freeze.go)
//   - ovs.M14UnidirUDPEcho6CoreVXLAN (ovs/m14_unidir_udp_freeze.go)
//   - ovs.SharedIPv4NATPortExhaustion (ovs/nat_port_exhaustion.go)
//   - ovs.ColdTCPDPHashVsSymL4 (ovs/cold_tcp_dp_hash.go)
//   - ovs.PhysicalWireEgressTxPhy (ovs/physical_wire_egress.go)
//   - ovs.ControlPlaneIsolationMaxIdleGPR (ovs/cp_isolation_gpr.go)
//
// What it does:
//  1. Builds and returns all registered tests.
//
// Example:
//
//	The returned slice contains bf2-clean-restart,
//	bgp-return-routing, bgp-community-pinning,
//	dscp-vlan-steering, ipv4-1to1-dnat,
//	bridge-ceiling, udp-both-ways, tcp-both-ways,
//	icmpv6-error-offload, ip-fragmentation,
//	table0-refresh-vlan, table0-refresh-tunnel,
//	slow-dhcp-restart, dhcp-lease-prefix-change,
//	bfd-frozen-card, card-alerts,
//	multi-isp-weighted-lb, multi-isp-failover,
//	multi-isp-failback, per-family-failover,
//	inbound-return-pinning,
//	connection-churn-nat-ports,
//	ipv6-nptv6-tcp-speed, ipv6-nptv6-udp-speed,
//	ipv4-tcp-unidirectional-speed,
//	ipv4-udp-unidirectional-speed,
//	sustained-soak, bgp-prefix-withdrawal,
//	bgp-community-removal, bfd-sigkill-crash,
//	ovs-vswitchd-restart, live-binary-upgrade,
//	unhealthy-isp-restart, full-card-reboot, and
//	pmd-core-scaling.
func All() []runner.Test {
	return slices.Concat(
		ovsCoreTests(),
		ovsExtendedTests(),
		ovsActionAndMatchTests(),
		ovsScaleAndSystemTests(),
	)
}

func ovsCoreTests() []runner.Test {
	return []runner.Test{
		ovs.CleanRestart(),
		ovs.BGPReturnRouting(),
		ovs.BGPCommunityPinning(),
		ovs.DSCPVLANSteering(),
		ovs.IPv41to1DNAT(),
		ovs.IPv41to1DNATSpeed(),
		ovs.SingleISPVXLANSpeed(),
		ovs.BridgeCeiling(),
		ovs.IPv6CTCeiling(),
		ovs.UDPBothWays(),
		ovs.TCPBothWays(),
		ovs.ICMPv6ErrorOffload(),
		ovs.IPFragmentation(),
		ovs.Table0RefreshVLAN(),
		ovs.Table0RefreshTunnel(),
		ovs.TunnelNeighborRecovery(),
		ovs.SlowDHCPRestart(),
		ovs.DHCPLeasePrefixChange(),
		ovs.CTFlushActiveTCPLeaseChange(),
		ovs.CTFlushTwoISPIsolation(),
		ovs.CTFlushForeignZoneIsolation(),
		ovs.CTFlushNoOpOnRenewalOrFlap(),
		ovs.CTFlushOfflineChangeOnStartup(),
		ovs.BFDFrozenCard(),
		ovs.CardAlerts(),
		ovs.MultiISPWeightedLB(),
		ovs.GroupAll(),
		ovs.GroupIndirect(),
		ovs.GroupIndirectRejectDHCP(),
		ovs.SelectSelectionMethod(),
		ovs.SelectWatchPortGroup(),
		ovs.FastFailoverWatchGroup(),
		ovs.FastFailoverWatchPort(),
		ovs.ConditionUnhealthyConnection(),
		ovs.ConditionFamilyAny(),
		ovs.CTForceAndNATRange(),
		ovs.CTNATFlags(),
		ovs.MixedNAT64SIIT(),
		ovs.MixedNAT64DynamicPool(),
		ovs.MixedNAT64StatefulBIB(),
		ovs.MultiISPFailover(),
		ovs.MultiISPFailback(),
		ovs.MultiISPFailbackCohorts(),
		ovs.MultiISPDegradedSpeed(),
		ovs.PerFamilyFailover(),
		ovs.InboundReturnPinning(),
		ovs.MultiISPPortForwarding(),
		ovs.MultiISPPortForwardingBGPVXLANLB(),
		ovs.ConnectionChurnNATPorts(),
		ovs.IPv6NPTv6TCPSpeed(),
		ovs.IPv6NPTv6UDPSpeed(),
		ovs.IPv4TCPUnidirectionalSpeed(),
		ovs.IPv4UDPUnidirectionalSpeed(),
		ovs.PacketSizeMixSpeed(),
		ovs.SustainedSoak(),
		ovs.SustainedSoakMidrunOutage(),
		ovs.BGPPrefixWithdrawal(),
		ovs.BGPCommunityRemoval(),
		ovs.BFDSigkillCrash(),
		ovs.VSwitchdRestart(),
		ovs.LiveBinaryUpgrade(),
		ovs.UnhealthyISPRestart(),
		ovs.FullCardReboot(),
		ovs.PMDCoreScaling(),
		ovs.PMDScaling56Cores(),
		ovs.UnidirUDPOffloadFreeze(),
		ovs.M14UnidirUDPEcho6CoreVXLAN(),
		ovs.SharedIPv4NATPortExhaustion(),
		ovs.ColdTCPDPHashVsSymL4(),
		ovs.PhysicalWireEgressTxPhy(),
		ovs.ControlPlaneIsolationMaxIdleGPR(),
	}
}

func ovsExtendedTests() []runner.Test {
	return []runner.Test{
		ovs.ISPGatewayMACRotation(),
		ovs.SIGHUP1ISPTo2ISPReload(),
		ovs.SIGHUPCommentOnlyReload(),
		ovs.SIGHUPCheckIntervalReload(),
		ovs.SIGHUPInvalidConfigReject(),
		ovs.DBAndVSwitchdRestartHealthFlip(),
		ovs.DaemonStopPastBGPGRTimer(),
		ovs.ICMPv6ErrorFloodFullSpeed(),
		ovs.LiveMTUChangeRejectRollback(),
		ovs.AllISPsDownWithdrawal(),
		ovs.DualConfigShapeNibbleParity(),
		ovs.NPTv6AddressMappingExceptions(),
		ovs.PlaceholderRouteAddr(),
		ovs.PlaceholderLinkMTU(),
		ovs.DOCAStartupReadinessGuards(),
		ovs.RepeatedColdStarts20x(),
		ovs.RAWithoutSLLANeighbor(),
		ovs.PortRetryBackoffLinkLocalV6(),
		ovs.ForEachRouteLargeCommunity(),
		ovs.BridgeIdempotenceOfportPinning(),
		ovs.TunnelPMTUCheckPktLarger(),
		ovs.GeneveGREAndVXLANVLANOrder(),
		ovs.IPv4TTLAndIPv6HopLimit01(),
		ovs.UnmatchedPacketFloodIBGPSurvival(),
		ovs.TwoHostSameSrcPortNATCollision(),
		ovs.VXLANReturnDOCAZeroSFLeak(),
	}
}

func ovsActionAndMatchTests() []runner.Test {
	return []runner.Test{
		ovs.LearnAction(),
		ovs.ActionsGotoCloneQueueController(),
		ovs.MatchL4ARPCTMetadataReg(),
		ovs.FieldtestRestoreByteForByte(),
		ovs.ForeignCookieAndNPTv6TableReloc(),
	}
}

func ovsScaleAndSystemTests() []runner.Test {
	return []runner.Test{
		ovs.Learned500KEntriesLiveUpdate(),
		ovs.SoftwareOnlyBaseline(),
		ovs.FieldtestProveFaultInjection(),
		ovs.DefaultDropToKernelException(),
		ovs.VXLANReturnOuterSrcFilter(),
		ovs.DatapathTypeSystem(),
		ovs.TelemetryPathOverrides(),
		ovs.CheckNetworkJSONCHandling(),
		ovs.LiveNRXQDescriptorSIGHUPGuard(),
	}
}

// Find looks up one registered Test by its exact
// identifier.
//
// Callstack: cli > [tests]
//
// Called by:
//
//	newRunCommand (command_tree.go)
//
// Calls:
//   - All (registry.go)
//
// What it does:
//  1. Scans All() for a Test matching id.
//  2. Returns the matching Test and true, or the
//     zero value and false when not found.
//
// Example:
//
//	Find("bf2-clean-restart") returns the clean
//	restart Test and true.
func Find(id string) (runner.Test, bool) {
	for _, tc := range All() {
		if tc.ID == id {
			return tc, true
		}
	}

	return runner.Test{
		ID:                       "",
		Summary:                  "",
		SkipGateway:              false,
		Gateway:                  runner.GatewayConfig{NetworkJSON: nil, ConfigTOML: nil},
		Ports:                    nil,
		BIRDConfig:               nil,
		DHCPv4Server:             nil,
		DHCPv6Server:             nil,
		RequiredRoutes:           nil,
		WatchNS:                  "",
		WatchedRoute:             netip.Prefix{},
		ExpectRouteRemovalWithin: 0,
		MTUs:                     nil,
		Streams:                  nil,
		Throughput:               nil,
		Offload:                  nil,
		Action:                   nil,
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}, false
}
