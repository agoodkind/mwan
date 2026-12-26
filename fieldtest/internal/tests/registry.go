package tests

import (
	"net/netip"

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
//   - BF2CleanRestart (bf2_clean_restart.go)
//   - ovs.BGPReturnRouting (ovs/return_routing.go)
//   - ovs.BGPCommunityPinning (ovs/community_pinning.go)
//   - ovs.DSCPVLANSteering (ovs/dscp_vlan_steering.go)
//   - ovs.IPv41to1DNAT (ovs/ipv4_1to1_dnat.go)
//
// What it does:
//  1. Builds and returns all registered tests.
//
// Example:
//
//	The returned slice contains bf2-clean-restart,
//	bgp-return-routing, bgp-community-pinning,
//	dscp-vlan-steering, and ipv4-1to1-dnat.
func All() []runner.Test {
	return []runner.Test{
		BF2CleanRestart(),
		ovs.BGPReturnRouting(),
		ovs.BGPCommunityPinning(),
		ovs.DSCPVLANSteering(),
		ovs.IPv41to1DNAT(),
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
		ID:             "",
		Summary:        "",
		SkipGateway:    false,
		Gateway:        runner.GatewayConfig{NetworkJSON: nil, ConfigTOML: nil},
		Ports:          nil,
		BIRDConfig:     nil,
		RequiredRoutes: nil,
		WatchNS:        "",
		WatchedRoute:   netip.Prefix{},
		MTUs:           nil,
		Streams:        nil,
		Throughput:     nil,
		Offload:        nil,
		Action:         nil,
	}, false
}
