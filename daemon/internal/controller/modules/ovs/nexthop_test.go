package ovs

// Unit tests verify next-hop gateway precedence, neighbor state filtering,
// active neighbor probe rate limiting, and probe reset behavior with a fake
// clock.
//
// Example:
//
//	link up with default via fe80::1 and empty neighbor table -> probes once per interval

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vishvananda/netlink"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	testNextHopConnID     = "isp"
	testNextHopIface      = "enp3s0f0s12"
	testNextHopIfIndex    = 12
	testNextHopRouterMAC  = "00:00:5e:00:53:01"
	testNextHopAltMAC     = "00:00:5e:00:53:02"
	testNextHopV4GW       = "192.0.2.1"
	testNextHopV4Fallback = "192.0.2.254"
	testNextHopV6GW       = "fe80::1"
	testNextHopV6AltGW    = "fe80::2"
	testNextHopFamilyV4   = "inet"
	testNextHopFamilyV6   = "inet6"
	testNextHopDefaultDst = "default"
	testNextHopV4Ref      = "ipv4-next-hop-mac:" + testNextHopConnID
	testNextHopV6Ref      = "ipv6-next-hop-mac:" + testNextHopConnID
	testNextHopMetricV4   = 2048
	testNextHopMetricV6   = 1024
	testNextHopBaseEpoch  = 2000
	testNextHopProbeEpoch = 3000
	testNextHopInterval   = 30 * time.Second
	testNextHopHalfDiv    = 2
)

func TestNextHopMACResolutionPrecedence(t *testing.T) {
	now := time.Unix(testNextHopBaseEpoch, 0)
	validUntil := now.Add(time.Hour)
	expiredAt := now.Add(-time.Minute)

	connections := map[string]wanstate.ConnectionState{
		testNextHopConnID: {
			ID: testNextHopConnID,
			IPv4: wanstate.FamilyState{
				Assignments: []interfaceintent.Assignment{
					{
						Kind:       interfaceintent.AssignmentDHCPv4,
						Valid:      true,
						ValidUntil: &validUntil,
						Route: &interfaceintent.RouteIntent{
							Destination: netip.MustParsePrefix("0.0.0.0/0"),
							Gateway:     netip.MustParseAddr(testNextHopV4GW),
							Metric:      testNextHopMetricV4,
						},
					},
				},
				Neighbors: []netif.CurrentNeighbor{
					{
						Family:       testNextHopFamilyV4,
						IP:           testNextHopV4GW,
						HardwareAddr: testNextHopRouterMAC,
						State:        netlink.NUD_REACHABLE,
					},
				},
			},
			IPv6: wanstate.FamilyState{
				Routes: []netif.CurrentRoute{
					{
						Family: testNextHopFamilyV6,
						Dest:   testNextHopDefaultDst,
						Via:    testNextHopV6GW,
						Metric: testNextHopMetricV6,
					},
				},
				Neighbors: []netif.CurrentNeighbor{
					{
						Family:       testNextHopFamilyV6,
						IP:           testNextHopV6GW,
						HardwareAddr: testNextHopAltMAC,
						State:        netlink.NUD_STALE,
					},
				},
			},
		},
	}

	values := leaseValues{connections: connections, now: now}

	gotV4, err := values.value(testNextHopV4Ref)
	if err != nil || gotV4 != testNextHopRouterMAC {
		t.Fatalf("IPv4 next-hop MAC = %q, %v; want %q", gotV4, err, testNextHopRouterMAC)
	}

	gotV6, err := values.value(testNextHopV6Ref)
	if err != nil || gotV6 != testNextHopAltMAC {
		t.Fatalf("IPv6 next-hop MAC = %q, %v; want %q", gotV6, err, testNextHopAltMAC)
	}

	state := connections[testNextHopConnID]
	state.IPv4.Assignments[0].ValidUntil = &expiredAt
	state.IPv4.ConfiguredGateway = netip.MustParseAddr(testNextHopV4Fallback)
	state.IPv4.Neighbors = append(
		state.IPv4.Neighbors,
		netif.CurrentNeighbor{
			Family:       testNextHopFamilyV4,
			IP:           testNextHopV4Fallback,
			HardwareAddr: testNextHopAltMAC,
			State:        netlink.NUD_PERMANENT,
		},
	)
	connections[testNextHopConnID] = state

	gotFallback, err := values.value(testNextHopV4Ref)
	if err != nil || gotFallback != testNextHopAltMAC {
		t.Fatalf("fallback IPv4 MAC = %q, %v; want %q", gotFallback, err, testNextHopAltMAC)
	}
}

func TestNextHopMACUnresolvedAndAmbiguous(t *testing.T) {
	now := time.Unix(testNextHopBaseEpoch, 0)

	for _, badState := range []int{netlink.NUD_INCOMPLETE, netlink.NUD_FAILED} {
		values := leaseValues{
			connections: map[string]wanstate.ConnectionState{
				testNextHopConnID: {
					ID: testNextHopConnID,
					IPv4: wanstate.FamilyState{
						ConfiguredGateway: netip.MustParseAddr(testNextHopV4GW),
						Neighbors: []netif.CurrentNeighbor{
							{
								Family:       testNextHopFamilyV4,
								IP:           testNextHopV4GW,
								HardwareAddr: testNextHopRouterMAC,
								State:        badState,
							},
						},
					},
				},
			},
			now: now,
		}
		if got, err := values.value(testNextHopV4Ref); err == nil {
			t.Fatalf("state %d unexpectedly resolved MAC %q", badState, got)
		}
	}

	ambiguous := leaseValues{
		connections: map[string]wanstate.ConnectionState{
			testNextHopConnID: {
				ID: testNextHopConnID,
				IPv6: wanstate.FamilyState{
					Routes: []netif.CurrentRoute{
						{
							Family: testNextHopFamilyV6,
							Dest:   testNextHopDefaultDst,
							Via:    testNextHopV6GW,
							Metric: testNextHopMetricV6,
						},
						{
							Family: testNextHopFamilyV6,
							Dest:   testNextHopDefaultDst,
							Via:    testNextHopV6AltGW,
							Metric: testNextHopMetricV6,
						},
					},
				},
			},
		},
		now: now,
	}

	resolved := ambiguous.resolveMACState(ipv6NextHopMAC, testNextHopConnID)
	if !resolved.ambiguous || resolved.state != LiveValueWithdrawn {
		t.Fatalf("ambiguous resolved = %+v, want ambiguous withdrawn", resolved)
	}
}

func testNextHopProbeSnapshot(neighbors []netif.CurrentNeighbor) wanstate.Snapshot {
	return wanstate.Snapshot{
		Connections: map[string]wanstate.ConnectionState{
			testNextHopConnID: {
				ID:         testNextHopConnID,
				ActualName: testNextHopIface,
				IfIndex:    testNextHopIfIndex,
				LinkState:  "up",
				IPv6: wanstate.FamilyState{
					Routes: []netif.CurrentRoute{
						{
							Family: testNextHopFamilyV6,
							Dest:   testNextHopDefaultDst,
							Via:    testNextHopV6GW,
							Metric: testNextHopMetricV6,
						},
					},
					Neighbors: neighbors,
				},
			},
		},
	}
}

func TestTriggerMissingNeighborProbesRateLimitsAndResets(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			var probed []netip.Addr

			mod := &module{
				probeNeighbor: func(
					_ context.Context,
					gotIface string,
					gotIndex int,
					target netip.Addr,
				) error {
					if gotIface != testNextHopIface || gotIndex != testNextHopIfIndex {
						t.Errorf(
							"probe iface=%q index=%d, want %q %d",
							gotIface,
							gotIndex,
							testNextHopIface,
							testNextHopIfIndex,
						)
					}

					probed = append(probed, target)

					return nil
				},
				neighborProbes: make(map[neighborProbeKey]*neighborProbeState),
			}
			mod.Env = &controller.Env{ReconcileInterval: testNextHopInterval}

			settings := ovsconfig.Config{
				OpenFlow: &ovsconfig.OpenFlowConfig{
					Flows: []ovsconfig.Flow{
						{
							Name: "prefix-out",
							Actions: []ovsconfig.Action{
								{ID: 1, SetEthDst: "${ipv6-next-hop-mac:isp}"},
							},
						},
					},
				},
			}

			unresolved := testNextHopProbeSnapshot(nil)
			resolvedSnap := testNextHopProbeSnapshot([]netif.CurrentNeighbor{
				{
					Family:       testNextHopFamilyV6,
					IP:           testNextHopV6GW,
					HardwareAddr: testNextHopRouterMAC,
					State:        netlink.NUD_REACHABLE,
				},
			})

			runPass := func(snap wanstate.Snapshot) {
				now := time.Now()
				leases := resolveLeaseSnapshot(snap.Connections, now)
				mod.triggerMissingNeighborProbes(t.Context(), settings, snap, leases, now)
			}

			runPass(unresolved)

			if len(probed) != 1 || probed[0] != netip.MustParseAddr(testNextHopV6GW) {
				t.Fatalf("first pass probes = %v, want [%s]", probed, testNextHopV6GW)
			}

			time.Sleep(testNextHopInterval / testNextHopHalfDiv)
			runPass(unresolved)

			if len(probed) != 1 {
				t.Fatalf("rate-limited probes = %v, want count 1", probed)
			}

			time.Sleep(testNextHopInterval)
			runPass(unresolved)

			if len(probed) != 2 {
				t.Fatalf("post-interval probes = %v, want count 2", probed)
			}

			runPass(resolvedSnap)

			if len(probed) != 2 {
				t.Fatalf("resolved pass probes = %v, want count 2", probed)
			}

			runPass(unresolved)

			if len(probed) != 3 {
				t.Fatalf("post-loss immediate probe = %v, want count 3", probed)
			}
		},
	)
}
