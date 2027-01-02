package ovs

// Unit tests for P2 bridge idempotence, tunnel
// PMTU, encapsulation, TTL/Hop Limit, unmatched
// flood, NAT collision, and VXLAN DOCA return
// scenarios (MWAN-821..MWAN-826, MWAN-830).

import (
	"context"
	"errors"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeEncapHost struct {
	fakeReloadHost
	fragCalls  int
	floodCalls int
}

func (h *fakeEncapHost) SendAndVerifyFragmentedUDP(
	_ context.Context,
	_ runner.FragmentedUDPSpec,
) error {
	h.fragCalls++

	return nil
}

func (h *fakeEncapHost) SendMultiTupleUDP(
	_ context.Context,
	_ runner.MultiTupleUDPSpec,
) error {
	h.floodCalls++

	return nil
}

type fakeEncapGateway struct {
	fakeReadinessGateway
	dpDump    string
	bgpStatus runner.BGPStatus
}

func (g *fakeEncapGateway) DumpDatapathFlows(context.Context) (string, error) {
	return g.dpDump, nil
}

func (g *fakeEncapGateway) BGPStatus(context.Context) (runner.BGPStatus, error) {
	return g.bgpStatus, nil
}

func TestEncapAndFloodActions(t *testing.T) {
	t.Parallel()

	errInvalid := errors.New("bad edit")
	gw := &fakeEncapGateway{
		fakeReadinessGateway: fakeReadinessGateway{
			fakeReloadGateway: fakeReloadGateway{
				hashes:   []string{"h1", "h1"},
				dumps:    []string{speedNetworkFlowsDump},
				checkErr: errInvalid,
			},
			otherConfig: map[string]string{"gpr-mode": "all-ports"},
			cycleErr:    nil,
		},
		dpDump: "tunnel(tun_id=0x64),actions:pop_vlan,tnl_pop(vxlan_sys_4789)\n",
		bgpStatus: runner.BGPStatus{
			Announcing:     true,
			AllEstablished: true,
			Peers: []runner.BGPPeerStatus{
				{
					Address:      "10.0.0.2",
					AFI:          "ipv4",
					SessionState: "Established",
					Established:  true,
				},
			},
		},
	}
	host := &fakeEncapHost{}

	if err := bridgeIdempotenceAction(t.Context(), host, gw); err != nil {
		t.Fatalf("bridge idempotence action failed: %v", err)
	}

	if err := tunnelPMTUCheckAction(t.Context(), host, gw); err != nil {
		t.Fatalf("tunnel PMTU check action failed: %v", err)
	}

	if err := verifyDecTTLAction(t.Context(), host, gw); err != nil {
		t.Fatalf("verify dec_ttl action failed: %v", err)
	}

	if err := unmatchedFloodIBGPAction(t.Context(), host, gw); err != nil {
		t.Fatalf("unmatched flood iBGP action failed: %v", err)
	}

	if err := twoHostNATCollisionAction(t.Context(), host, gw); err != nil {
		t.Fatalf("two-host NAT collision action failed: %v", err)
	}

	if err := verifyTunnelDatapathAction(t.Context(), host, gw); err != nil {
		t.Fatalf("verify tunnel datapath action failed: %v", err)
	}

	if host.fragCalls != 1 || host.floodCalls != 3 {
		t.Fatalf("fragCalls=%d floodCalls=%d, want 1 and 3", host.fragCalls, host.floodCalls)
	}
}
