package ovs

// Unit tests for OpenFlow actions, matches,
// restore verification, and foreign-cookie
// scenarios (MWAN-827..MWAN-829, MWAN-831,
// MWAN-832).

import (
	"context"
	"testing"
)

type fakeOpenFlowGateway struct {
	fakeReadinessGateway
	restoredFlows []string
}

func (g *fakeOpenFlowGateway) RestoreOVSFlows(
	_ context.Context,
	_ string,
	flowLines []string,
) error {
	g.restoredFlows = append(g.restoredFlows, flowLines...)

	return nil
}

func TestOpenFlowActionsMatchesAndForeignCookie(t *testing.T) {
	t.Parallel()

	gw := &fakeOpenFlowGateway{
		fakeReadinessGateway: fakeReadinessGateway{
			fakeReloadGateway: fakeReloadGateway{
				dumps: []string{
					speedNetworkFlowsDump + " cookie=0xbeef1234, table=250, priority=10 actions=drop\n",
				},
			},
			otherConfig: map[string]string{
				"doca-init":  "true",
				"hw-offload": "true",
				"max-idle":   "60000",
			},
			cycleErr: nil,
		},
		restoredFlows: nil,
	}

	if err := verifyOpenFlowActionsAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("verifyOpenFlowActionsAction failed: %v", err)
	}

	if err := verifyOpenFlowMatchAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("verifyOpenFlowMatchAction failed: %v", err)
	}

	if err := fieldtestRestoreByteForByteAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("fieldtestRestoreByteForByteAction failed: %v", err)
	}

	if err := foreignCookiePreservationAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("foreignCookiePreservationAction failed: %v", err)
	}

	if len(gw.restoredFlows) != 1 || gw.restoredFlows[0] != foreignCookieFlow {
		t.Fatalf("restoredFlows = %v, want [%s]", gw.restoredFlows, foreignCookieFlow)
	}
}
