package ovs

// Unit tests for P1 startup readiness guards,
// repeated cold starts, IPv6 neighbor/link-local
// probing, and large-community scenarios
// (MWAN-811 through MWAN-814, MWAN-820).

import (
	"context"
	"errors"
	"testing"
)

type fakeReadinessGateway struct {
	fakeReloadGateway
	otherConfig map[string]string
	cycleErr    error
}

func (g *fakeReadinessGateway) GetOVSOtherConfig(_ context.Context, key string) (string, error) {
	return g.otherConfig[key], nil
}

func (g *fakeReadinessGateway) CheckSystemdOrderingCycles(context.Context) error {
	return g.cycleErr
}

func TestDOCAStartupReadinessGuardsAction(t *testing.T) {
	t.Parallel()

	errInvalid := errors.New("invalid dataplane")
	gw := &fakeReadinessGateway{
		fakeReloadGateway: fakeReloadGateway{checkErr: errInvalid},
		otherConfig: map[string]string{
			"doca-init":                        "true",
			"hw-offload":                       "true",
			"hw-offload-ct-unidir-udp-enabled": "true",
		},
		cycleErr: nil,
	}

	if err := docaStartupReadinessGuardsAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("readiness guard action failed: %v", err)
	}

	if gw.healthyCount != 1 {
		t.Fatalf("healthyCount = %d, want 1", gw.healthyCount)
	}

	gw.otherConfig["hw-offload"] = "false"
	err := docaStartupReadinessGuardsAction(t.Context(), nil, gw)
	if !errors.Is(err, errOVSPreconditionNotEnabled) {
		t.Fatalf("err = %v, want %v", err, errOVSPreconditionNotEnabled)
	}
}

func TestRepeatedColdStartsAndNeighborActions(t *testing.T) {
	t.Parallel()

	host := &fakeReloadHost{}
	gw := &fakeReloadGateway{dumps: []string{speedNetworkFlowsDump}}

	action := newRepeatedColdStartsAction(3)
	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("repeated cold starts failed: %v", err)
	}

	if gw.restartCount != 3 || gw.healthyCount != 3 || len(host.waitedRoutes) != 2 {
		t.Fatalf(
			"restart=%d healthy=%d routes=%d, want 3, 3, 2",
			gw.restartCount,
			gw.healthyCount,
			len(host.waitedRoutes),
		)
	}

	if err := verifyIPv6NeighborAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("verify IPv6 neighbor action failed: %v", err)
	}

	if err := verifyLargeCommunityRouteAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("verify large community action failed: %v", err)
	}
}
