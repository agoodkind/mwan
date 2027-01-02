package ovs

// Unit tests for P3 scale, software-only
// baseline, fault injection, default-drop,
// VXLAN outer-src filter, system datapath,
// telemetry overrides, JSONC validation, and
// live n_rxq SIGHUP guard scenarios
// (MWAN-833 through MWAN-841).

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeScaleGateway struct {
	fakeOpenFlowGateway
	setOtherCalls map[string]string
	ifaceOptions  map[string]string
}

func (g *fakeScaleGateway) SetOVSOtherConfig(_ context.Context, key, value string) error {
	if g.setOtherCalls == nil {
		g.setOtherCalls = make(map[string]string)
	}

	g.setOtherCalls[key] = value

	return nil
}

func (g *fakeScaleGateway) GetOVSInterfaceOption(_ context.Context, _, key string) (string, error) {
	return g.ifaceOptions[key], nil
}

func (g *fakeScaleGateway) CardMetrics(context.Context) (runner.CardMetricsSample, error) {
	return runner.CardMetricsSample{}, nil
}

func (g *fakeScaleGateway) CheckNetwork(_ context.Context, payload []byte) (string, error) {
	if bytes.Contains(payload, []byte("invalid")) ||
		bytes.Contains(payload, []byte("unterminated")) {
		return "", errors.New("rejected invalid config")
	}

	return "ok", nil
}

func TestBaselineScaleAndSystemActions(t *testing.T) {
	t.Parallel()

	gw := &fakeScaleGateway{
		fakeOpenFlowGateway: fakeOpenFlowGateway{
			fakeReadinessGateway: fakeReadinessGateway{
				fakeReloadGateway: fakeReloadGateway{
					dumps: []string{
						speedNetworkFlowsDump +
							" cookie=0x9, table=0, in_port=p1 actions=output:en3f1pf1sf0\n" +
							" cookie=0xa, table=0, in_port=vxlan0,tun_src=203.0.113.1 actions=output:p1\n",
					},
				},
				otherConfig: map[string]string{},
				cycleErr:    nil,
			},
			restoredFlows: nil,
		},
		setOtherCalls: nil,
		ifaceOptions:  map[string]string{"n_rxq": "2"},
	}

	if err := learned500KLiveUpdateAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("learned500KLiveUpdateAction failed: %v", err)
	}

	if err := disableHWOffloadAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("disableHWOffloadAction failed: %v", err)
	}

	if err := restoreHWOffloadAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("restoreHWOffloadAction failed: %v", err)
	}

	if err := proveFaultInjectionAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("proveFaultInjectionAction failed: %v", err)
	}

	if err := verifyKernelExceptionRulesAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("verifyKernelExceptionRulesAction failed: %v", err)
	}

	if err := verifyVXLANOuterSrcAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("verifyVXLANOuterSrcAction failed: %v", err)
	}

	if err := verifyDatapathSystemAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("verifyDatapathSystemAction failed: %v", err)
	}

	if err := verifyTelemetryPathOverridesAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("verifyTelemetryPathOverridesAction failed: %v", err)
	}

	if err := checkNetworkJSONCAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("checkNetworkJSONCAction failed: %v", err)
	}

	if err := liveNRXQSIGHUPGuardAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("liveNRXQSIGHUPGuardAction failed: %v", err)
	}
}
