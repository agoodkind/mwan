//go:build linux && cgo && netns

package ovs

import (
	"errors"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/ovstest"
)

func TestRequestedPortNumbers(t *testing.T) {
	ovstest.Run(t, testRequestedPortNumbers)
}

func testRequestedPortNumbers(t *testing.T, sw *ovstest.Switch) {
	ctx := t.Context()
	settings := reconciliationBridge(t, sw, "number-test")
	settings.OpenFlow = nil
	settings.Ports = []ovsconfig.Port{
		{Name: "dynamic", Type: "internal"},
		{Name: "fixed", Type: "internal", OFPortRequest: new(42)},
	}

	if err := Setup(ctx, settings, nil); err != nil {
		t.Fatal(err)
	}

	fixed := readTestInterface(t, ctx, settings, "fixed")
	dynamic := readTestInterface(t, ctx, settings, "dynamic")
	if fixed.OFPortRequest == nil || *fixed.OFPortRequest != 42 || fixed.OpenFlow == nil ||
		*fixed.OpenFlow != 42 {
		t.Fatal("OVS did not assign requested port 42")
	}

	if dynamic.OFPortRequest != nil || dynamic.OpenFlow == nil || *dynamic.OpenFlow <= 0 {
		t.Fatal("OVS did not assign the automatic port number")
	}

	settings.Ports[0].MTU = new(1600)
	settings.Ports[1].OFPortRequest = new(43)
	if err := Setup(ctx, settings, nil); !errors.Is(err, errRenumber) {
		t.Fatalf("expected live renumbering rejection, got %v", err)
	}

	settings.Ports[1].OFPortRequest = new(42)
	settings.Ports = append(
		settings.Ports,
		ovsconfig.Port{
			Name:          "additional",
			Type:          "internal",
			OFPortRequest: dynamic.OpenFlow,
		},
	)
	if err := Setup(ctx, settings, nil); !errors.Is(err, errPortNumber) {
		t.Fatalf("expected conflict with automatic assignment, got %v", err)
	}

	unchanged := readTestInterface(t, ctx, settings, "dynamic")
	if unchanged.MTURequest != nil || unchanged.OpenFlow == nil ||
		*unchanged.OpenFlow != *dynamic.OpenFlow {
		t.Fatal("a rejected change altered the dynamic port")
	}

	settings.Ports[2].OFPortRequest = new(44)
	if err := Setup(ctx, settings, nil); err != nil {
		t.Fatal(err)
	}

	settings.Ports[1].OFPortRequest = nil
	settings.Ports[1].MTU = new(1600)
	if err := Setup(ctx, settings, nil); err != nil {
		t.Fatal(err)
	}

	retained := readTestInterface(t, ctx, settings, "fixed")
	if retained.UUID != fixed.UUID || retained.OFPortRequest == nil ||
		*retained.OFPortRequest != 42 ||
		retained.OpenFlow == nil ||
		*retained.OpenFlow != 42 {
		t.Fatal("omitting the request changed the live port number")
	}

	other := reconciliationBridge(t, sw, "another-bridge")
	other.Ports = []ovsconfig.Port{{Name: "other", Type: "internal", OFPortRequest: new(42)}}
	other.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:     "by-name",
			Priority: 100,
			Actions:  []ovsconfig.Action{{ID: 1, Name: "output", Argument: "other"}},
		},
	}
	if err := Setup(ctx, other, nil); err != nil {
		t.Fatal(err)
	}

	if flows := runReconciliationOFCTL(t, other, "dump-flows"); !strings.Contains(
		flows,
		"actions=output:42",
	) {
		t.Fatalf("named output did not use port 42: %s", flows)
	}
}

func TestRetryFailedPortAttachment(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx := t.Context()
			settings := reconciliationBridge(t, sw, "retry-bridge")
			settings.Ports = []ovsconfig.Port{
				{
					Name:          "retry",
					Type:          "invalid-port-type",
					OFPortRequest: new(47),
					MTU:           new(1600),
				},
			}
			if err := Setup(ctx, settings, nil); !errors.Is(err, errInterfaceRejected) {
				t.Fatalf("expected rejected attachment, got %v", err)
			}

			settings.Ports[0].Type = "internal"
			if err := Setup(ctx, settings, nil); err != nil {
				t.Fatal(err)
			}
			device := readTestInterface(t, ctx, settings, "retry")
			if device.OpenFlow == nil || *device.OpenFlow != 47 || device.MTU == nil ||
				*device.MTU != 1600 {
				t.Fatal("OVS did not attach port 47 with MTU 1600")
			}
		},
	)
}
