//go:build linux && cgo && netns

package ovs

import (
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/ovstest"
)

func TestMTUChangePreservesPortFlags(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			settings := reconciliationBridge(t, sw, "br-flags")
			settings.Ports = []ovsconfig.Port{
				{Name: "wan", Type: "internal", MTU: new(1600)},
			}
			settings.OpenFlow.Flows = []ovsconfig.Flow{
				{Name: "local", Priority: 100, Actions: []ovsconfig.Action{{ID: 1, Name: "drop"}}},
			}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatal(err)
			}

			runReconciliationOFCTL(t, settings, "mod-port", "wan", "no-forward")
			runReconciliationOFCTL(t, settings, "mod-port", "wan", "no-packet-in")
			settings.Ports[0].MTU = new(1500)
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatal(err)
			}

			port := runReconciliationOFCTL(t, settings, "dump-ports-desc", "wan")
			if !strings.Contains(port, "NO_FWD") || !strings.Contains(port, "NO_PACKET_IN") ||
				strings.Contains(port, "NO_RECV") {
				t.Fatalf("wan did not retain its original port flags: %s", port)
			}
		},
	)
}
