//go:build linux && cgo && netns

package ovs

import (
	"context"
	"errors"
	"maps"
	"os/exec"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/internal/bfd"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/ovstest"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

func TestPortBFDLifecycle(t *testing.T) {
	ovstest.Run(t, testPortBFDLifecycle)
}

func testPortBFDLifecycle(t *testing.T, sw *ovstest.Switch) {
	const name = "vx-bfd"

	ctx := t.Context()
	settings := reconciliationBridge(t, sw, "br-bfd")
	settings.Ports = []ovsconfig.Port{
		{
			Name: name,
			Type: "vxlan",
			Options: []ovsconfig.Option{
				{Name: "remote_ip", Value: "192.0.2.1"},
				{Name: "key", Value: "42"},
			},
			BFD: &ovsconfig.BFD{
				Connection: "isp-a",
				Timers: bfd.Timers{
					MinTxMillis: 100,
					MinRxMillis: 200,
					Multiplier:  4,
				},
			},
		},
		{Name: "other", Type: "internal", MTU: new(1500)},
	}
	health := make(map[string]wanstate.MemberHealth)
	apply := func() {
		t.Helper()
		if err := Setup(ctx, settings, health); err != nil {
			t.Fatal(err)
		}
	}
	vsctl := func(args ...string) string {
		t.Helper()
		cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		args = append([]string{"--db=unix:" + sw.DatabaseSocket, "--timeout=5"}, args...)
		output, err := exec.CommandContext(cmdCtx, "ovs-vsctl", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ovs-vsctl %v: %v: %s", args, err, output)
		}

		return string(output)
	}

	apply()
	read := func() interfaceRow { return readTestInterface(t, ctx, settings, name) }
	initial := read()
	want := map[string]string{"enable": "true", "min_tx": "100", "min_rx": "200", "mult": "4"}
	if !maps.Equal(initial.BFD, want) {
		t.Fatalf("initial BFD settings %v, want %v", initial.BFD, want)
	}

	vsctl("set", "Interface", name, "external_ids:site=west")
	settings.Ports[0].BFD = &ovsconfig.BFD{Connection: "isp-a"}
	settings.Ports[1].MTU = new(1600)
	apply()
	updated := read()
	if updated.UUID != initial.UUID ||
		!maps.Equal(updated.BFD, map[string]string{"enable": "true"}) {
		t.Fatalf("updating BFD did not restore the default timers in place: %+v", updated)
	}
	if portMTU := readTestInterface(t, ctx, settings, settings.Ports[1].Name).MTU; portMTU == nil ||
		*portMTU != 1600 {
		t.Fatalf("combined BFD and MTU update left MTU = %v, want 1600", portMTU)
	}
	revision := vsctl("get", "Open_vSwitch", ".", "next_cfg")
	apply()
	if next := vsctl("get", "Open_vSwitch", ".", "next_cfg"); next != revision {
		t.Fatalf("repeated BFD setup advanced next_cfg from %q to %q", revision, next)
	}

	settings.Ports[0].BFD = nil
	apply()
	cleared := read()
	if len(cleared.BFD) != 0 ||
		!maps.Equal(cleared.ExternalIDs, map[string]string{"site": "west"}) {
		t.Fatalf("removing BFD did not preserve unrelated interface metadata: %+v", cleared)
	}

	vsctl("set", "Interface", name, "bfd:enable=true", "bfd:min_rx=300")
	settings.Ports[0].Options[1].Value = "43"
	apply()
	settings.Ports[0].BFD = &ovsconfig.BFD{Connection: "isp-a"}
	if err := Setup(ctx, settings, health); !errors.Is(err, errBFDOwner) {
		t.Fatalf("expected external BFD owner conflict, got %v", err)
	}
	if current := read(); current.BFD["min_rx"] != "300" {
		t.Fatalf("mwan changed the external BFD settings: %v", current.BFD)
	}

	vsctl("clear", "Interface", name, "bfd")
	apply()
	if current := read(); current.UUID != initial.UUID || current.BFD["enable"] != "true" {
		t.Fatalf("could not enable BFD on the existing interface: %+v", current)
	}
}
