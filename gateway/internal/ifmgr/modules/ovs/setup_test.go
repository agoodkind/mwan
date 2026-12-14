//go:build linux && netns

package ovs

// A disposable OVS database exercises the setup checks and interface updates.
// This fixture supplies settings that block DOCA setup, then uses a software bridge
// to change a Geneve key from 200 to 201. It checks that the same interface
// record survives both the update and a repeat of the configuration.

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ovn-kubernetes/libovsdb/client"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/ovstest"
)

func TestInterfaceMonitorIgnoresStatistics(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			ctx := t.Context()
			// Keep ovs-vswitchd from writing its own statistics during the transaction.
			ovs.StopSwitch(t)

			vsctl := func(args ...string) {
				t.Helper()

				cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				args = append(
					[]string{"--db=unix:" + ovs.DatabaseSocket, "--timeout=5", "--no-wait"},
					args...,
				)
				out, err := exec.CommandContext(cmdCtx, "ovs-vsctl", args...).CombinedOutput()
				if err != nil {
					t.Fatalf("ovs-vsctl %v: %v: %s", args, err, out)
				}
			}

			const name = "br-monitor"

			vsctl("add-br", name)

			db, err := connect(ctx, ovs.DatabaseSocket)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()

			vsctl("set", "Interface", name, "mtu_request=1600", "statistics:rx_packets=42")
			// Wait for the client to process updates that preceded the echo reply.
			if err := db.Echo(ctx); err != nil {
				t.Fatal(err)
			}

			device := interfaceRow{Name: name}
			if err := db.Get(ctx, &device); err != nil {
				t.Fatal(err)
			}

			if device.MTURequest == nil || *device.MTURequest != 1600 {
				t.Fatalf("the monitor lost the MTU update alongside the statistics: %+v", device)
			}
		},
	)
}

func TestSetupWithOVS(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			socket := ovs.DatabaseSocket

			ctx := t.Context()
			settings := ovsconfig.Config{
				Socket:             socket,
				TimeoutMillis:      5000,
				StatusPollMillis:   50,
				PortRetryMaxMillis: 300000,
				Bridge:             "mwan-test",
				DatapathType:       "netdev",
				Offload:            "",
				OpenFlow:           nil,
				Ports: []ovsconfig.Port{
					{Name: "mwan-test-host", Type: "internal", MTU: new(1600), Options: nil},
					{
						Name: "mwan-test-tun",
						Type: "geneve",
						Options: []ovsconfig.Option{
							{Name: "remote_ip", Value: "2001:db8::2"},
							{Name: "key", Value: "200"},
						},
					},
				},
			}

			doca := settings
			doca.Offload = "doca"
			if err := Setup(
				ctx,
				doca,
				nil,
			); err == nil || !strings.Contains(err.Error(), "doca-init") {
				t.Fatalf("missing DOCA setting returned %v", err)
			}

			db, err := connect(ctx, socket)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			bridge := bridgeRow{Name: settings.Bridge}
			if err := db.Get(ctx, &bridge); !errors.Is(err, client.ErrNotFound) {
				t.Fatalf(
					"bridge %q lookup after rejected setup returned %v, want %v",
					bridge.Name,
					err,
					client.ErrNotFound,
				)
			}
			for _, port := range settings.Ports {
				row := portRow{Name: port.Name}
				if err := db.Get(ctx, &row); !errors.Is(err, client.ErrNotFound) {
					t.Fatalf(
						"port %q lookup after rejected setup returned %v, want %v",
						port.Name,
						err,
						client.ErrNotFound,
					)
				}
			}

			root, err := readSwitch(ctx, db, settings, requireMultiport)
			if err != nil {
				t.Fatal(err)
			}
			original := root.OtherConfig
			root.OtherConfig = map[string]string{"hw-offload-ct-unidir-udp-enabled": "true"}
			setOtherConfig := func() {
				t.Helper()
				operations, err := db.Where(&root).Update(&root, &root.OtherConfig)
				if err != nil {
					t.Fatal(err)
				}
				if err := transact(ctx, db, operations); err != nil {
					t.Fatal(err)
				}
			}
			setOtherConfig()
			if err := Setup(ctx, doca, nil); !errors.Is(err, errUnidirectionalUDP) {
				t.Fatalf("unidirectional UDP offload returned %v", err)
			}
			root.OtherConfig = original
			setOtherConfig()

			if err := Setup(ctx, settings, nil); err != nil {
				t.Fatal(err)
			}

			first := readTestInterface(t, ctx, settings, "mwan-test-tun")
			if first.Type != "geneve" || first.Options["remote_ip"] != "2001:db8::2" ||
				first.Options["key"] != "200" {
				t.Fatalf("unexpected Geneve interface: %+v", first)
			}

			host := readTestInterface(t, ctx, settings, "mwan-test-host")
			if host.MTURequest == nil || *host.MTURequest != 1600 ||
				host.MTU == nil || *host.MTU != 1600 {
				t.Fatal("OVS did not apply the initial MTU of 1600 on mwan-test-host")
			}

			settings.Ports[0].MTU = new(1500)
			if err := Setup(ctx, settings, nil); err != nil {
				t.Fatal(err)
			}
			resized := readTestInterface(t, ctx, settings, "mwan-test-host")
			if resized.UUID != host.UUID ||
				resized.MTURequest == nil || *resized.MTURequest != 1500 ||
				resized.MTU == nil || *resized.MTU != 1500 {
				t.Fatal("OVS did not update the existing mwan-test-host interface to MTU 1500")
			}

			settings.Ports[0].MTU = nil
			if err := Setup(ctx, settings, nil); err != nil {
				t.Fatal(err)
			}
			cleared := readTestInterface(t, ctx, settings, "mwan-test-host")
			if cleared.UUID != host.UUID || cleared.MTURequest != nil {
				t.Fatal(
					"OVS did not clear the MTU request on the existing mwan-test-host interface",
				)
			}

			settings.Ports[1].Options[1].Value = "201"
			settings.Ports = settings.Ports[1:]
			if err := Setup(ctx, settings, nil); err != nil {
				t.Fatal(err)
			}

			updated := readTestInterface(t, ctx, settings, "mwan-test-tun")
			if updated.UUID != first.UUID || updated.Options["key"] != "201" {
				t.Fatalf("Geneve interface UUID changed or key did not match 201: %+v", updated)
			}

			if err := Setup(ctx, settings, nil); err != nil {
				t.Fatal(err)
			}

			repeated := readTestInterface(t, ctx, settings, "mwan-test-tun")
			if repeated.UUID != first.UUID {
				t.Fatalf(
					"reapplying identical settings replaced interface %s with %s",
					first.UUID,
					repeated.UUID,
				)
			}
		},
	)
}

func readTestInterface(
	t *testing.T,
	ctx context.Context,
	config ovsconfig.Config,
	name string,
) interfaceRow {
	t.Helper()
	db, err := connect(ctx, config.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var device interfaceRow
	device.Name = name
	if err := db.Get(ctx, &device); err != nil {
		t.Fatal(err)
	}

	return device
}
