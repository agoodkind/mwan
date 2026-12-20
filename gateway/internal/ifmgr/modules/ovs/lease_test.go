//go:build linux && cgo && netns

package ovs

// This test reconciles against a disposable OVS bridge while a fake clock and
// WAN store control lease state. It reads back installed entries after leases
// arrive, change, conflict, disappear, or expire. For example, replacing the
// IPv4 lease changes the bucket's source rewrite while a fixed bucket remains.

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/ovstest"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

func TestReconcileLeaseOperands(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			ctx := t.Context()
			const id = "uplink"
			socket := ovs.DatabaseSocket
			bridge := ovs.ManagementSocket("br-dhcp")
			config := ovsconfig.Config{
				Bridge:             "br-dhcp",
				DatapathType:       "netdev",
				Socket:             socket,
				TimeoutMillis:      5000,
				StatusPollMillis:   50,
				PortRetryMaxMillis: 300000,
				OpenFlow: &ovsconfig.OpenFlowConfig{
					UpdateTimeoutMillis: 2500,
					ReconnectMaxMillis:  1000,
					Socket:              bridge,
					Flows: []ovsconfig.Flow{
						{
							Name:     "delegation",
							Priority: 100,
							Match: []ovsconfig.Match{
								{Field: "ipv6"},
								{Field: "ipv6_dst", Value: "${dhcpv6-pd:uplink}"},
							},
							Actions: []ovsconfig.Action{
								{
									ID:       1,
									Name:     "set_field",
									Argument: "${dhcpv6-pd:uplink}->ipv6_src",
								},
							},
						},
						{Name: "permanent", Priority: 20},
					},
					Groups: []ovsconfig.Group{
						{
							ID:   1,
							Type: ovsconfig.GroupSelect,
							Buckets: []ovsconfig.Bucket{
								{
									ID: 1,
									Actions: []ovsconfig.Action{
										{
											ID:       1,
											Name:     "set_field",
											Argument: "${dhcpv4:uplink}->ip_src",
										},
										{ID: 2, Name: "output", Argument: "LOCAL"},
									},
								},
								{ID: 2, Actions: []ovsconfig.Action{{Name: "drop"}}},
							},
						},
					},
				},
			}
			t.Cleanup(func() {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				output, err := exec.CommandContext(
					cleanupCtx,
					"ovs-vsctl",
					"--db=unix:"+socket,
					"--if-exists",
					"del-br",
					config.Bridge,
				).CombinedOutput()
				if err != nil {
					t.Errorf("remove test bridge: %v: %s", err, output)
				}
			})

			loader := Loader(func() (ovsconfig.Config, error) {
				return cloneOVSConfig(config), nil
			})
			m, err := newModule(loader)
			if err != nil {
				t.Fatal(err)
			}

			clk := &fakeClock{now: time.Unix(1000, 0)}
			m.clock = clk
			store := wanstate.New()
			store.SetConnections([]interfaceintent.Connection{
				{ID: id, Name: "wan0", Owner: interfaceintent.OwnerMWAN},
			})

			requests := make(chan string, 16)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			env := testOVSEnv(logger, store, time.Minute)
			env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
			if err := m.Init(ctx, env); err != nil {
				t.Fatal(err)
			}

			t.Cleanup(func() {
				if shutdownErr := m.Shutdown(context.Background(), logger); shutdownErr != nil {
					t.Errorf("shutdown OVS module: %v", shutdownErr)
				}
			})

			read := func(command string) string {
				t.Helper()
				cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				output, err := exec.CommandContext(
					cmdCtx,
					"ovs-ofctl",
					"-O",
					"OpenFlow15",
					command,
					"unix:"+bridge,
				).CombinedOutput()
				if err != nil {
					t.Fatalf("read switch %s: %v: %s", command, err, output)
				}

				return string(output)
			}

			started := false
			check := func(match, action, label string) {
				t.Helper()
				if !started {
					waitForModuleApplied(t, ctx, m, logger, requests, label)
					started = true
				} else {
					err := waitForModuleResult(t, ctx, m, logger, requests, label)
					if err != nil {
						t.Fatalf("%s reconcile failed: %v", label, err)
					}
				}

				flows, buckets := read("dump-flows"), read("dump-groups")
				if !strings.Contains(flows, "priority=20 ") ||
					!strings.Contains(buckets, "bucket_id:2,") {
					t.Fatalf("missing independent entries: %s\n%s", flows, buckets)
				}

				expectedFlows := 0
				if match != "" {
					expectedFlows = 1
				}

				if strings.Count(flows, "priority=100,") != expectedFlows ||
					(match != "" && (!strings.Contains(flows, "ipv6_dst="+match) ||
						!strings.Contains(flows, "set_field:"+match+"->ipv6_src"))) {
					t.Fatalf("wanted prefix %q in installed flows: %s", match, flows)
				}

				if strings.Contains(buckets, "bucket_id:1,") != (action != "") ||
					!strings.Contains(buckets, action) {
					t.Fatalf("wanted address %q in installed buckets: %s", action, buckets)
				}
			}

			expires := clk.Now().Add(time.Hour)
			ipv4 := interfaceintent.Assignment{
				Kind:       interfaceintent.AssignmentDHCPv4,
				Value:      netip.MustParsePrefix("192.0.2.13/24"),
				Valid:      true,
				ValidUntil: &expires,
			}
			pd := interfaceintent.Assignment{
				Kind:       interfaceintent.AssignmentDHCPv6IAPD,
				Value:      netip.MustParsePrefix("2001:db8:10::/56"),
				Valid:      true,
				ValidUntil: &expires,
			}
			publish := func(family string, assignments ...interfaceintent.Assignment) {
				store.SetAssignment(id, family, "bound", "valid", assignments)
			}
			check("", "", "initial without leases")
			publish("ipv4", ipv4)
			publish("ipv6", pd, pd)
			check("2001:db8:10::/56", "192.0.2.13", "first leases")
			next := pd
			next.Value = netip.MustParsePrefix("2001:db8:20::/56")
			publish("ipv6", pd, next)
			check("", "192.0.2.13", "ambiguous IPv6 delegation")
			publish("ipv6", next)
			ipv4.Value = netip.MustParsePrefix("192.0.2.44/24")
			publish("ipv4", ipv4)
			check("2001:db8:20::/56", "192.0.2.44", "updated leases")
			publish("ipv4")
			check("2001:db8:20::/56", "", "removed IPv4 lease")
			clk.Advance(time.Hour)
			check("", "", "expired IPv6 delegation")
		},
	)
}
