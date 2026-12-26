//go:build cgo && netns

package ovs

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovstest"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/networkload"
)

func TestInstallGroupChangePreservesCounters(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			settings := reconciliationBridge(t, ovs, "br-reconcile")
			flow := ovsconfig.Flow{
				Name:     "forward",
				Priority: 100,
				Actions:  []ovsconfig.Action{{ID: 1, Group: new(uint32(1))}},
			}
			settings.OpenFlow.Flows = []ovsconfig.Flow{flow}
			settings.OpenFlow.Groups = []ovsconfig.Group{
				{
					ID:   1,
					Type: ovsconfig.GroupIndirect,
					Buckets: []ovsconfig.Bucket{
						{
							ID:      1,
							Actions: []ovsconfig.Action{{ID: 1, Output: "LOCAL"}},
						},
					},
				},
			}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatal(err)
			}

			frame := "02000000000202000000000188b5" + strings.Repeat("00", 46)
			packet := "in_port=LOCAL,packet=" + frame + ",actions=resubmit(,0)"
			runReconciliationOFCTL(t, settings, "packet-out", packet)
			before := reconciliationCounter(t, settings, flow.Cookie())
			if before == 0 {
				t.Fatal("the packet did not increment the installed flow counter")
			}

			settings.OpenFlow.Groups[0].Buckets[0].Actions = []ovsconfig.Action{
				{ID: 1, Drop: &ovsconfig.Presence{}},
			}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatal(err)
			}

			groups := runReconciliationOFCTL(t, settings, "dump-groups")
			if !strings.Contains(groups, "actions=drop") {
				t.Fatalf("the bucket update did not install the drop action: %s", groups)
			}

			if after := reconciliationCounter(t, settings, flow.Cookie()); after != before {
				t.Errorf(
					"flow packet counter changed from %d to %d on the group update",
					before,
					after,
				)
			}

			runReconciliationOFCTL(t, settings, "packet-out", packet)
			if after := reconciliationCounter(t, settings, flow.Cookie()); after != before+1 {
				t.Errorf("flow packet counter = %d after another packet, want %d", after, before+1)
			}

			settings.OpenFlow.Groups = nil
			err := Setup(t.Context(), settings, nil)
			if !errors.Is(err, errReferencedGroup) ||
				!strings.Contains(err.Error(), `group 1, rule "forward"`) {
				t.Fatalf("expected the installer to reject deleting group 1, got %v", err)
			}

			if after := reconciliationCounter(t, settings, flow.Cookie()); after != before+1 {
				t.Errorf(
					"flow packet counter = %d after the rejected delete, want %d",
					after,
					before+1,
				)
			}

			if actual := runReconciliationOFCTL(t, settings, "dump-groups"); actual != groups {
				t.Errorf("the rejected delete changed the installed group: %s", actual)
			}
		},
	)
}

func TestInstallGroupDeletionProtectsForeignFlows(t *testing.T) {
	for _, update := range []struct {
		name       string
		changeFlow bool
	}{
		{name: "group only"},
		{name: "flow and group", changeFlow: true},
	} {
		t.Run(
			update.name,
			func(t *testing.T) {
				ovstest.Run(
					t,
					func(t *testing.T, ovs *ovstest.Switch) {
						settings := reconciliationBridge(t, ovs, "br-group-delete")
						flow := ovsconfig.Flow{
							Name:     "forward",
							Priority: 100,
							Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
						}
						initial := flow
						foreignAction := "group:0x6d770001"
						if update.changeFlow {
							initial.Actions = []ovsconfig.Action{
								{ID: 1, Group: new(uint32(1))},
							}
							flow.Priority++
							foreignAction = "clone(group:0x6d770001,output:LOCAL)"
						}

						settings.OpenFlow.Flows = []ovsconfig.Flow{initial}
						settings.OpenFlow.Groups = []ovsconfig.Group{
							{
								ID:   1,
								Type: ovsconfig.GroupIndirect,
								Buckets: []ovsconfig.Bucket{
									{
										ID: 1,
										Actions: []ovsconfig.Action{
											{
												ID:   1,
												Drop: &ovsconfig.Presence{},
											},
										},
									},
								},
							},
						}
						if err := Setup(t.Context(), settings, nil); err != nil {
							t.Fatal(err)
						}

						const foreignSelector = "cookie=0x7b/-1,table=11"
						runReconciliationOFCTL(
							t,
							settings,
							"add-flow",
							"cookie=0x7b,table=11,priority=12,actions="+foreignAction,
						)
						frame := "02000000000202000000000188b5" + strings.Repeat("00", 46)
						runReconciliationOFCTL(
							t,
							settings,
							"packet-out",
							"in_port=LOCAL,packet="+frame+",actions=resubmit(,0)",
						)
						packets := reconciliationCounter(t, settings, flow.Cookie())
						if packets == 0 {
							t.Fatal("the packet did not increment the managed flow counter")
						}

						groups := runReconciliationOFCTL(t, settings, "dump-groups")
						foreign := runReconciliationOFCTL(
							t,
							settings,
							"dump-flows",
							foreignSelector,
						)
						_, foreignActions, found := strings.Cut(foreign, "priority=12 actions=")
						if !found {
							t.Fatalf("OVS did not install the foreign flow: %s", foreign)
						}

						settings.OpenFlow.Groups = nil
						settings.OpenFlow.Flows = []ovsconfig.Flow{flow}
						const foreignLabel = "group 1, foreign flow in table 11 with priority 12 and cookie 0x7b"
						err := Setup(t.Context(), settings, nil)
						if !errors.Is(err, errReferencedGroup) ||
							!strings.Contains(err.Error(), foreignLabel) {
							t.Fatalf(
								"expected the installer to reject deleting group 1, got %v",
								err,
							)
						}

						foreign = runReconciliationOFCTL(t, settings, "dump-flows", foreignSelector)
						if !strings.HasSuffix(foreign, "priority=12 actions="+foreignActions) {
							t.Errorf("the rejected delete changed the foreign flow: %s", foreign)
						}
						if actual := runReconciliationOFCTL(
							t,
							settings,
							"dump-groups",
						); actual != groups {
							t.Errorf("the rejected delete changed the installed groups: %s", actual)
						}
						if after := reconciliationCounter(
							t,
							settings,
							flow.Cookie(),
						); after != packets {
							t.Errorf(
								"managed flow packet counter = %d after rejection, want %d",
								after,
								packets,
							)
						}

						runReconciliationOFCTL(t, settings, "del-flows", foreignSelector)
						if err := Setup(t.Context(), settings, nil); err != nil {
							t.Fatalf("delete group after removing the foreign flow: %v", err)
						}
						remainingGroups := runReconciliationOFCTL(t, settings, "dump-groups")
						if strings.Contains(remainingGroups, "group_id=") {
							t.Errorf(
								"the installer retained the unreferenced group: %s",
								remainingGroups,
							)
						}
						managedSelector := fmt.Sprintf("cookie=%#x/-1", flow.Cookie())
						managed := runReconciliationOFCTL(
							t,
							settings,
							"dump-flows",
							managedSelector,
						)
						wanted := fmt.Sprintf("priority=%d actions=drop", flow.Priority)
						if !strings.Contains(managed, wanted) {
							t.Errorf(
								"the installer did not leave the desired managed flow: %s",
								managed,
							)
						}
						wantedCounter := fmt.Sprintf("n_packets=%d,", packets)
						if !update.changeFlow && !strings.Contains(managed, wantedCounter) {
							t.Errorf(
								"the group deletion changed the managed flow counter from %d: %s",
								packets,
								managed,
							)
						}
					},
				)
			},
		)
	}
}

func TestInstallNPTReservesForeignTables(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			settings := reconciliationBridge(t, ovs, "br-npt-read")
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatal(err)
			}

			runReconciliationOFCTL(
				t,
				settings,
				"add-flow",
				"cookie=0x7b,table=253,priority=12,actions=resubmit(,252)",
			)

			settings.OpenFlow.Flows = []ovsconfig.Flow{
				{
					Name:       "forward",
					Connection: "isp",
					Priority:   100,
					Match:      &ovsconfig.Match{Protocol: ovsconfig.ProtocolIPv6},
				},
			}
			settings.OpenFlow.Mappings = map[string]config.NPTv6Translation{
				"isp": {
					InternalPrefix: netip.MustParsePrefix("fd00:12:34::/48"),
					ExternalSource: config.PrefixDelegated,
				},
			}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatal(err)
			}

			helpers := runReconciliationOFCTL(
				t,
				settings,
				"dump-flows",
				fmt.Sprintf("cookie=%#x/-1", mwanFlowCookie),
			)
			if !strings.Contains(helpers, "table=251,") ||
				strings.Contains(helpers, "table=252,") || strings.Contains(helpers, "table=253,") {
				t.Fatalf(
					"translation helpers must avoid the occupied and referenced tables: %s",
					helpers,
				)
			}

			foreign := runReconciliationOFCTL(t, settings, "dump-flows", "cookie=0x7b/-1")
			if !strings.Contains(foreign, "table=253,") ||
				!strings.Contains(foreign, "actions=resubmit(,252)") {
				t.Fatalf("the installer changed the foreign flow: %s", foreign)
			}
		},
	)
}

func reconciliationBridge(t *testing.T, ovs *ovstest.Switch, name string) ovsconfig.Config {
	t.Helper()

	return ovsconfig.Config{
		Socket:             ovs.DatabaseSocket,
		Bridge:             name,
		DatapathType:       "netdev",
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 300000,
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Socket:              ovs.ManagementSocket(name),
		},
	}
}

func runReconciliationOFCTL(
	t *testing.T,
	settings ovsconfig.Config,
	command string,
	args ...string,
) string {
	t.Helper()

	cmdCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	options := []string{"-O", "OpenFlow15", command, "unix:" + settings.OpenFlow.Socket}
	output, err := exec.CommandContext(
		cmdCtx,
		"ovs-ofctl",
		append(options, args...)...,
	).CombinedOutput()
	if err != nil {
		t.Fatalf("ovs-ofctl %s: %v: %s", command, err, output)
	}

	return string(output)
}

func reconciliationCounter(t *testing.T, settings ovsconfig.Config, cookie uint64) uint64 {
	t.Helper()

	flow := runReconciliationOFCTL(t, settings, "dump-flows", fmt.Sprintf("cookie=%#x/-1", cookie))
	_, fields, found := strings.Cut(flow, "n_packets=")
	if !found {
		t.Fatalf("OVS did not report the packet counter for cookie %#x: %s", cookie, flow)
	}

	count, _, _ := strings.Cut(fields, ",")
	value, err := strconv.ParseUint(count, 10, 64)
	if err != nil {
		t.Fatalf("invalid packet counter for cookie %#x: %v", cookie, err)
	}

	return value
}

func reconciliationGroupCounter(t *testing.T, settings ovsconfig.Config, groupID uint32) uint64 {
	t.Helper()

	stats := runReconciliationOFCTL(
		t,
		settings,
		"dump-group-stats",
		fmt.Sprintf("group_id=%d", groupNamespace|groupID),
	)
	_, fields, found := strings.Cut(stats, "packet_count=")
	if !found {
		t.Fatalf("OVS did not report packet_count for group %d: %s", groupID, stats)
	}

	count, _, _ := strings.Cut(fields, ",")
	value, err := strconv.ParseUint(count, 10, 64)
	if err != nil {
		t.Fatalf("invalid packet_count for group %d: %v", groupID, err)
	}

	return value
}

func TestInstallUnchangedRulesPreserveCounters(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			settings, err := networkload.LoadOVS(
				"../../../../networkload/testdata/ovs-openflow.json",
				"../../../../yangpub/schema",
			)
			if err != nil {
				t.Fatal(err)
			}

			settings.Socket = ovs.DatabaseSocket
			settings.OpenFlow.Socket = ovs.ManagementSocket(settings.Bridge)

			for index := range settings.Ports {
				settings.Ports[index].Type = "internal"
			}

			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatal(err)
			}

			ipv4Frame := "0200000000020200000000010800" +
				"4500001c0001000040110000c0000201c6336401" +
				strings.Repeat("00", 26)
			ipv6Frame := "02000000000202000000000186dd" +
				"6000000000081140" +
				"20010db8000000000000000000000001" +
				"20010db8000000000000000000000002" +
				strings.Repeat("00", 8)

			runReconciliationOFCTL(
				t,
				settings,
				"packet-out",
				"in_port=mwan-of-in,packet="+ipv4Frame+",actions=resubmit(,0)",
			)
			runReconciliationOFCTL(
				t,
				settings,
				"packet-out",
				"in_port=mwan-of-in,packet="+ipv6Frame+",actions=resubmit(,0)",
			)

			before := make(map[string]uint64, len(settings.OpenFlow.Flows))
			for _, flow := range settings.OpenFlow.Flows {
				count := reconciliationCounter(t, settings, flow.Cookie())
				if count == 0 {
					t.Fatalf("flow %q packet counter did not increment", flow.Name)
				}

				before[flow.Name] = count
			}

			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatal(err)
			}

			for _, flow := range settings.OpenFlow.Flows {
				after := reconciliationCounter(t, settings, flow.Cookie())
				if after != before[flow.Name] {
					t.Errorf(
						"unchanged flow %q packet counter changed from %d to %d",
						flow.Name,
						before[flow.Name],
						after,
					)
				}
			}
		},
	)
}

func TestInstallFastFailoverGroupWatches(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			settings := reconciliationBridge(t, ovs, "br-ff")
			settings.Ports = []ovsconfig.Port{
				{Name: "wan0", Type: "internal", Options: nil},
			}

			watchedGroup := uint32(1)
			flow := ovsconfig.Flow{
				Connection: "",
				Match:      nil,
				Actions:    []ovsconfig.Action{{ID: 1, Group: new(uint32(2))}},
				Condition:  nil,
				Name:       "failover",
				Table:      0,
				Priority:   100,
			}
			settings.OpenFlow.Flows = []ovsconfig.Flow{flow}
			settings.OpenFlow.Groups = []ovsconfig.Group{
				{
					ID:                 1,
					Type:               ovsconfig.GroupIndirect,
					SelectionMethod:    "",
					SelectionParameter: 0,
					Buckets: []ovsconfig.Bucket{
						{
							Connection: "",
							Actions: []ovsconfig.Action{
								{ID: 1, Output: "LOCAL"},
							},
							Condition:  nil,
							WatchPort:  "",
							WatchGroup: nil,
							ID:         1,
							Weight:     nil,
						},
					},
				},
				{
					ID:                 2,
					Type:               ovsconfig.GroupFastFailover,
					SelectionMethod:    "",
					SelectionParameter: 0,
					Buckets: []ovsconfig.Bucket{
						{
							Connection: "",
							Actions: []ovsconfig.Action{
								{ID: 1, Output: "wan0"},
							},
							Condition:  nil,
							WatchPort:  "wan0",
							WatchGroup: nil,
							ID:         1,
							Weight:     nil,
						},
						{
							Connection: "",
							Actions: []ovsconfig.Action{
								{ID: 1, Output: "LOCAL"},
							},
							Condition:  nil,
							WatchPort:  "LOCAL",
							WatchGroup: nil,
							ID:         2,
							Weight:     nil,
						},
						{
							Connection: "",
							Actions:    []ovsconfig.Action{{ID: 1, Group: new(uint32(1))}},
							Condition:  nil,
							WatchPort:  "",
							WatchGroup: &watchedGroup,
							ID:         3,
							Weight:     nil,
						},
					},
				},
			}

			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatal(err)
			}

			groups := runReconciliationOFCTL(t, settings, "dump-groups")
			wantGroupWatch := fmt.Sprintf("watch_group:%d", groupNamespace|watchedGroup)
			if !strings.Contains(groups, "type=ff") ||
				!strings.Contains(groups, "watch_port:LOCAL") ||
				!strings.Contains(groups, wantGroupWatch) {
				t.Fatalf("installed fast-failover group missing expected watches: %s", groups)
			}

			frame := "02000000000202000000000188b5" + strings.Repeat("00", 46)
			runReconciliationOFCTL(
				t,
				settings,
				"packet-out",
				"in_port=LOCAL,packet="+frame+",actions=resubmit(,0)",
			)

			flowBefore := reconciliationCounter(t, settings, flow.Cookie())
			if flowBefore == 0 {
				t.Fatal("failover flow packet counter did not increment")
			}

			groupBefore := reconciliationGroupCounter(t, settings, 2)
			if groupBefore == 0 {
				t.Fatal("fast-failover group packet counter did not increment")
			}

			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatal(err)
			}

			if flowAfter := reconciliationCounter(
				t,
				settings,
				flow.Cookie(),
			); flowAfter != flowBefore {
				t.Errorf(
					"failover flow packet counter changed from %d to %d",
					flowBefore,
					flowAfter,
				)
			}

			if groupAfter := reconciliationGroupCounter(t, settings, 2); groupAfter != groupBefore {
				t.Errorf(
					"fast-failover group packet counter changed from %d to %d",
					groupBefore,
					groupAfter,
				)
			}
		},
	)
}

func TestSetupFailsFastOnUnappliedPortMTU(t *testing.T) {
	t.Run(
		"vxlan port with mtu",
		func(t *testing.T) {
			ovstest.Run(
				t,
				func(t *testing.T, sw *ovstest.Switch) {
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()

					settings := reconciliationBridge(t, sw, "br-vxlan-mtu")
					settings.TimeoutMillis = 60000
					settings.Ports = []ovsconfig.Port{
						{
							Name: "vx-mtu",
							Type: "vxlan",
							MTU:  new(1450),
							Options: []ovsconfig.Option{
								{Name: "key", Value: "7"},
								{Name: "remote_ip", Value: "192.0.2.9"},
							},
						},
					}

					beforeCfg, err := strconv.Atoi(readOVSNextCfg(t, ctx, sw.DatabaseSocket))
					if err != nil {
						t.Fatal(err)
					}

					err = Setup(ctx, settings, nil)
					if !errors.Is(err, errInterfaceMTU) ||
						errors.Is(err, context.DeadlineExceeded) ||
						errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("Setup error = %v, want non-deadline errInterfaceMTU", err)
					}

					afterCfg, err := strconv.Atoi(readOVSNextCfg(t, ctx, sw.DatabaseSocket))
					if err != nil {
						t.Fatal(err)
					}

					// Expect create transaction (+1), two MTU barrier rounds (+2), and created-bridge removal (+1).
					if afterCfg-beforeCfg < 3 {
						t.Fatalf(
							"next_cfg advanced by %d (%d -> %d), want at least 3 for barrier checks",
							afterCfg-beforeCfg,
							beforeCfg,
							afterCfg,
						)
					}
				},
			)
		},
	)

	t.Run(
		"invalid kernel mtu update rolls back",
		func(t *testing.T) {
			ovstest.Run(
				t,
				func(t *testing.T, sw *ovstest.Switch) {
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()

					settings := reconciliationBridge(t, sw, "br-bad-mtu")
					settings.TimeoutMillis = 60000
					settings.Ports = []ovsconfig.Port{
						{Name: "wan-bad", Type: "internal", MTU: new(1500)},
					}
					if err := Setup(ctx, settings, nil); err != nil {
						t.Fatal(err)
					}

					beforeCfg, err := strconv.Atoi(readOVSNextCfg(t, ctx, sw.DatabaseSocket))
					if err != nil {
						t.Fatal(err)
					}

					settings.Ports[0].MTU = new(999999)
					err = Setup(ctx, settings, nil)
					if !errors.Is(err, errInterfaceMTU) ||
						errors.Is(err, context.DeadlineExceeded) ||
						errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("Setup error = %v, want non-deadline errInterfaceMTU", err)
					}

					afterCfg, err := strconv.Atoi(readOVSNextCfg(t, ctx, sw.DatabaseSocket))
					if err != nil {
						t.Fatal(err)
					}

					// Expect update (+1), two MTU barrier rounds (+2), and rollback (+1).
					if afterCfg-beforeCfg < 4 {
						t.Fatalf(
							"next_cfg advanced by %d (%d -> %d), want at least 4 for barrier checks and rollback",
							afterCfg-beforeCfg,
							beforeCfg,
							afterCfg,
						)
					}

					port := readTestInterface(t, ctx, settings, "wan-bad")
					if port.MTURequest == nil || *port.MTURequest != 1500 {
						t.Fatalf(
							"wan-bad MTURequest after rollback = %s, want 1500",
							formatOptionalInt(port.MTURequest),
						)
					}
				},
			)
		},
	)
}

func reconciliationPacketAndByteCounters(
	t *testing.T,
	settings ovsconfig.Config,
	cookie uint64,
) (uint64, uint64) {
	t.Helper()

	flow := runReconciliationOFCTL(t, settings, "dump-flows", fmt.Sprintf("cookie=%#x/-1", cookie))

	_, packetFields, foundPackets := strings.Cut(flow, "n_packets=")
	if !foundPackets {
		t.Fatalf("OVS did not report n_packets for cookie %#x: %s", cookie, flow)
	}

	packetStr, _, _ := strings.Cut(packetFields, ",")
	packets, err := strconv.ParseUint(packetStr, 10, 64)
	if err != nil {
		t.Fatalf("invalid n_packets for cookie %#x: %v", cookie, err)
	}

	_, byteFields, foundBytes := strings.Cut(flow, "n_bytes=")
	if !foundBytes {
		t.Fatalf("OVS did not report n_bytes for cookie %#x: %s", cookie, flow)
	}

	byteStr, _, _ := strings.Cut(byteFields, ",")
	bytes, err := strconv.ParseUint(byteStr, 10, 64)
	if err != nil {
		t.Fatalf("invalid n_bytes for cookie %#x: %v", cookie, err)
	}

	return packets, bytes
}

func readOVSCoverageCounter(t *testing.T, ctx context.Context, counter string) (uint64, string) {
	t.Helper()

	out := runCommandWithTimeout(
		t,
		ctx,
		"ovs-appctl",
		"-t",
		"ovs-vswitchd",
		"coverage/read-counter",
		counter,
	)
	trimmed := strings.TrimSpace(out)
	value, err := strconv.ParseUint(trimmed, 10, 64)
	if err != nil {
		t.Fatalf("parse coverage/read-counter for %s (%q): %v", counter, trimmed, err)
	}

	return value, trimmed
}

func addRefreshTestVeth(t *testing.T, ovsName, peerName string) int {
	t.Helper()

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: ovsName},
		PeerName:  peerName,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("add veth %s/%s: %v", ovsName, peerName, err)
	}

	t.Cleanup(func() {
		if link, err := netlink.LinkByName(ovsName); err == nil {
			_ = netlink.LinkDel(link)
		}
	})

	for _, name := range []string{ovsName, peerName} {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatalf("lookup veth %s: %v", name, err)
		}

		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatalf("bring up veth %s: %v", name, err)
		}
	}

	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatalf("lookup peer veth %s: %v", peerName, err)
	}

	return peer.Attrs().Index
}

func sendRawTestFrame(t *testing.T, ifIndex int, frame []byte) {
	t.Helper()

	const proto uint16 = 0x88b5
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(bits.ReverseBytes16(proto)))
	if err != nil {
		t.Fatalf("open AF_PACKET socket: %v", err)
	}

	defer func() { _ = unix.Close(fd) }()

	addr := &unix.SockaddrLinklayer{
		Ifindex:  ifIndex,
		Protocol: bits.ReverseBytes16(proto),
	}
	if err := unix.Sendto(fd, frame, 0, addr); err != nil {
		t.Fatalf("send raw frame on ifindex %d: %v", ifIndex, err)
	}
}

func TestFailedProbeCycleRefreshesTable0OnRealOVS(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx := t.Context()
			inPeerIndex := addRefreshTestVeth(t, "t0-in", "t0-in-p")
			_ = addRefreshTestVeth(t, "t0-out", "t0-out-p")

			settings := reconciliationBridge(t, sw, "br-t0-refresh")
			settings.DatapathType = "netdev"
			settings.Ports = []ovsconfig.Port{
				{Name: "t0-in", Type: "system"},
				{Name: "t0-out", Type: "system"},
				{
					Name: "t0-vxlan",
					Type: "vxlan",
					Options: []ovsconfig.Option{
						{Name: "remote_ip", Value: "192.0.2.1"},
						{Name: "key", Value: "42"},
					},
				},
			}
			refreshTarget := ovsconfig.Flow{
				Name:     "refresh-target",
				Table:    0,
				Priority: 100,
				Match: &ovsconfig.Match{
					InPort:  "t0-in",
					EthType: new(uint16(34998)),
				},
				Actions: []ovsconfig.Action{{ID: 1, Output: "t0-out"}},
			}
			managedFlow := ovsconfig.Flow{
				Name:     "forward-veth",
				Table:    0,
				Priority: 200,
				Match: &ovsconfig.Match{
					InPort:  "t0-in",
					EthType: new(uint16(34997)),
				},
				Actions: []ovsconfig.Action{{ID: 1, Output: "t0-out"}},
			}
			settings.OpenFlow.Flows = []ovsconfig.Flow{refreshTarget, managedFlow}

			store := wanstate.New()
			loader := Loader(func() (ovsconfig.Config, error) {
				return cloneOVSConfig(settings), nil
			})
			mod, err := newModule(loader)
			if err != nil {
				t.Fatal(err)
			}

			requests := make(chan string, 16)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			env := testOVSEnv(logger, store, time.Minute)
			env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
			if err := mod.Init(ctx, env); err != nil {
				t.Fatal(err)
			}

			t.Cleanup(func() {
				if shutdownErr := mod.Shutdown(context.Background(), logger); shutdownErr != nil {
					t.Errorf("shutdown OVS module: %v", shutdownErr)
				}
			})

			waitForModuleApplied(t, ctx, mod, logger, requests, "table-0 refresh initial apply")

			// Add a foreign flow in table 0 to verify refresh does not disturb it.
			runReconciliationOFCTL(
				t,
				settings,
				"add-flow",
				"cookie=0x7b,table=0,priority=50,in_port=t0-out,actions=drop",
			)

			// Inject a real frame across t0-in so OVS installs a datapath flow and
			// populates non-zero packet and byte counters on the managed table-0 rule.
			rawFrame, err := hex.DecodeString(
				"02000000000202000000000188b5" + strings.Repeat("00", 46),
			)
			if err != nil {
				t.Fatal(err)
			}

			sendRawTestFrame(t, inPeerIndex, rawFrame)

			// Wait for the datapath flow to appear and synchronize revalidators.
			const dpFlowPollInterval = 50 * time.Millisecond
			deadline := time.Now().Add(5 * time.Second)
			var dpFlows string
			for time.Now().Before(deadline) {
				dpFlows = runCommandWithTimeout(
					t,
					ctx,
					"ovs-appctl",
					"-t",
					"ovs-vswitchd",
					"dpctl/dump-flows",
				)
				if strings.Contains(dpFlows, "eth_type(0x88b5)") {
					break
				}
				time.Sleep(dpFlowPollInterval)
				sendRawTestFrame(t, inPeerIndex, rawFrame)
			}

			if !strings.Contains(dpFlows, "eth_type(0x88b5)") {
				t.Fatalf("OVS did not install a datapath flow for 0x88b5 frame: %s", dpFlows)
			}

			runCommandWithTimeout(t, ctx, "ovs-appctl", "-t", "ovs-vswitchd", "revalidator/wait")

			packetsBefore, bytesBefore := reconciliationPacketAndByteCounters(
				t,
				settings,
				managedFlow.Cookie(),
			)
			if packetsBefore == 0 || bytesBefore == 0 {
				t.Fatalf(
					"managed table-0 flow counters before refresh = (%d packets, %d bytes), want >0",
					packetsBefore,
					bytesBefore,
				)
			}

			revBefore, revBeforeLine := readOVSCoverageCounter(t, ctx, "rev_flow_table")

			drainRequestReasons(requests)
			if err := mod.Reconcile(ctx, logger); err != nil {
				t.Fatalf("unchanged reconcile error = %v", err)
			}

			runCommandWithTimeout(t, ctx, "ovs-appctl", "-t", "ovs-vswitchd", "revalidator/wait")
			revAfterUnchanged, revUnchangedLine := readOVSCoverageCounter(t, ctx, "rev_flow_table")
			if revAfterUnchanged != revBefore {
				t.Fatalf(
					"rev_flow_table changed during unchanged reconcile: before=%d (%s) after=%d (%s)",
					revBefore,
					revBeforeLine,
					revAfterUnchanged,
					revUnchangedLine,
				)
			}

			bridgeLink, err := netlink.LinkByName("br-t0-refresh")
			if err != nil {
				t.Fatalf("lookup br-t0-refresh: %v", err)
			}

			disableIPv6Path := "/proc/sys/net/ipv6/conf/br-t0-refresh/disable_ipv6"
			if err := os.WriteFile(disableIPv6Path, []byte("1\n"), 0o600); err != nil {
				t.Fatalf("disable IPv6 on br-t0-refresh: %v", err)
			}

			bridgeAddr, err := netlink.ParseAddr("192.0.2.2/24")
			if err != nil {
				t.Fatalf("parse bridge address: %v", err)
			}

			if err := netlink.AddrAdd(bridgeLink, bridgeAddr); err != nil {
				t.Fatalf("add bridge address: %v", err)
			}

			if err := netlink.LinkSetUp(bridgeLink); err != nil {
				t.Fatalf("set br-t0-refresh up: %v", err)
			}

			runCommandWithTimeout(t, ctx, "ovs-appctl", "-t", "ovs-vswitchd", "revalidator/wait")
			revBeforeLearn, revBeforeLearnLine := readOVSCoverageCounter(t, ctx, "rev_flow_table")

			drainRequestReasons(requests)
			peerNeigh := &netlink.Neigh{
				LinkIndex:    bridgeLink.Attrs().Index,
				State:        netlink.NUD_PERMANENT,
				IP:           net.ParseIP("192.0.2.1"),
				HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x99},
			}
			if err := netlink.NeighSet(peerNeigh); err != nil {
				t.Fatalf("set netlink neighbor for 192.0.2.1: %v", err)
			}

			waitForRequestReason(
				t,
				requests,
				neighborChangedReason,
				"learned tunnel peer notification",
			)
			if err := waitForModuleResult(
				t,
				ctx,
				mod,
				logger,
				requests,
				"learned tunnel peer reconcile",
			); err != nil {
				t.Fatalf("learned tunnel peer reconcile error = %v", err)
			}

			runCommandWithTimeout(t, ctx, "ovs-appctl", "-t", "ovs-vswitchd", "revalidator/wait")
			revAfter, revAfterLine := readOVSCoverageCounter(t, ctx, "rev_flow_table")
			t.Logf(
				"real OVS rev_flow_table after netlink neighbor: before=%d after=%d (dpFlows=%q)",
				revBeforeLearn,
				revAfter,
				strings.TrimSpace(dpFlows),
			)
			if revAfter != revBeforeLearn+1 {
				t.Fatalf(
					"rev_flow_table did not increment by 1 on table-0 refresh: before=%d (%s) after=%d (%s)",
					revBeforeLearn,
					revBeforeLearnLine,
					revAfter,
					revAfterLine,
				)
			}

			revReconfAfterLearn, _ := readOVSCoverageCounter(t, ctx, "rev_reconfigure")

			drainRequestReasons(requests)
			if err := netlink.NeighSet(peerNeigh); err != nil {
				t.Fatalf("repeat netlink neighbor for 192.0.2.1: %v", err)
			}

			if err := mod.Reconcile(ctx, logger); err != nil {
				t.Fatalf("steady reconcile error = %v", err)
			}

			runCommandWithTimeout(t, ctx, "ovs-appctl", "-t", "ovs-vswitchd", "revalidator/wait")
			revSteady, revSteadyLine := readOVSCoverageCounter(t, ctx, "rev_flow_table")
			revReconfSteady, _ := readOVSCoverageCounter(t, ctx, "rev_reconfigure")
			if revSteady != revAfter {
				t.Fatalf(
					"rev_flow_table incremented without a tunnel change: before=%d (%s) after=%d (%s) rev_reconfigure=%d->%d",
					revAfter,
					revAfterLine,
					revSteady,
					revSteadyLine,
					revReconfAfterLearn,
					revReconfSteady,
				)
			}

			// A WAN health verdict change alone must not refresh table 0 when the
			// tunnel peer hardware address did not change.
			drainRequestReasons(requests)
			store.SetHealth(map[string]wanstate.MemberHealth{
				"wan-a": {Verdict: wanstate.HealthUnhealthy},
			})
			if err := waitForModuleResult(
				t,
				ctx,
				mod,
				logger,
				requests,
				"health change reconcile",
			); err != nil {
				t.Fatalf("health change reconcile error = %v", err)
			}

			runCommandWithTimeout(t, ctx, "ovs-appctl", "-t", "ovs-vswitchd", "revalidator/wait")
			revAfterHealth, revHealthLine := readOVSCoverageCounter(t, ctx, "rev_flow_table")
			if revAfterHealth != revSteady {
				t.Fatalf(
					"rev_flow_table incremented on WAN health change alone: before=%d (%s) after=%d (%s)",
					revSteady,
					revSteadyLine,
					revAfterHealth,
					revHealthLine,
				)
			}

			packetsAfter, bytesAfter := reconciliationPacketAndByteCounters(
				t,
				settings,
				managedFlow.Cookie(),
			)
			if packetsAfter != packetsBefore || bytesAfter != bytesBefore {
				t.Fatalf(
					"table-0 refresh changed counters from (%d packets, %d bytes) to (%d packets, %d bytes)",
					packetsBefore,
					bytesBefore,
					packetsAfter,
					bytesAfter,
				)
			}

			assertTable0FlowInstalled(
				t,
				settings,
				refreshTarget.Cookie(),
				"refresh-target",
				"priority=100,",
				"dl_type=0x88b6",
			)
			assertTable0FlowInstalled(
				t,
				settings,
				managedFlow.Cookie(),
				"forward-veth",
				"priority=200,",
				"dl_type=0x88b5",
			)

			foreignAfter := runReconciliationOFCTL(t, settings, "dump-flows", "cookie=0x7b/-1")
			if !strings.Contains(foreignAfter, "priority=50,in_port=") ||
				!strings.Contains(foreignAfter, "actions=drop") {
				t.Fatalf("foreign table-0 rule changed after refresh: %s", foreignAfter)
			}
		},
	)
}

func assertTable0FlowInstalled(
	t *testing.T,
	settings ovsconfig.Config,
	cookie uint64,
	name string,
	wantPriority string,
	wantDLType string,
) {
	t.Helper()

	dumped := runReconciliationOFCTL(
		t,
		settings,
		"dump-flows",
		fmt.Sprintf("cookie=%#x/-1", cookie),
	)
	if !strings.Contains(dumped, wantPriority) ||
		!strings.Contains(dumped, "in_port=") ||
		!strings.Contains(dumped, wantDLType) ||
		!strings.Contains(dumped, "actions=output:") {
		t.Fatalf("managed table-0 rule %q changed after refresh: %s", name, dumped)
	}
}
