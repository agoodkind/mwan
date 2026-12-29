package ovs

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestOpenFlowOmitsEntriesWithMissingLeases(t *testing.T) {
	fixed := []ovsconfig.Action{{ID: 1, Output: "wan0"}}
	wantFixed := ovsconfig.CloneActions(fixed)
	leased := []ovsconfig.Action{
		{ID: 1, SetField: &ovsconfig.SetField{IPv4Src: "${dhcpv4:uplink-a}"}},
	}
	config := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{Name: "fixed", Actions: fixed},
			{Name: "leased-action", Actions: leased},
			{
				Name:    "delegated-match",
				Match:   &ovsconfig.Match{IPv6Dst: "${dhcpv6-pd:uplink-a}"},
				Actions: fixed,
			},
		},
		Groups: []ovsconfig.Group{
			{
				ID:      1,
				Type:    ovsconfig.GroupIndirect,
				Buckets: []ovsconfig.Bucket{{ID: 7, Actions: fixed}},
			},
			{
				ID:   2,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{ID: 7, Actions: leased},
					{ID: 8, Actions: fixed},
				},
			},
			{
				ID:      3,
				Type:    ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{{ID: 7, Actions: leased}},
			},
		},
	}
	values := leaseValues{now: time.Unix(1_700_000_000, 0)}
	got, omitted, err := values.openFlow(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}

	if len(omitted) == 0 {
		t.Fatal("omitted rules = empty, want omitted metadata for missing leases")
	}

	if len(got.Flows) != 1 || got.Flows[0].Name != "fixed" ||
		!slices.Equal(got.Flows[0].Actions, wantFixed) {
		t.Errorf("flows = %+v, want only the fixed flow with actions %+v", got.Flows, wantFixed)
	}

	if len(got.Groups) != 3 {
		t.Fatalf("groups = %+v, want one indirect and two select groups", got.Groups)
	}

	if indirect := got.Groups[0]; indirect.ID != 1 || len(indirect.Buckets) != 1 ||
		!slices.Equal(indirect.Buckets[0].Actions, wantFixed) {
		t.Errorf("indirect group = %+v, want group 1 retaining its fixed bucket", indirect)
	}

	selected := got.Groups[1]
	if selected.ID != 2 || len(selected.Buckets) != 1 || selected.Buckets[0].ID != 8 ||
		!slices.Equal(selected.Buckets[0].Actions, wantFixed) {
		t.Errorf(
			"select group = %+v, want group 2 with only bucket 8 and actions %+v",
			selected,
			wantFixed,
		)
	}

	if selected := got.Groups[2]; selected.ID != 3 || len(selected.Buckets) != 0 {
		t.Errorf("select group = %+v, want group 3 without buckets", selected)
	}
}

func TestOpenFlowRejectsIndirectBucketLeasePlaceholders(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	validUntil := now.Add(time.Hour)
	withLeases := leaseValues{
		now: now,
		connections: map[string]wanstate.ConnectionState{
			"uplink-a": {
				IPv4: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv4,
							Value:      netip.MustParsePrefix("192.0.2.23/24"),
							Valid:      true,
							ValidUntil: &validUntil,
						},
					},
				},
			},
		},
	}
	withoutLeases := leaseValues{now: now}

	openFlowCfg := ovsconfig.OpenFlowConfig{
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupIndirect,
				Buckets: []ovsconfig.Bucket{
					{
						ID: 7,
						Actions: []ovsconfig.Action{
							{ID: 1, SetField: &ovsconfig.SetField{IPv4Src: "${dhcpv4:uplink-a}"}},
						},
					},
				},
			},
		},
	}

	for _, test := range []struct {
		name   string
		values leaseValues
	}{
		{"missing lease", withoutLeases},
		{"present lease", withLeases},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				_, _, err := test.values.openFlow(t.Context(), openFlowCfg)
				if !errors.Is(err, errIndirectLeaseBucket) {
					t.Fatalf("openFlow error = %v, want errIndirectLeaseBucket", err)
				}
			},
		)
	}

	delegatedConfig := ovsconfig.OpenFlowConfig{
		Mappings: map[string]config.NPTv6Translation{
			"uplink-a": {
				InternalPrefix: netip.MustParsePrefix("fd00:10::/48"),
				ExternalSource: config.PrefixDelegated,
			},
		},
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupIndirect,
				Buckets: []ovsconfig.Bucket{
					{
						ID:         7,
						Connection: "uplink-a",
						Actions: []ovsconfig.Action{
							{ID: 1, Output: "wan0"},
						},
					},
				},
			},
		},
	}

	for _, test := range []struct {
		name   string
		values leaseValues
	}{
		{"delegated connection missing lease", withoutLeases},
		{"delegated connection present lease", withLeases},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				_, _, err := test.values.openFlow(t.Context(), delegatedConfig)
				if !errors.Is(err, errIndirectLeaseBucket) {
					t.Fatalf("openFlow error = %v, want errIndirectLeaseBucket", err)
				}
			},
		)
	}
}

func TestOpenFlowExpandsColonAndSlashLeaseOperands(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	validUntil := now.Add(time.Hour)
	values := leaseValues{
		now: now,
		connections: map[string]wanstate.ConnectionState{
			"uplink-a": {
				IPv4: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv4,
							Value:      netip.MustParsePrefix("192.0.2.23/24"),
							Valid:      true,
							ValidUntil: &validUntil,
						},
					},
				},
			},
		},
	}
	config := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{
				Name: "nat-port-range-and-mask",
				Actions: []ovsconfig.Action{
					{
						ID: 1,
						CT: &ovsconfig.CTAction{
							Commit: true,
							NAT: &ovsconfig.CTNAT{
								Direction: "src",
								Address:   "${dhcpv4:uplink-a}",
								PortMin:   new(uint16(1024)),
								PortMax:   new(uint16(65535)),
							},
						},
					},
					{
						ID:       2,
						SetField: &ovsconfig.SetField{IPv4Src: "${dhcpv4:uplink-a}"},
					},
				},
			},
		},
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{
						ID: 7,
						Actions: []ovsconfig.Action{
							{
								ID: 1,
								CT: &ovsconfig.CTAction{
									Commit: true,
									NAT: &ovsconfig.CTNAT{
										Direction: "src",
										Address:   "${dhcpv4:uplink-a}",
										PortMin:   new(uint16(2000)),
										PortMax:   new(uint16(2999)),
									},
								},
							},
						},
					},
				},
			},
		},
	}

	got, _, err := values.openFlow(t.Context(), config)
	if err != nil {
		t.Fatalf("openFlow rejected structured lease operand: %v", err)
	}

	wantFlowActions := []ovsconfig.Action{
		{
			ID: 1,
			CT: &ovsconfig.CTAction{
				Commit: true,
				NAT: &ovsconfig.CTNAT{
					Direction: "src",
					Address:   "192.0.2.23",
					PortMin:   new(uint16(1024)),
					PortMax:   new(uint16(65535)),
				},
			},
		},
		{ID: 2, SetField: &ovsconfig.SetField{IPv4Src: "192.0.2.23"}},
	}
	if len(got.Flows) != 1 || !reflect.DeepEqual(got.Flows[0].Actions, wantFlowActions) {
		t.Fatalf("flow actions = %+v, want %+v", got.Flows, wantFlowActions)
	}

	wantBucketActions := []ovsconfig.Action{
		{
			ID: 1,
			CT: &ovsconfig.CTAction{
				Commit: true,
				NAT: &ovsconfig.CTNAT{
					Direction: "src",
					Address:   "192.0.2.23",
					PortMin:   new(uint16(2000)),
					PortMax:   new(uint16(2999)),
				},
			},
		},
	}
	if len(got.Groups) != 1 || len(got.Groups[0].Buckets) != 1 ||
		!reflect.DeepEqual(got.Groups[0].Buckets[0].Actions, wantBucketActions) {
		t.Fatalf("group buckets = %+v, want %+v", got.Groups, wantBucketActions)
	}
}

func TestOpenFlowBindsCurrentLeases(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	validUntil := now.Add(time.Hour)
	const connectionID = "uplink-a"
	values := leaseValues{
		now: now,
		connections: map[string]wanstate.ConnectionState{
			connectionID: {
				IPv4: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv4,
							Value:      netip.MustParsePrefix("192.0.2.23/24"),
							Valid:      true,
							ValidUntil: &validUntil,
						},
					},
				},
				IPv6: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv6IAPD,
							Value:      netip.MustParsePrefix("2001:db8:1::/48"),
							Valid:      true,
							ValidUntil: &validUntil,
						},
					},
				},
			},
		},
	}
	config := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{
				Name:    "delegated-match",
				Match:   &ovsconfig.Match{IPv6Dst: "${dhcpv6-pd:uplink-a}"},
				Actions: []ovsconfig.Action{{ID: 1, Output: "wan0"}},
			},
		},
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{
						ID: 7,
						Actions: []ovsconfig.Action{
							{
								ID: 1,
								Clone: &ovsconfig.CloneAction{
									Actions: []ovsconfig.Action{
										{
											ID: 1,
											SetField: &ovsconfig.SetField{
												IPv4Src: "${dhcpv4:uplink-a}",
											},
										},
										{ID: 2, Output: "wan0"},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	got, _, err := values.openFlow(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}

	wantMatch := &ovsconfig.Match{IPv6Dst: "2001:db8:1::/48"}
	if len(got.Flows) != 1 || !reflect.DeepEqual(got.Flows[0].Match, wantMatch) {
		t.Errorf("flows = %+v, want a flow with match %+v", got.Flows, wantMatch)
	}

	wantActions := []ovsconfig.Action{
		{
			ID: 1,
			Clone: &ovsconfig.CloneAction{
				Actions: []ovsconfig.Action{
					{ID: 1, SetField: &ovsconfig.SetField{IPv4Src: "192.0.2.23"}},
					{ID: 2, Output: "wan0"},
				},
			},
		},
	}
	if len(got.Groups) != 1 || len(got.Groups[0].Buckets) != 1 ||
		!reflect.DeepEqual(got.Groups[0].Buckets[0].Actions, wantActions) {
		t.Errorf(
			"groups = %+v, want a group with one bucket and actions %+v",
			got.Groups,
			wantActions,
		)
	}
}

func TestResolveLeaseSnapshot(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	validUntil := now.Add(time.Hour)
	snapshot := resolveLeaseSnapshot(
		map[string]wanstate.ConnectionState{
			"empty": {},
			"active": {
				IPv4: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv4,
							Value:      netip.MustParsePrefix("192.0.2.23/24"),
							Valid:      true,
							ValidUntil: &validUntil,
						},
					},
				},
			},
			"ambiguous": {
				IPv6: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:  interfaceintent.AssignmentDHCPv6IAPD,
							Value: netip.MustParsePrefix("2001:db8:1::/48"),
							Valid: true,
						},
						{
							Kind:  interfaceintent.AssignmentDHCPv6IAPD,
							Value: netip.MustParsePrefix("2001:db8:2::/48"),
							Valid: true,
						},
					},
				},
			},
		},
		now,
	)

	if empty := snapshot["empty"]; empty.ipv4.state != LiveValuePending ||
		empty.ipv6PD.state != LiveValuePending {
		t.Fatalf("empty lease entry = %+v, want pending states", empty)
	}

	active := snapshot["active"]
	if active.ipv4.state != LiveValueKnown ||
		active.ipv4.prefix != netip.MustParsePrefix("192.0.2.23/32") ||
		active.ipv6PD.state != LiveValuePending {
		t.Fatalf("active lease entry = %+v", active)
	}

	ambiguous := snapshot["ambiguous"]
	if !ambiguous.ipv6PD.ambiguous || ambiguous.ipv6PD.state != LiveValueWithdrawn ||
		ambiguous.ipv4.state != LiveValuePending {
		t.Fatalf("ambiguous lease entry = %+v", ambiguous)
	}
}

func TestMultiportReadsRuntimeForConfiguredDevices(t *testing.T) {
	root := t.TempDir()
	physical := filepath.Join(root, "devices", "0000:03:00.0", "mlx5_core.sf.1")
	if err := os.MkdirAll(physical, 0o700); err != nil {
		t.Fatal(err)
	}

	iface := filepath.Join(root, "class", "net", "p0")
	if err := os.MkdirAll(iface, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(physical, filepath.Join(iface, "device")); err != nil {
		t.Fatal(err)
	}

	ports := []ovsconfig.Port{
		{Name: "host", Type: "internal"},
		{Name: "p0", Type: "doca"},
		{
			Name:    "rep0",
			Type:    "dpdk",
			Options: []ovsconfig.Option{{Name: "dpdk-devargs", Value: "03:00.0,representor=[0]"}},
		},
		{
			Name: "p1",
			Type: "dpdk",
			Options: []ovsconfig.Option{
				{Name: "dpdk-devargs", Value: "bus=pci,addr=0000:03:00.1/class=eth"},
			},
		},
	}

	for _, enabled := range []bool{false, true} {
		var readDevices []string
		err := checkMultiport(
			ports,
			filepath.Dir(iface),
			func(device string) (*netlink.DevlinkParam, error) {
				readDevices = append(readDevices, device)

				return &netlink.DevlinkParam{
					Name: multiportParameter,
					Type: nl.DEVLINK_PARAM_TYPE_BOOL,
					Values: []netlink.DevlinkParamValue{
						{CMODE: nl.DEVLINK_PARAM_CMODE_PERMANENT, Data: true},
						{
							CMODE: nl.DEVLINK_PARAM_CMODE_RUNTIME,
							Data:  device == "0000:03:00.0" || enabled,
						},
					},
				}, nil
			},
		)
		if enabled && err != nil {
			t.Fatalf("both physical ports have multiport enabled: %v", err)
		}

		if !enabled && (err == nil || !strings.Contains(err.Error(), "0000:03:00.1")) {
			t.Fatalf("expected runtime readiness error for p1: %v", err)
		}

		if !slices.Equal(readDevices, []string{"0000:03:00.0", "0000:03:00.1"}) {
			t.Fatalf("read devlink parameters on %v", readDevices)
		}
	}
}

func TestMultiportRequiresAnIdentifiablePhysicalDevice(t *testing.T) {
	for _, port := range []ovsconfig.Port{
		{Name: "geneve0", Type: "geneve"},
		{Name: "missing", Type: "doca"},
		{
			Name:    "net-ring",
			Type:    "dpdk",
			Options: []ovsconfig.Option{{Name: "dpdk-devargs", Value: "net_ring0"}},
		},
	} {
		t.Run(
			port.Name,
			func(t *testing.T) {
				err := checkMultiport(
					[]ovsconfig.Port{port},
					t.TempDir(),
					func(device string) (*netlink.DevlinkParam, error) {
						t.Fatalf("queried unrelated device %q", device)

						return nil, nil
					},
				)
				if err == nil {
					t.Fatal("accepted DOCA offload without a physical PCI device")
				}
			},
		)
	}
}

func TestBundleRejectionIdentifiesOperation(t *testing.T) {
	for _, test := range []struct {
		name, phase  string
		want         string
		rejectGroup  bool
		failDiscard  bool
		groupOnly    bool
		controlError bool
	}{
		{name: "stage rule", phase: "stage", want: `stage for rule "egress"`},
		{
			name:        "two staged rejections",
			phase:       "stage",
			want:        `stage for rule "egress"`,
			rejectGroup: true,
		},
		{
			name:        "stage and discard",
			phase:       "stage",
			want:        `stage for rule "egress"`,
			failDiscard: true,
		},
		{name: "commit group", phase: "commit", want: "commit for group 7", groupOnly: true},
		{name: "commit request", phase: "commit", want: "bundle 1 commit:", controlError: true},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				ctx := t.Context()
				rule := ovsconfig.Flow{Name: "egress"}
				names, err := ovsconfig.RuleCookies([]ovsconfig.Flow{rule})
				if err != nil {
					t.Fatal(err)
				}

				remove := openflow15.NewFlowMod()
				remove.Command = openflow15.FC_DELETE
				flow := openflow15.NewFlowMod()
				flow.Cookie = rule.Cookie()
				group := openflow15.NewGroupMod()
				group.GroupId = groupNamespace | 7

				var flows []*openflow15.FlowMod
				xids := []uint32{group.Xid}
				if !test.groupOnly {
					flows = []*openflow15.FlowMod{remove, flow}
					xids = []uint32{remove.Xid, group.Xid, flow.Xid}
				}

				wantXid := flow.Xid
				if test.phase == "commit" {
					wantXid = group.Xid
				}

				conn := scriptedOpenFlow(
					t,
					func(peer net.Conn) error {
						barrierXid, err := readStagedBundle(ctx, peer, xids)
						if err != nil {
							return err
						}

						if test.phase == "stage" {
							rejected := []uint32{flow.Xid}
							if test.rejectGroup {
								rejected = append(rejected, group.Xid)
							}

							return rejectStagedBundle(
								ctx,
								peer,
								rejected,
								barrierXid,
								test.failDiscard,
							)
						}

						barrier := openflow15.NewBarrierReply()
						barrier.Xid = barrierXid
						if err := sendOpenFlow(ctx, peer, barrier); err != nil {
							return err
						}

						closeRequest, err := readBundleControl(
							ctx,
							peer,
							openflow15.BCT_CLOSE_REQUEST,
						)
						if err != nil {
							return err
						}

						if err := replyBundleControl(
							ctx,
							peer,
							closeRequest,
							openflow15.BCT_CLOSE_REPLY,
						); err != nil {
							return err
						}

						commit, err := readBundleControl(ctx, peer, openflow15.BCT_COMMIT_REQUEST)
						if err != nil {
							return err
						}

						if test.controlError {
							return rejectBundleMessage(ctx, peer, commit.Xid)
						}

						return rejectBundleMessage(ctx, peer, group.Xid)
					},
				)

				err = replaceEntries(ctx, conn, flows, []*openflow15.GroupMod{group}, names)
				rejection, found := errors.AsType[*openFlowRejectionError](err)
				if !errors.Is(err, errOpenFlowRejected) || !found ||
					rejection.kind != openflow15.ET_BUNDLE_FAILED || rejection.code != 1 ||
					!strings.Contains(err.Error(), test.want) {
					t.Fatalf(
						"expected a typed OpenFlow rejection containing %q, got %v",
						test.want,
						err,
					)
				}

				if !test.controlError && rejection.xid != wantXid {
					t.Errorf("rejection transaction = %d, want %d", rejection.xid, wantXid)
				}

				if test.rejectGroup && !strings.Contains(err.Error(), "stage for group 7") {
					t.Errorf("expected a stage rejection for group 7, got %v", err)
				}

				if failed := strings.Contains(
					err.Error(),
					"bundle 1 discard:",
				); failed != test.failDiscard {
					t.Errorf(
						"discard error reported = %t, want %t: %v",
						failed,
						test.failDiscard,
						err,
					)
				}
			},
		)
	}
}

func rejectStagedBundle(
	ctx context.Context,
	peer net.Conn,
	rejected []uint32,
	barrierXid uint32,
	failDiscard bool,
) error {
	// A switch can send queued errors while it receives a control request.
	sent := make(chan error, 1)
	go func() {
		for _, xid := range rejected {
			if err := rejectBundleMessage(ctx, peer, xid); err != nil {
				sent <- err

				return
			}
		}

		barrier := openflow15.NewBarrierReply()
		barrier.Xid = barrierXid
		sent <- sendOpenFlow(ctx, peer, barrier)
	}()

	discard, err := readBundleControl(ctx, peer, openflow15.BCT_DISCARD_REQUEST)
	if err != nil {
		return err
	}

	if err := <-sent; err != nil {
		return err
	}

	if failDiscard {
		return rejectBundleMessage(ctx, peer, discard.Xid)
	}

	return replyBundleControl(ctx, peer, discard, openflow15.BCT_DISCARD_REPLY)
}

func readStagedBundle(ctx context.Context, conn net.Conn, xids []uint32) (uint32, error) {
	request, err := readBundleControl(ctx, conn, openflow15.BCT_OPEN_REQUEST)
	if err != nil {
		return 0, err
	}

	if err := replyBundleControl(ctx, conn, request, openflow15.BCT_OPEN_REPLY); err != nil {
		return 0, err
	}

	for _, xid := range xids {
		header, frame, err := readOpenFlow(ctx, conn)
		if err != nil {
			return 0, err
		}

		if header.Type != openflow15.Type_BundleAddMessage || header.Xid != xid ||
			len(frame) < bundleOverhead+flowHeaderLength ||
			binary.BigEndian.Uint32(frame[flowHeaderLength:]) != bundleID ||
			binary.BigEndian.Uint16(frame[bundleOverhead-2:]) != bundleFlags ||
			binary.BigEndian.Uint32(frame[bundleOverhead+4:]) != xid {
			return 0, fmt.Errorf(
				"%w: staged entry for transaction %d, got %x",
				errTestOpenFlow,
				xid,
				frame,
			)
		}
	}

	barrier, _, err := readOpenFlow(ctx, conn)
	if err != nil {
		return 0, err
	}

	if barrier.Type != openflow15.Type_BarrierRequest {
		return 0, fmt.Errorf(
			"%w: expected barrier after staging, got %d",
			errTestOpenFlow,
			barrier.Type,
		)
	}

	return barrier.Xid, nil
}

func readBundleControl(
	ctx context.Context,
	conn net.Conn,
	kind uint16,
) (*openflow15.BundleCtrl, error) {
	header, frame, err := readOpenFlow(ctx, conn)
	if err != nil {
		return nil, err
	}

	request := new(openflow15.BundleCtrl)
	if header.Type != openflow15.Type_BundleControl || len(frame) < int(request.Len()) {
		return nil, fmt.Errorf(
			"%w: expected bundle control %d, got %x",
			errTestOpenFlow,
			kind,
			frame,
		)
	}

	if err := request.UnmarshalBinary(frame); err != nil {
		return nil, err
	}

	if request.Type != kind || request.BundleId != bundleID || request.Flags != bundleFlags {
		return nil, fmt.Errorf(
			"%w: expected bundle control %d, got %+v",
			errTestOpenFlow,
			kind,
			request,
		)
	}

	return request, nil
}

func replyBundleControl(
	ctx context.Context,
	conn net.Conn,
	request *openflow15.BundleCtrl,
	kind uint16,
) error {
	reply := openflow15.NewBundleCtrl(request.BundleId, kind, request.Flags)
	reply.Xid = request.Xid

	return sendOpenFlow(ctx, conn, reply)
}

func rejectBundleMessage(ctx context.Context, conn net.Conn, xid uint32) error {
	reply := openflow15.NewErrorMsg()
	reply.Xid = xid
	reply.Type = openflow15.ET_BUNDLE_FAILED
	reply.Code = 1

	return sendOpenFlow(ctx, conn, reply)
}
