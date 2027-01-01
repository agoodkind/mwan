//go:build cgo

package ovs_test

// Exported OpenFlow validation tests drive typed match fields and action
// choices through ovs.Setup and libopenvswitch wire compilation.
//
// Example:
//
//	Input:  ovsconfig.Config with typed push-vlan, ct, clone, and learn flows
//	Output: Setup passes OpenFlow compilation and fails only at socket dial

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func testOVSConfig(t *testing.T, flows []ovsconfig.Flow) ovsconfig.Config {
	t.Helper()

	return ovsconfig.Config{
		Socket:        filepath.Join(t.TempDir(), "missing-db.sock"),
		TimeoutMillis: 1000,
		Bridge:        "br-typed",
		DatapathType:  "netdev",
		Ports: []ovsconfig.Port{
			{Name: "lan0", Type: "system"},
			{Name: "wan0", Type: "system"},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Socket:              filepath.Join(t.TempDir(), "missing-of.mgmt"),
			UpdateTimeoutMillis: 1000,
			ReconnectMaxMillis:  1000,
			Flows:               flows,
		},
	}
}

func TestSetupCompilesAllTypedMatchesAndActions(t *testing.T) {
	t.Parallel()

	flows := []ovsconfig.Flow{
		{
			Name:     "vlan-push-and-mac-rewrite",
			Table:    0,
			Priority: 200,
			Match: &ovsconfig.Match{
				InPort:     "lan0",
				Protocol:   ovsconfig.ProtocolIP,
				EthSrc:     "02:00:00:00:00:01",
				EthSrcMask: "ff:ff:ff:00:00:00",
				IPv4Src:    "10.0.0.0/24",
				IPDSCP:     new(uint8(46)),
			},
			Actions: []ovsconfig.Action{
				{ID: 1, DecTTL: &ovsconfig.Presence{}},
				{ID: 2, SetEthSrc: "02:00:00:00:00:10"},
				{ID: 3, SetEthDst: "02:00:00:00:00:20"},
				{ID: 4, PushVLAN: &ovsconfig.PushVLAN{VLANID: 200}},
				{ID: 5, SetQueue: new(uint32(1))},
				{ID: 6, Output: "wan0"},
			},
		},
		{
			Name:     "qinq-and-strip-vlan",
			Table:    0,
			Priority: 190,
			Match: &ovsconfig.Match{
				InPort:   "wan0",
				VLANID:   new(uint16(200)),
				Protocol: ovsconfig.ProtocolIPv6,
				IPv6Dst:  "2001:db8:1::/64",
			},
			Actions: []ovsconfig.Action{
				{ID: 1, StripVLAN: &ovsconfig.Presence{}},
				{
					ID: 2,
					PushVLAN: &ovsconfig.PushVLAN{
						VLANID:    300,
						EtherType: ovsconfig.VLANEtherType8021A,
					},
				},
				{ID: 3, Output: "lan0"},
			},
		},
		{
			Name:     "ct-nat-and-exec",
			Table:    1,
			Priority: 150,
			Match: &ovsconfig.Match{
				InPort:   "lan0",
				Protocol: ovsconfig.ProtocolTCP,
				TPSrc:    new(uint16(10000)),
				TPDst:    new(uint16(443)),
				CTState:  &ovsconfig.CTState{Trk: new(true), New: new(true)},
			},
			Actions: []ovsconfig.Action{
				{
					ID: 1,
					CT: &ovsconfig.CTAction{
						Commit: true,
						Zone:   new(uint16(10)),
						NAT: &ovsconfig.CTNAT{
							Direction: "src",
							Address:   "192.0.2.1",
							PortMin:   new(uint16(1024)),
							PortMax:   new(uint16(65535)),
						},
						Exec: []ovsconfig.Action{
							{
								ID: 1,
								SetField: &ovsconfig.SetField{
									CTMark: &ovsconfig.MaskedUint32{Value: 1},
								},
							},
						},
					},
				},
				{ID: 2, Output: "wan0"},
			},
		},
		{
			Name:     "metadata-registers-tunnel-and-resubmit",
			Table:    2,
			Priority: 100,
			Match: &ovsconfig.Match{
				Protocol:     ovsconfig.ProtocolUDP6,
				CTMark:       new(uint32(1)),
				CTMarkMask:   new(uint32(0xf)),
				CTZone:       new(uint16(10)),
				TunnelID:     new(uint64(42)),
				TunnelIDMask: new(uint64(0xff)),
				Metadata:     new(uint64(7)),
				MetadataMask: new(uint64(0xff)),
				Registers: []ovsconfig.RegisterMatch{
					{Index: 0, Value: 1, Mask: new(uint32(1))},
				},
			},
			Actions: []ovsconfig.Action{
				{ID: 1, SetField: &ovsconfig.SetField{IPv6Src: "2001:db8:123:456::/64"}},
				{ID: 2, SetField: &ovsconfig.SetField{TunnelID: new(uint64(99))}},
				{
					ID: 3,
					SetField: &ovsconfig.SetField{
						Metadata: &ovsconfig.MaskedUint64{Value: 8, Mask: new(uint64(0xff))},
					},
				},
				{
					ID: 4,
					SetField: &ovsconfig.SetField{
						Register: &ovsconfig.RegisterWrite{Index: 1, Value: 5},
					},
				},
				{ID: 5, Resubmit: &ovsconfig.Resubmit{Table: new(uint8(3))}},
			},
		},
		{
			Name:     "check-pkt-larger-and-goto-table",
			Table:    3,
			Priority: 100,
			Match: &ovsconfig.Match{
				Protocol:   ovsconfig.ProtocolICMP6,
				ICMPv6Type: new(uint8(128)),
				ICMPv6Code: new(uint8(0)),
			},
			Actions: []ovsconfig.Action{
				{
					ID: 1,
					CheckPktLarger: &ovsconfig.CheckPktLarger{
						Bytes:    ovsconfig.FrameSize{Bytes: 1514},
						Register: 0,
						Bit:      0,
					},
				},
				{ID: 2, GotoTable: new(uint8(4))},
			},
		},
		{
			Name:     "clone-learn-and-controller",
			Table:    4,
			Priority: 100,
			Match: &ovsconfig.Match{
				InPort:   "lan0",
				Protocol: ovsconfig.ProtocolARP,
				ARPOp:    new(uint16(1)),
				ARPSPA:   "192.0.2.10",
				ARPTPA:   "192.0.2.1",
			},
			Actions: []ovsconfig.Action{
				{
					ID: 1,
					Clone: &ovsconfig.CloneAction{
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan0"}},
					},
				},
				{
					ID: 2,
					Learn: &ovsconfig.LearnAction{
						Table:         10,
						Priority:      new(uint16(100)),
						IdleTimeout:   new(uint16(30)),
						DeleteLearned: true,
						Match: []ovsconfig.LearnMatch{
							{
								Field:     ovsconfig.LearnFieldEthDst,
								FromField: ovsconfig.LearnFieldEthSrc,
							},
						},
						OutputField: ovsconfig.LearnFieldInPort,
					},
				},
				{ID: 3, Controller: &ovsconfig.Controller{MaxLen: new(uint16(128))}},
			},
		},
		{
			Name:     "icmpv4-drop",
			Table:    5,
			Priority: 100,
			Match: &ovsconfig.Match{
				Protocol: ovsconfig.ProtocolICMP,
				ICMPType: new(uint8(8)),
				ICMPCode: new(uint8(0)),
			},
			Actions: []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
		},
		{
			Name:     "nat64-siit-6to4",
			Table:    6,
			Priority: 100,
			Match: &ovsconfig.Match{
				Protocol: ovsconfig.ProtocolIPv6,
				IPv6Dst:  "64:ff9b::/96",
			},
			Actions: []ovsconfig.Action{
				{
					ID: 1,
					NAT64: &ovsconfig.NAT64Action{
						Mode:       ovsconfig.NAT64ModeSIIT,
						Direction:  ovsconfig.NAT64Dir6To4,
						Prefix:     "64:ff9b::/96",
						SourceIPv4: "10.240.65.2",
					},
				},
				{ID: 2, Output: "wan0"},
			},
		},
		{
			Name:     "nat64-siit-4to6",
			Table:    6,
			Priority: 100,
			Match: &ovsconfig.Match{
				Protocol: ovsconfig.ProtocolIP,
				IPv4Dst:  "10.240.65.2/32",
			},
			Actions: []ovsconfig.Action{
				{
					ID: 1,
					NAT64: &ovsconfig.NAT64Action{
						Mode:            ovsconfig.NAT64ModeSIIT,
						Direction:       ovsconfig.NAT64Dir4To6,
						Prefix:          "64:ff9b::/96",
						DestinationIPv6: "fd00:10::2",
					},
				},
				{ID: 2, Output: "lan0"},
			},
		},
		{
			Name:     "nat64-pool-6to4",
			Table:    7,
			Priority: 100,
			Match: &ovsconfig.Match{
				Protocol: ovsconfig.ProtocolIPv6,
				IPv6Dst:  "64:ff9b::/96",
			},
			Actions: []ovsconfig.Action{
				{
					ID: 1,
					NAT64: &ovsconfig.NAT64Action{
						Mode:      ovsconfig.NAT64ModePool,
						Direction: ovsconfig.NAT64Dir6To4,
						Prefix:    "64:ff9b::/96",
						Zone:      new(uint16(10)),
						PoolStart: "10.240.65.1",
						PoolEnd:   "10.240.65.254",
					},
				},
				{ID: 2, Output: "wan0"},
			},
		},
		{
			Name:     "nat64-pool-4to6",
			Table:    7,
			Priority: 100,
			Match: &ovsconfig.Match{
				Protocol: ovsconfig.ProtocolIP,
				IPv4Dst:  "10.240.65.0/24",
			},
			Actions: []ovsconfig.Action{
				{
					ID: 1,
					NAT64: &ovsconfig.NAT64Action{
						Mode:      ovsconfig.NAT64ModePool,
						Direction: ovsconfig.NAT64Dir4To6,
						Prefix:    "64:ff9b::/96",
						Zone:      new(uint16(10)),
					},
				},
				{ID: 2, Output: "lan0"},
			},
		},
		{
			Name:     "nat64-bib-6to4",
			Table:    8,
			Priority: 100,
			Match: &ovsconfig.Match{
				Protocol: ovsconfig.ProtocolIPv6,
				IPv6Dst:  "64:ff9b::/96",
			},
			Actions: []ovsconfig.Action{
				{
					ID: 1,
					NAT64: &ovsconfig.NAT64Action{
						Mode:      ovsconfig.NAT64ModeBIB,
						Direction: ovsconfig.NAT64Dir6To4,
						Prefix:    "64:ff9b::/96",
						Zone:      new(uint16(11)),
						PoolStart: "203.0.113.10",
						PoolEnd:   "203.0.113.10",
						PortMin:   new(uint16(40000)),
						PortMax:   new(uint16(49999)),
					},
				},
				{ID: 2, Output: "wan0"},
			},
		},
		{
			Name:     "nat64-bib-4to6",
			Table:    8,
			Priority: 100,
			Match: &ovsconfig.Match{
				Protocol: ovsconfig.ProtocolIP,
				IPv4Dst:  "203.0.113.10/32",
			},
			Actions: []ovsconfig.Action{
				{
					ID: 1,
					NAT64: &ovsconfig.NAT64Action{
						Mode:      ovsconfig.NAT64ModeBIB,
						Direction: ovsconfig.NAT64Dir4To6,
						Prefix:    "64:ff9b::/96",
						Zone:      new(uint16(11)),
					},
				},
				{ID: 2, Output: "lan0"},
			},
		},
	}

	err := ovs.Setup(t.Context(), testOVSConfig(t, flows), nil)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Setup returned %v, want socket dial error after OpenFlow compilation", err)
	}
}

func TestSetupRejectsInvalidTypedMatchesAndActions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		flow ovsconfig.Flow
		want string
	}{
		{
			name: "vlan-id zero",
			flow: ovsconfig.Flow{
				Name:     "bad-vlan",
				Priority: 100,
				Match:    &ovsconfig.Match{VLANID: new(uint16(0))},
				Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
			},
			want: "vlan-id 0 out of range",
		},
		{
			name: "unknown protocol",
			flow: ovsconfig.Flow{
				Name:     "bad-proto",
				Priority: 100,
				Match:    &ovsconfig.Match{Protocol: "sctp"},
				Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
			},
			want: "unknown OpenFlow protocol keyword",
		},
		{
			name: "empty ct-state",
			flow: ovsconfig.Flow{
				Name:     "bad-ct-state",
				Priority: 100,
				Match:    &ovsconfig.Match{CTState: &ovsconfig.CTState{}},
				Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
			},
			want: "empty ct-state",
		},
		{
			name: "duplicate register match",
			flow: ovsconfig.Flow{
				Name:     "dup-reg",
				Priority: 100,
				Match: &ovsconfig.Match{
					Registers: []ovsconfig.RegisterMatch{
						{Index: 2, Value: 1},
						{Index: 2, Value: 2},
					},
				},
				Actions: []ovsconfig.Action{{ID: 1, Output: "wan0"}},
			},
			want: "duplicate register reg2",
		},
		{
			name: "unsupported push-vlan ethertype",
			flow: ovsconfig.Flow{
				Name:     "bad-push-vlan",
				Priority: 100,
				Actions: []ovsconfig.Action{
					{
						ID:       1,
						PushVLAN: &ovsconfig.PushVLAN{VLANID: 200, EtherType: "0x0800"},
					},
				},
			},
			want: "unsupported push-vlan ethertype",
		},
		{
			name: "action with two operations",
			flow: ovsconfig.Flow{
				Name:     "two-ops",
				Priority: 100,
				Actions: []ovsconfig.Action{
					{ID: 1, Output: "wan0", Drop: &ovsconfig.Presence{}},
				},
			},
			want: "must set one operation",
		},
		{
			name: "unresolved link-mtu placeholder",
			flow: ovsconfig.Flow{
				Name:     "unresolved-mtu",
				Priority: 100,
				Actions: []ovsconfig.Action{
					{
						ID: 1,
						CheckPktLarger: &ovsconfig.CheckPktLarger{
							Bytes:    ovsconfig.FrameSize{LinkMTU: "${link-mtu:wan0}"},
							Register: 0,
							Bit:      0,
						},
					},
				},
			},
			want: "unresolved link-mtu placeholder",
		},
		{
			name: "empty clone action",
			flow: ovsconfig.Flow{
				Name:     "empty-clone",
				Priority: 100,
				Actions:  []ovsconfig.Action{{ID: 1, Clone: &ovsconfig.CloneAction{}}},
			},
			want: "empty clone action",
		},
		{
			name: "unknown port in output",
			flow: ovsconfig.Flow{
				Name:     "unknown-port",
				Priority: 100,
				Actions:  []ovsconfig.Action{{ID: 1, Output: "ghost0"}},
			},
			want: "compile OpenFlow rule",
		},
		{
			name: "nat64 invalid mode",
			flow: ovsconfig.Flow{
				Name:     "bad-nat64-mode",
				Priority: 100,
				Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIPv6},
				Actions: []ovsconfig.Action{
					{
						ID: 1,
						NAT64: &ovsconfig.NAT64Action{
							Mode:      "unknown",
							Direction: ovsconfig.NAT64Dir6To4,
							Prefix:    "64:ff9b::/96",
						},
					},
				},
			},
			want: "invalid nat64 mode",
		},
		{
			name: "nat64 6to4 on ipv4 match fails libopenvswitch prerequisite",
			flow: ovsconfig.Flow{
				Name:     "bad-nat64-family",
				Priority: 100,
				Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
				Actions: []ovsconfig.Action{
					{
						ID: 1,
						NAT64: &ovsconfig.NAT64Action{
							Mode:       ovsconfig.NAT64ModeSIIT,
							Direction:  ovsconfig.NAT64Dir6To4,
							Prefix:     "64:ff9b::/96",
							SourceIPv4: "10.240.65.2",
						},
					},
				},
			},
			want: "compile OpenFlow rule",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				err := ovs.Setup(t.Context(), testOVSConfig(t, []ovsconfig.Flow{tc.flow}), nil)
				if err == nil || errors.Is(err, os.ErrNotExist) {
					t.Fatalf(
						"Setup(%s) error = %v, want compilation error %q",
						tc.name,
						err,
						tc.want,
					)
				}

				if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Setup(%s) error = %v, want substring %q", tc.name, err, tc.want)
				}
			},
		)
	}
}
