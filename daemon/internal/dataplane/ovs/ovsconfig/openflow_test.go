package ovsconfig_test

// Typed OpenFlow helper tests confirm that JSON decoding of frame sizes, deep
// copying of matches and actions, and choice-cardinality counters isolate state
// and reject invalid values.
//
// Example:
//
//	Input:  FrameSize JSON "1500" or "${link-mtu:wan0}"
//	Output: decoded FrameSize struct with Bytes or LinkMTU populated

import (
	"encoding/json"
	"testing"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func TestFrameSizeJSONRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run(
		"numeric bytes",
		func(t *testing.T) {
			t.Parallel()

			var size ovsconfig.FrameSize
			if err := json.Unmarshal([]byte("1514"), &size); err != nil {
				t.Fatalf("unmarshal numeric frame size: %v", err)
			}

			if size.Bytes != 1514 || size.LinkMTU != "" {
				t.Fatalf("got %+v, want Bytes=1514 LinkMTU=''", size)
			}

			encoded, err := json.Marshal(size)
			if err != nil {
				t.Fatalf("marshal numeric frame size: %v", err)
			}

			if string(encoded) != "1514" {
				t.Fatalf("encoded = %s, want 1514", encoded)
			}
		},
	)

	t.Run(
		"link-mtu placeholder",
		func(t *testing.T) {
			t.Parallel()

			var size ovsconfig.FrameSize
			if err := json.Unmarshal([]byte(`"${link-mtu:wan0}"`), &size); err != nil {
				t.Fatalf("unmarshal placeholder frame size: %v", err)
			}

			if size.Bytes != 0 || size.LinkMTU != "${link-mtu:wan0}" {
				t.Fatalf("got %+v, want LinkMTU=${link-mtu:wan0}", size)
			}

			encoded, err := json.Marshal(size)
			if err != nil {
				t.Fatalf("marshal placeholder frame size: %v", err)
			}

			if string(encoded) != `"${link-mtu:wan0}"` {
				t.Fatalf("encoded = %s, want placeholder string", encoded)
			}
		},
	)

	for _, raw := range []string{"0", "65536", `""`, "true", "{}"} {
		t.Run(
			"reject "+raw,
			func(t *testing.T) {
				t.Parallel()

				var size ovsconfig.FrameSize
				if err := json.Unmarshal([]byte(raw), &size); err == nil {
					t.Fatalf("unmarshal %s succeeded (%+v), want error", raw, size)
				}
			},
		)
	}
}

func TestMatchCopyIsolatesState(t *testing.T) {
	t.Parallel()

	var nilMatch *ovsconfig.Match
	if nilMatch.Copy() != nil {
		t.Fatal("nil Match.Copy() returned non-nil")
	}

	if !nilMatch.IsEmpty() {
		t.Fatal("nil Match.IsEmpty() returned false")
	}

	empty := &ovsconfig.Match{}
	if !empty.IsEmpty() {
		t.Fatal("zero Match.IsEmpty() returned false")
	}

	original := &ovsconfig.Match{
		InPort:       "wan0",
		Protocol:     ovsconfig.ProtocolTCP6,
		VLANID:       new(uint16(200)),
		EthType:      new(uint16(0x86dd)),
		IPProto:      new(uint8(6)),
		IPDSCP:       new(uint8(46)),
		TPSrc:        new(uint16(443)),
		TPDst:        new(uint16(8443)),
		ICMPType:     new(uint8(8)),
		ICMPCode:     new(uint8(0)),
		ICMPv6Type:   new(uint8(128)),
		ICMPv6Code:   new(uint8(0)),
		ARPOp:        new(uint16(1)),
		CTState:      &ovsconfig.CTState{Trk: new(true), Est: new(false)},
		CTMark:       new(uint32(7)),
		CTMarkMask:   new(uint32(0xff)),
		CTZone:       new(uint16(10)),
		TunnelID:     new(uint64(42)),
		TunnelIDMask: new(uint64(0xffff)),
		Metadata:     new(uint64(9)),
		MetadataMask: new(uint64(0xff)),
		Registers: []ovsconfig.RegisterMatch{
			{Index: 0, Value: 1, Mask: new(uint32(0x1))},
		},
	}

	if original.IsEmpty() {
		t.Fatal("populated Match.IsEmpty() returned true")
	}

	copied := original.Copy()
	*copied.VLANID = 300
	*copied.CTState.Trk = false
	*copied.CTMark = 99
	*copied.TunnelID = 99
	copied.Registers[0].Value = 5
	*copied.Registers[0].Mask = 0xf

	if *original.VLANID != 200 || !*original.CTState.Trk || *original.CTMark != 7 ||
		*original.TunnelID != 42 || original.Registers[0].Value != 1 ||
		*original.Registers[0].Mask != 0x1 {
		t.Fatalf("mutating Match copy altered original: %+v", original)
	}
}

func TestActionCopyAndCounts(t *testing.T) {
	t.Parallel()

	actions := []ovsconfig.Action{
		{
			ID: 1,
			PushVLAN: &ovsconfig.PushVLAN{
				VLANID:    200,
				EtherType: ovsconfig.VLANEtherType8021Q,
			},
		},
		{
			ID: 2,
			SetField: &ovsconfig.SetField{
				Register: &ovsconfig.RegisterWrite{Index: 3, Value: 1, Mask: new(uint32(1))},
			},
		},
		{ID: 3, Resubmit: &ovsconfig.Resubmit{InPort: "wan0", Table: new(uint8(10))}},
		{ID: 4, GotoTable: new(uint8(20))},
		{ID: 5, Group: new(uint32(7))},
		{
			ID: 6,
			CT: &ovsconfig.CTAction{
				Commit: true,
				Zone:   new(uint16(12)),
				Table:  new(uint8(15)),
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
							CTMark: &ovsconfig.MaskedUint32{Value: 2, Mask: new(uint32(0xf))},
						},
					},
				},
			},
		},
		{
			ID: 7,
			CheckPktLarger: &ovsconfig.CheckPktLarger{
				Bytes:    ovsconfig.FrameSize{Bytes: 1514},
				Register: 0,
				Bit:      0,
			},
		},
		{
			ID: 8,
			Clone: &ovsconfig.CloneAction{
				Actions: []ovsconfig.Action{{ID: 1, Output: "wan0"}},
			},
		},
		{
			ID: 9,
			Learn: &ovsconfig.LearnAction{
				Table:       30,
				Priority:    new(uint16(100)),
				IdleTimeout: new(uint16(60)),
				Cookie:      new(uint64(0x1234)),
				Limit:       new(uint32(256)),
				Match:       []ovsconfig.LearnMatch{{Field: ovsconfig.LearnFieldEthSrc}},
				Load: []ovsconfig.LearnLoad{
					{Field: ovsconfig.LearnFieldReg0, Value: "1"},
				},
			},
		},
		{ID: 10, SetQueue: new(uint32(4))},
		{ID: 11, Controller: &ovsconfig.Controller{MaxLen: new(uint16(128)), ID: new(uint16(1))}},
		{
			ID: 12,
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
	}

	copied := ovsconfig.CloneActions(actions)
	copied[0].PushVLAN.VLANID = 999
	*copied[1].SetField.Register.Mask = 0xff
	*copied[2].Resubmit.Table = 99
	*copied[3].GotoTable = 99
	*copied[4].Group = 99
	*copied[5].CT.NAT.PortMin = 2048
	copied[5].CT.Exec[0].SetField.CTMark.Value = 99
	copied[6].CheckPktLarger.Bytes.Bytes = 9000
	copied[7].Clone.Actions[0].Output = "lan0"
	*copied[8].Learn.Priority = 500
	*copied[9].SetQueue = 99
	*copied[10].Controller.MaxLen = 256
	*copied[11].NAT64.Zone = 99
	*copied[11].NAT64.PortMin = 50000

	if actions[0].PushVLAN.VLANID != 200 || *actions[1].SetField.Register.Mask != 1 ||
		*actions[2].Resubmit.Table != 10 || *actions[3].GotoTable != 20 ||
		*actions[4].Group != 7 || *actions[5].CT.NAT.PortMin != 1024 ||
		actions[5].CT.Exec[0].SetField.CTMark.Value != 2 ||
		actions[6].CheckPktLarger.Bytes.Bytes != 1514 ||
		actions[7].Clone.Actions[0].Output != "wan0" || *actions[8].Learn.Priority != 100 ||
		*actions[9].SetQueue != 4 || *actions[10].Controller.MaxLen != 128 ||
		*actions[11].NAT64.Zone != 11 || *actions[11].NAT64.PortMin != 40000 {
		t.Fatal("mutating cloned actions altered originals")
	}

	if got := (ovsconfig.Action{}).OperationCount(); got != 0 {
		t.Fatalf("empty Action.OperationCount() = %d, want 0", got)
	}

	twoOps := ovsconfig.Action{Output: "wan0", Drop: &ovsconfig.Presence{}}
	if got := twoOps.OperationCount(); got != 2 {
		t.Fatalf("two-op Action.OperationCount() = %d, want 2", got)
	}

	var nilField *ovsconfig.SetField
	if got := nilField.TargetCount(); got != 0 {
		t.Fatalf("nil SetField.TargetCount() = %d, want 0", got)
	}

	twoTargets := &ovsconfig.SetField{IPv4Src: "192.0.2.1", IPv4Dst: "192.0.2.2"}
	if got := twoTargets.TargetCount(); got != 2 {
		t.Fatalf("two-target SetField.TargetCount() = %d, want 2", got)
	}
}
