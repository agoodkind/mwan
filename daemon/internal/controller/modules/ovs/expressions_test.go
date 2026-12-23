//go:build cgo

package ovs

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func TestOrderedActionsAndNestedGroups(t *testing.T) {
	actions := []ovsconfig.Action{
		{ID: 99, SetField: &ovsconfig.SetField{IPv4Src: "192.0.2.1"}},
		{ID: 1, SetField: &ovsconfig.SetField{IPv4Src: "192.0.2.2"}},
		{
			ID: 2,
			Clone: &ovsconfig.CloneAction{
				Actions: []ovsconfig.Action{
					{ID: 1, Group: new(uint32(17))},
					{ID: 2, Group: new(uint32(18))},
				},
			},
		},
	}
	wire, err := marshalActionFields(instructionExpression, actions, nil)
	if err != nil {
		t.Fatal(err)
	}

	if len(wire) != 1 {
		t.Fatalf("expected one apply-actions instruction, got %x", wire)
	}

	first := bytes.Index(wire[0], []byte{192, 0, 2, 1})
	second := bytes.Index(wire[0], []byte{192, 0, 2, 2})
	if first < 0 || second <= first ||
		!bytes.Contains(wire[0][second:], []byte{0x6d, 0x77, 0, 17}) ||
		!bytes.Contains(wire[0][second:], []byte{0x6d, 0x77, 0, 18}) {
		t.Fatalf("unexpected ordered action bytes %x", wire)
	}
}

func TestFlowMatchPrerequisites(t *testing.T) {
	for _, test := range []struct {
		name  string
		match *ovsconfig.Match
		field string
	}{
		{
			name:  "missing IPv4 protocol",
			match: &ovsconfig.Match{IPv4Dst: "192.0.2.0/24"},
			field: "nw_dst",
		},
		{
			name:  "transport port without transport protocol",
			match: &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP, TPDst: new(uint16(8053))},
			field: "tp_dst",
		},
		{
			name:  "ip-proto without IP version",
			match: &ovsconfig.Match{IPProto: new(uint8(17)), TPSrc: new(uint16(8053))},
			field: "ip_proto",
		},
		{
			name:  "ICMPv4 field with ICMPv6 protocol",
			match: &ovsconfig.Match{Protocol: ovsconfig.ProtocolICMP6, ICMPType: new(uint8(129))},
			field: "icmp_type",
		},
		{
			name:  "IPv4 protocol with destination prefix",
			match: &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP, IPv4Dst: "192.0.2.0/24"},
			field: "",
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				rule := ovsconfig.Flow{Name: "destination", Match: test.match}
				config := ovsconfig.Config{
					OpenFlow: &ovsconfig.OpenFlowConfig{
						Flows: []ovsconfig.Flow{rule},
					},
				}
				err := validateExpressions(t.Context(), config)
				if test.field != "" {
					if !errors.Is(err, errExpression) ||
						!strings.Contains(err.Error(), `rule "destination"`) ||
						!strings.Contains(err.Error(), "match field "+test.field) {
						t.Fatalf(
							"validateExpressions error = %v, want the prerequisite error for %s",
							err,
							test.field,
						)
					}

					return
				}

				if err != nil {
					t.Fatal(err)
				}

				flow, err := marshalFlow(t.Context(), rule, nil)
				if err != nil {
					t.Fatal(err)
				}

				wire, err := flow.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}

				maskedDestination := []byte{192, 0, 2, 0, 255, 255, 255, 0}
				if !bytes.Contains(wire, maskedDestination) {
					t.Fatalf("unexpected destination match in %x", wire)
				}
			},
		)
	}
}

func TestBucketActionSet(t *testing.T) {
	ct := ovsconfig.Action{
		ID: 1,
		CT: &ovsconfig.CTAction{
			Commit: true,
			NAT:    &ovsconfig.CTNAT{Direction: "src", Address: "192.0.2.1"},
		},
	}
	output := ovsconfig.Action{ID: 2, Output: "wan0"}
	queue := ovsconfig.Action{ID: 3, SetQueue: new(uint32(1))}
	numbers := map[string]uint32{"wan0": 5}

	for _, test := range []struct {
		name    string
		actions []ovsconfig.Action
		wantErr string
	}{
		{"output omits CT", []ovsconfig.Action{ct, output}, "omits configured actions"},
		{"CT alone", []ovsconfig.Action{ct}, ""},
		{
			"output after queue at execution",
			[]ovsconfig.Action{output, queue},
			"set_queue:1,output:wan0",
		},
		{"queue before output", []ovsconfig.Action{queue, output}, ""},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				group := ovsconfig.Group{
					ID:      7,
					Type:    ovsconfig.GroupAll,
					Buckets: []ovsconfig.Bucket{{ID: 3, Actions: test.actions}},
				}
				compiled, err := compileGroup(t.Context(), group, numbers)
				if test.wantErr != "" {
					if !errors.Is(err, errExpression) ||
						!strings.Contains(err.Error(), "group 7 bucket 3") ||
						!strings.Contains(err.Error(), test.wantErr) {
						t.Fatalf("compileGroup error = %v, want %q", err, test.wantErr)
					}

					return
				}

				if err != nil {
					t.Fatal(err)
				}

				if got := len(compiled.Buckets[0].Actions); got != len(test.actions) {
					t.Fatalf("compileGroup encoded %d actions, want %d", got, len(test.actions))
				}
			},
		)
	}
}

func TestFlowApplyActionsRetainsCTAndOutput(t *testing.T) {
	rule := ovsconfig.Flow{
		Name:  "tracked",
		Match: &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
		Actions: []ovsconfig.Action{
			{
				ID: 1,
				CT: &ovsconfig.CTAction{
					Commit: true,
					NAT:    &ovsconfig.CTNAT{Direction: "src", Address: "192.0.2.1"},
				},
			},
			{ID: 2, Output: "wan0"},
		},
	}
	flow, err := marshalFlow(t.Context(), rule, map[string]uint32{"wan0": 5})
	if err != nil {
		t.Fatal(err)
	}

	wire, err := flow.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	nat := bytes.Index(wire, []byte{192, 0, 2, 1})
	output := []byte{0, 0, 0, 16, 0, 0, 0, 5}
	if nat < 0 || !bytes.Contains(wire[nat:], output) {
		t.Fatalf("expected CT with NAT followed by output to port 5 in %x", wire)
	}
}

func TestInstructionWireBytes(t *testing.T) {
	actions := []ovsconfig.Action{
		{ID: 1, SetField: &ovsconfig.SetField{IPv4Src: "203.0.113.45"}},
		{ID: 2, GotoTable: new(uint8(1))},
	}

	wire, err := marshalActionFields(instructionExpression, actions, nil)
	if err != nil {
		t.Fatal(err)
	}

	want := []byte{
		0,
		4,
		0,
		24,
		0,
		0,
		0,
		0,
		0,
		25,
		0,
		16,
		0x80,
		0,
		22,
		4,
		203,
		0,
		113,
		45,
		0,
		0,
		0,
		0,
		0,
		1,
		0,
		8,
		1,
		0,
		0,
		0,
	}
	var flat []byte

	for _, entry := range wire {
		flat = append(flat, entry...)
	}

	if !bytes.Equal(flat, want) {
		t.Fatalf("marshalActionFields returned %x, want %x", flat, want)
	}
}

func TestInspectActionsIgnoresAllTablesSentinel(t *testing.T) {
	ports := map[string]uint32{"wan0": 5}

	for _, test := range []struct {
		name             string
		kind             expressionType
		bucket           bool
		expression       string
		wantTables       []uint8
		wantCurrentTable bool
	}{
		{
			name:       "conntrack commit instruction without recirculation table",
			kind:       instructionExpression,
			bucket:     false,
			expression: "ct(commit)",
			wantTables: nil,
		},
		{
			name:       "conntrack commit bucket action without recirculation table",
			kind:       bucketExpression,
			bucket:     true,
			expression: "ct(commit)",
			wantTables: nil,
		},
		{
			name:       "conntrack commit instruction with recirculation table",
			kind:       instructionExpression,
			bucket:     false,
			expression: "ct(commit,table=12)",
			wantTables: []uint8{12},
		},
		{
			name:       "tableless resubmit instruction",
			kind:       instructionExpression,
			bucket:     false,
			expression: "resubmit(wan0,)",
			wantTables: nil,
		},
		{
			name:             "tableless resubmit bucket action",
			kind:             bucketExpression,
			bucket:           true,
			expression:       "resubmit(wan0,)",
			wantTables:       nil,
			wantCurrentTable: true,
		},
		{
			name:             "explicit table resubmit bucket action",
			kind:             bucketExpression,
			bucket:           true,
			expression:       "resubmit(wan0,14)",
			wantTables:       []uint8{14},
			wantCurrentTable: false,
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				wire, err := marshalText(test.kind, test.expression, ports)
				if err != nil {
					t.Fatalf("marshalText(%q): %v", test.expression, err)
				}

				var tables [256]byte
				program, err := inspectActions(wire, test.bucket, &tables)
				if err != nil {
					t.Fatalf("inspectActions(%q): %v", test.expression, err)
				}

				if tables[255] != 0 {
					t.Fatalf("inspectActions(%q) marked OFPTT_ALL (255)", test.expression)
				}

				var want [256]byte

				for _, tableID := range test.wantTables {
					want[tableID] = 1
				}

				if tables != want {
					t.Fatalf("tables = %v, want %v", tables, want)
				}

				if program.currentTable != test.wantCurrentTable {
					t.Fatalf("currentTable = %t", program.currentTable)
				}
			},
		)
	}
}

func TestValidateFlowWireChecksBufferLength(t *testing.T) {
	rule := ovsconfig.Flow{
		Name:    "valid",
		Match:   &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
		Actions: []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
	}
	flow, err := marshalFlow(t.Context(), rule, nil)
	if err != nil {
		t.Fatal(err)
	}

	validWire, err := flow.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name string
		wire []byte
	}{
		{"empty buffer", nil},
		{"short OpenFlow header", validWire[:4]},
		{"truncated FlowMod payload", validWire[:len(validWire)-4]},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				err := validateFlowWire(test.wire)
				if !errors.Is(err, errExpression) {
					t.Fatalf("error = %v, want errExpression", err)
				}
			},
		)
	}
}

func TestRejectInvalidExpressions(t *testing.T) {
	var invalid ovsconfig.Flow
	invalid.Name = "rewrite-without-ip"
	invalid.Actions = []ovsconfig.Action{
		{ID: 1, SetField: &ovsconfig.SetField{IPv4Src: "203.0.113.45"}},
	}
	if _, err := compileFlows(t.Context(), []ovsconfig.Flow{invalid}, nil); err == nil ||
		!strings.Contains(
			err.Error(),
			invalid.Name,
		) || !strings.Contains(err.Error(), "MATCH_INCONSISTENT") {
		t.Fatalf("expected named inconsistent match error, got %v", err)
	}

	for _, match := range []*ovsconfig.Match{
		{Protocol: "bogus"},
		{VLANID: new(uint16(4095))},
		{InPort: "not-a-port"},
		{InPort: "p0,cookie=0"},
	} {
		if _, err := marshalMatchFields(match, nil); err == nil {
			t.Errorf("accepted match %+v", match)
		}
	}

	for _, action := range []ovsconfig.Action{
		{ID: 1, Output: "1),output(2"},
		{ID: 1, Group: new(uint32(65536))},
		{ID: 1},
		{ID: 1, Output: "wan0", Drop: &ovsconfig.Presence{}},
	} {
		if _, err := marshalActionFields(
			instructionExpression,
			[]ovsconfig.Action{action},
			nil,
		); err == nil {
			t.Errorf("accepted action %+v", action)
		}
	}
}

func TestCompileFlowsRejectsDuplicateSwitchMatches(t *testing.T) {
	var first, second ovsconfig.Flow
	first.Name = "discard"
	first.Priority = 100
	first.Match = &ovsconfig.Match{
		EthType: new(uint16(0x0800)),
		InPort:  "lan",
	}
	second.Name = "forward"
	second.Priority = first.Priority
	second.Match = &ovsconfig.Match{
		InPort:   "lan",
		Protocol: ovsconfig.ProtocolIP,
	}
	second.Actions = []ovsconfig.Action{{ID: 1, Output: "wan"}}

	ports := map[string]uint32{"lan": 1, "wan": 2}
	_, err := compileFlows(t.Context(), []ovsconfig.Flow{first, second}, ports)
	if !errors.Is(err, errDuplicateFlow) || !strings.Contains(err.Error(), second.Name) {
		t.Fatalf("expected duplicate rule %q, got %v", second.Name, err)
	}

	second.Priority++
	if _, err := compileFlows(
		t.Context(),
		[]ovsconfig.Flow{first, second},
		ports,
	); err != nil {
		t.Fatalf("rules with different priorities: %v", err)
	}
}

func TestCompileFlowsRejectsCollidingRuleCookies(t *testing.T) {
	rules := []ovsconfig.Flow{
		{Name: "wan-1f12547414d7f8ec", Priority: 10},
		{Name: "wan-4796b608b453eb1a", Priority: 20},
	}
	flows, err := compileFlows(t.Context(), rules, nil)
	if err == nil || len(flows) != 0 || !strings.Contains(err.Error(), "cookie conflict") {
		t.Fatalf("compile rules with colliding cookies: flows=%v, err=%v", flows, err)
	}
}

func TestBridgePortNumbers(t *testing.T) {
	number := 2
	ports := []*portRow{
		{UUID: "p1", Interfaces: []string{"i1"}},
		{UUID: "p2", Interfaces: []string{"i2"}},
	}
	interfaces := []*interfaceRow{
		{UUID: "i1", Name: "lan", OpenFlow: &number},
		{UUID: "i2", Name: "wan", OpenFlow: &number},
	}
	configured := []ovsconfig.Port{{Name: "lan"}, {Name: "wan"}}

	for index, name := range []string{"lan", "wan"} {
		bridge := &bridgeRow{Ports: []string{ports[index].UUID}}
		numbers := bridgePortNumbers(bridge, ports, interfaces, configured)
		if len(numbers) != 1 || numbers[name] != 2 {
			t.Fatalf("bridge with port %s resolved %v", name, numbers)
		}
	}
}
