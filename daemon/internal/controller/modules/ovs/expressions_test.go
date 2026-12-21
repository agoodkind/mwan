//go:build cgo

package ovs

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/ovsconfig"
)

func TestOrderedActionsAndNestedGroups(t *testing.T) {
	actions := []ovsconfig.Action{
		{ID: 99, Name: "set_field", Argument: "192.0.2.1->ip_src"},
		{ID: 1, Name: "set_field", Argument: "192.0.2.2->ip_src"},
		{ID: 2, Name: "clone", Argument: "group:17,group:18"},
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
	destination := ovsconfig.Match{Field: "nw_dst", Value: "192.0.2.0/24"}
	ipv4 := ovsconfig.Match{Field: "ip"}

	for _, test := range []struct {
		name  string
		match []ovsconfig.Match
		field string
	}{
		{"missing IPv4 protocol", []ovsconfig.Match{destination}, "nw_dst"},
		{
			"transport alias without transport protocol",
			[]ovsconfig.Match{{Field: "ip"}, {Field: "tp_dst", Value: "8053"}},
			"tp_dst",
		},
		{
			"transport alias without IP version",
			[]ovsconfig.Match{{Field: "nw_proto", Value: "17"}, {Field: "tp_src", Value: "8053"}},
			"nw_proto",
		},
		{
			"incompatible transport",
			[]ovsconfig.Match{
				{Field: "udp"},
				{Field: "tcp_dst", Value: "443"},
			},
			"tcp_dst",
		},
		{
			"incompatible transport subfield",
			[]ovsconfig.Match{
				{Field: "udp"},
				{Field: "NXM_OF_TCP_DST[]", Value: "443"},
			},
			"NXM_OF_TCP_DST[]",
		},
		{"IPv4 protocol after destination", []ovsconfig.Match{destination, ipv4}, ""},
		{"wildcard destination", []ovsconfig.Match{{Field: "nw_dst", Value: "0.0.0.0/0"}}, ""},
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
				if bytes.Contains(wire, maskedDestination) != (len(test.match) == 2) {
					t.Fatalf("unexpected destination match in %x", wire)
				}
			},
		)
	}
}

func TestFlowTransportPortAliases(t *testing.T) {
	for _, test := range []struct {
		protocol string
		source   string
		target   string
	}{
		{"udp", "udp_src", "udp_dst"},
		{"udp6", "udp_src", "udp_dst"},
		{"sctp", "sctp_src", "sctp_dst"},
	} {
		t.Run(
			test.protocol,
			func(t *testing.T) {
				canonical := ovsconfig.Flow{
					Name: "transport",
					Match: []ovsconfig.Match{
						{Field: test.protocol},
						{Field: test.source, Value: "8053"},
						{Field: test.target, Value: "8054"},
					},
				}
				aliases := canonical
				aliases.Match = []ovsconfig.Match{
					{Field: test.protocol},
					{Field: "tp_src", Value: "8053"},
					{Field: "tp_dst", Value: "8054"},
				}

				expected, err := marshalFlow(t.Context(), canonical, nil)
				if err != nil {
					t.Fatal(err)
				}

				actual, err := marshalFlow(t.Context(), aliases, nil)
				if err != nil {
					t.Fatal(err)
				}

				expectedWire, err := expected.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}

				actualWire, err := actual.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}

				if !bytes.Equal(actualWire[flowHeaderSize:], expectedWire[flowHeaderSize:]) {
					t.Fatalf(
						"transport aliases encoded match %x, want %x",
						actualWire[flowHeaderSize:],
						expectedWire[flowHeaderSize:],
					)
				}
			},
		)
	}
}

func TestFlowARPAndICMPAliases(t *testing.T) {
	arpAliases := []ovsconfig.Match{
		{Field: "nw_src", Value: "192.0.2.1"},
		{Field: "nw_dst", Value: "198.51.100.0/24"},
		{Field: "nw_proto", Value: "1"},
	}
	arpFields := []ovsconfig.Match{
		{Field: "arp_spa", Value: "192.0.2.1"},
		{Field: "arp_tpa", Value: "198.51.100.0/24"},
		{Field: "arp_op", Value: "1"},
	}

	for _, test := range []struct {
		protocol  string
		aliases   []ovsconfig.Match
		canonical []ovsconfig.Match
	}{
		{"arp", arpAliases, arpFields},
		{"rarp", arpAliases, arpFields},
		{
			"icmp",
			[]ovsconfig.Match{{Field: "tp_src", Value: "3/0xff"}, {Field: "tp_dst", Value: "4"}},
			[]ovsconfig.Match{{Field: "icmp_type", Value: "3"}, {Field: "icmp_code", Value: "4"}},
		},
		{
			"icmp6",
			[]ovsconfig.Match{{Field: "tp_src", Value: "129"}, {Field: "tp_dst", Value: "0"}},
			[]ovsconfig.Match{
				{Field: "icmpv6_type", Value: "129"},
				{Field: "icmpv6_code", Value: "0"},
			},
		},
	} {
		t.Run(
			test.protocol,
			func(t *testing.T) {
				protocol := ovsconfig.Match{Field: test.protocol}
				actual := compiledMatch(t, append([]ovsconfig.Match{protocol}, test.aliases...))
				expected := compiledMatch(t, append([]ovsconfig.Match{protocol}, test.canonical...))

				if !bytes.Equal(actual, expected) {
					t.Fatalf("aliases encoded match %x, want %x", actual, expected)
				}
			},
		)
	}
}

func TestFlowRejectsUnpreservedPredicates(t *testing.T) {
	ip := ovsconfig.Match{Field: "ip"}
	tcp := ovsconfig.Match{Field: "tcp"}
	udp := ovsconfig.Match{Field: "udp"}
	icmp := ovsconfig.Match{Field: "icmp"}
	icmp6 := ovsconfig.Match{Field: "icmp6"}

	for _, test := range []struct {
		name   string
		match  []ovsconfig.Match
		detail string
	}{
		{"conflicting shorthands", []ovsconfig.Match{tcp, udp}, "protocol shorthand tcp conflicts"},
		{
			"conflicting shorthand and field",
			[]ovsconfig.Match{tcp, {Field: "ip_proto", Value: "17"}},
			"protocol shorthand tcp conflicts",
		},
		{
			"conflicting transport alias",
			[]ovsconfig.Match{udp, {Field: "tp_dst", Value: "53"}, {Field: "udp_dst", Value: "54"}},
			"match field tp_dst conflicts",
		},
		{
			"wildcard removes an earlier constraint",
			[]ovsconfig.Match{udp, {Field: "tp_dst", Value: "53"}, {Field: "udp_dst", Value: "0/0"}},
			"match field tp_dst conflicts",
		},
		{
			"VLAN mask drops tag presence",
			[]ovsconfig.Match{{Field: "dl_vlan", Value: "0"}, {Field: "vlan_tci", Value: "0/0xfff"}},
			"match field dl_vlan conflicts",
		},
		{
			"untagged mask conflicts with tagged VLAN zero",
			[]ovsconfig.Match{
				{Field: "dl_vlan", Value: "0"},
				{Field: "vlan_tci", Value: "0/0x1fff"},
			},
			"match field dl_vlan conflicts",
		},
		{
			"broader mask removes bits",
			[]ovsconfig.Match{
				ip,
				{Field: "nw_dst", Value: "192.0.2.0/25"},
				{Field: "ip_dst", Value: "192.0.2.0/24"},
			},
			"match field nw_dst conflicts",
		},
		{
			"conflicting masks",
			[]ovsconfig.Match{
				ip,
				{Field: "nw_dst", Value: "192.0.2.0/24"},
				{Field: "ip_dst", Value: "192.0.3.0/24"},
			},
			"match field nw_dst conflicts",
		},
		{
			"conflicting subfields",
			[]ovsconfig.Match{
				{Field: "NXM_NX_REG0[0..3]", Value: "3"},
				{Field: "NXM_NX_REG0[2..5]", Value: "5"},
			},
			"match field NXM_NX_REG0[0..3] conflicts",
		},
		{
			"explicit IPv4 field requires IPv4",
			[]ovsconfig.Match{{Field: "arp"}, {Field: "ip_src", Value: "192.0.2.1"}},
			"match field ip_src requires",
		},
		{
			"explicit TCP field requires TCP",
			[]ovsconfig.Match{icmp, {Field: "tcp_dst", Value: "4"}},
			"match field tcp_dst requires",
		},
		{
			"explicit ICMPv4 field requires IPv4",
			[]ovsconfig.Match{icmp6, {Field: "icmp_type", Value: "129"}},
			"match field icmp_type requires",
		},
		{
			"ICMP type exceeds field width",
			[]ovsconfig.Match{icmp, {Field: "tp_src", Value: "256"}},
			"value too large for 1-byte field icmp_type",
		},
		{
			"ICMPv6 code mask exceeds field width",
			[]ovsconfig.Match{icmp6, {Field: "tp_dst", Value: "0/0x100"}},
			"mask too large for 1-byte field icmpv6_code",
		},
		{
			"ICMP type cannot use a partial mask",
			[]ovsconfig.Match{icmp, {Field: "tp_src", Value: "8/0xf0"}},
			"invalid mask for field icmp_type",
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				config := ovsconfig.Config{
					OpenFlow: &ovsconfig.OpenFlowConfig{
						Flows: []ovsconfig.Flow{{Name: "configured-predicate", Match: test.match}},
					},
				}

				err := validateExpressions(t.Context(), config)
				if !errors.Is(err, errExpression) ||
					!strings.Contains(err.Error(), `rule "configured-predicate"`) ||
					!strings.Contains(err.Error(), test.detail) {
					t.Fatalf(
						"validateExpressions error = %v, want rule context and %q",
						err,
						test.detail,
					)
				}
			},
		)
	}
}

func TestFlowPreservesCompatiblePredicates(t *testing.T) {
	ip := ovsconfig.Match{Field: "ip"}
	tcp := ovsconfig.Match{Field: "tcp"}
	udp := ovsconfig.Match{Field: "udp"}
	udpDestination := ovsconfig.Match{Field: "udp_dst", Value: "53"}
	ipDestination := ovsconfig.Match{Field: "ip_dst", Value: "192.0.2.0/25"}
	register := ovsconfig.Match{Field: "reg0", Value: "0x13/0x3f"}
	tagged := ovsconfig.Match{Field: "dl_vlan", Value: "0"}
	untagged := ovsconfig.Match{Field: "vlan_tci", Value: "0/0x1000"}
	ipPacketType := ovsconfig.Match{Field: "packet_type", Value: "(1,0x0800)"}

	for _, test := range []struct {
		name     string
		match    []ovsconfig.Match
		expected []ovsconfig.Match
	}{
		{"shorthands", []ovsconfig.Match{tcp, ip}, []ovsconfig.Match{tcp}},
		{
			"both constraints require tagged VLAN zero",
			[]ovsconfig.Match{tagged, {Field: "vlan_tci", Value: "0x1000/0x1fff"}},
			[]ovsconfig.Match{tagged},
		},
		{
			"both constraints require an untagged packet",
			[]ovsconfig.Match{{Field: "dl_vlan", Value: "0xffff"}, untagged},
			[]ovsconfig.Match{untagged},
		},
		{
			"IP subfield with an explicit packet type",
			[]ovsconfig.Match{ipPacketType, {Field: "NXM_OF_IP_SRC[0..7]", Value: "1"}},
			[]ovsconfig.Match{ipPacketType, {Field: "ip_src", Value: "0.0.0.1/0.0.0.255"}},
		},
		{
			"masked transport alias",
			[]ovsconfig.Match{udp, {Field: "tp_dst", Value: "0x30/0xfff0"}, udpDestination},
			[]ovsconfig.Match{udp, udpDestination},
		},
		{
			"overlapping address masks",
			[]ovsconfig.Match{ip, {Field: "nw_dst", Value: "192.0.2.0/24"}, ipDestination},
			[]ovsconfig.Match{ip, ipDestination},
		},
		{
			"overlapping subfields",
			[]ovsconfig.Match{
				{Field: "NXM_NX_REG0[0..3]", Value: "3"},
				{Field: "NXM_NX_REG0[2..5]", Value: "4"},
			},
			[]ovsconfig.Match{register},
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				actual := compiledMatch(t, test.match)
				expected := compiledMatch(t, test.expected)

				if !bytes.Equal(actual, expected) {
					t.Fatalf("overlap encoded match %x, want %x", actual, expected)
				}
			},
		)
	}
}

func compiledMatch(t *testing.T, match []ovsconfig.Match) []byte {
	t.Helper()

	flow, err := marshalFlow(t.Context(), ovsconfig.Flow{Match: match}, nil)
	if err != nil {
		t.Fatal(err)
	}

	wire, err := flow.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	return wire[flowHeaderSize:]
}

func TestBucketActionSet(t *testing.T) {
	ct := ovsconfig.Action{ID: 1, Name: "ct", Argument: "commit,nat(src=192.0.2.1)"}
	output := ovsconfig.Action{ID: 2, Name: "output", Argument: "wan0"}
	queue := ovsconfig.Action{ID: 3, Name: "set_queue", Argument: "1"}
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
		Match: []ovsconfig.Match{{Field: "ip"}},
		Actions: []ovsconfig.Action{
			{ID: 1, Name: "ct", Argument: "commit,nat(src=192.0.2.1)"},
			{ID: 2, Name: "output", Argument: "wan0"},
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
	const expression = "set_field:203.0.113.45->ip_src,goto_table:1"

	wire, err := marshalText(instructionExpression, expression, nil)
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
	if !bytes.Equal(wire, want) {
		t.Fatalf("marshalText returned %x, want %x", wire, want)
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
		Match:   []ovsconfig.Match{{Field: "ip"}},
		Actions: []ovsconfig.Action{{ID: 1, Name: "drop"}},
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
		{ID: 1, Name: "set_field", Argument: "203.0.113.45->ip_src"},
	}
	if _, err := compileFlows(t.Context(), []ovsconfig.Flow{invalid}, nil); err == nil ||
		!strings.Contains(
			err.Error(),
			invalid.Name,
		) || !strings.Contains(err.Error(), "MATCH_INCONSISTENT") {
		t.Fatalf("expected named inconsistent match error, got %v", err)
	}

	for _, field := range []ovsconfig.Match{
		{Field: "ip", Value: "cookie=0"},
		{Field: "table", Value: "2"},
		{Field: "not_a_field", Value: "2"},
		{Field: "in_port", Value: "not-a-port"},
	} {
		if _, err := marshalMatchFields([]ovsconfig.Match{field}, nil); err == nil {
			t.Errorf("accepted match %+v", field)
		}
	}

	for _, action := range []ovsconfig.Action{
		{Name: "output", Argument: "1),output(2"},
		{Name: "drop,output", Argument: "1"},
		{Name: "group", Argument: "65536"},
		{Name: "unknown_action"},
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
	first.Match = []ovsconfig.Match{
		{Field: "eth_type", Value: "0x0800"},
		{Field: "in_port", Value: "1"},
	}
	second.Name = "forward"
	second.Priority = first.Priority
	second.Match = []ovsconfig.Match{
		{Field: "in_port", Value: "lan"},
		{Field: "ip"},
	}
	second.Actions = []ovsconfig.Action{{Name: "output", Argument: "wan"}}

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
