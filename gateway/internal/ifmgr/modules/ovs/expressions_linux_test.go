//go:build linux && cgo

package ovs

// These tests verify OpenFlow message encoding and the errors operators see
// when a flow uses incompatible match fields or a bucket loses actions.

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/internal/ovsconfig"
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

func TestBucketActionSet(t *testing.T) {
	ct := ovsconfig.Action{ID: 1, Name: "ct", Argument: "commit,nat(src=192.0.2.1)"}
	output := ovsconfig.Action{ID: 2, Name: "output", Argument: "wan0"}
	queue := ovsconfig.Action{ID: 3, Name: "set_queue", Argument: "1"}
	numbers := map[string]uint32{"wan0": 5}

	for _, test := range []struct {
		name    string
		actions []ovsconfig.Action
		reject  bool
	}{
		{"output omits CT", []ovsconfig.Action{ct, output}, true},
		{"CT alone", []ovsconfig.Action{ct}, false},
		{"output after queue at execution", []ovsconfig.Action{output, queue}, false},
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
				if test.reject {
					if !errors.Is(err, errExpression) ||
						!strings.Contains(err.Error(), "group 7 bucket 3") ||
						!strings.Contains(err.Error(), "omits configured actions") {
						t.Fatalf("compileGroup error = %v, want a bucket action loss error", err)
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
