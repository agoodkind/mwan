package networkload_test

// OVS condition family validation tests verify that networkload and
// networkjson require a valid family on every OpenFlow health condition,
// reject ipv4 or ipv6 conditions when that family has no health target, and
// reject duplicate matches whose conditions evaluate different families.
//
// Example:
//
//	targets-v6: [] with condition.family: "ipv6" -> rejected by LoadOVS and Decode

import (
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func TestLoadOVSConditionFamilyTargets(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"
	base := readFile(t, "testdata/ovs-health.json")

	// Fixture has targets-v4 explicit and targets-v6 omitted (inherits defaults),
	// so both ipv4 and ipv6 conditions are accepted.
	for _, family := range []string{"ipv4", "ipv6", "any"} {
		doc := []byte(strings.ReplaceAll(string(base), `"family": "any"`, `"family": "`+family+`"`))
		if _, err := networkload.LoadOVS(writeDocument(t, doc), schema); err != nil {
			t.Fatalf("LoadOVS rejected valid family %q: %v", family, err)
		}

		if _, err := networkjson.Decode(doc); err != nil {
			t.Fatalf("Decode rejected valid family %q: %v", family, err)
		}
	}

	cases := []struct {
		name     string
		document []byte
		loadWant string
		want     string
	}{
		{
			name: "missing family",
			document: replaceOnce(
				t,
				base,
				`"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
				`"id": 7, "condition": {"healthy-connection": "uplink-a"}`,
			),
			loadWant: "family",
			want:     "health condition family must be ipv4, ipv6, or any",
		},
		{
			name: "ipv4 condition without ipv4 target",
			document: replaceOnce(
				t,
				[]byte(strings.ReplaceAll(string(base), `"family": "any"`, `"family": "ipv4"`)),
				`"targets-v4": ["192.0.2.1"]`,
				`"targets-v4": [], "targets-v6": ["2001:db8::1"]`,
			),
			loadWant: `has no ipv4 health target`,
			want:     `has no ipv4 health target`,
		},
		{
			name: "ipv6 condition without ipv6 target",
			document: replaceOnce(
				t,
				[]byte(strings.ReplaceAll(string(base), `"family": "any"`, `"family": "ipv6"`)),
				`"targets-v4": ["192.0.2.1"]`,
				`"targets-v4": ["192.0.2.1"], "targets-v6": []`,
			),
			loadWant: `has no ipv6 health target`,
			want:     `has no ipv6 health target`,
		},
		{
			name: "mismatched condition families are not mutually exclusive",
			document: replaceOnce(
				t,
				replaceOnce(
					t,
					[]byte(strings.ReplaceAll(string(base), `"family": "any"`, `"family": "ipv4"`)),
					`"action": [{"id": 1, "group": 1}]`,
					`"match": {"protocol": "ip"}, "action": [{"id": 1, "output": "LOCAL"}]`,
				),
				`"flow": [{`,
				`"flow": [{"name": "fallback-uplink", "priority": 100, `+
					`"condition": {"family": "ipv6", "unhealthy-connection": "uplink-a"}, `+
					`"match": {"protocol": "ip"}, `+
					`"action": [{"id": 1, "drop": {}}]}, {`,
			),
			loadWant: "OpenFlow rules have identical tables, priorities, and matches",
			want:     "OpenFlow rules have identical tables, priorities, and matches",
		},
	}

	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				if _, err := networkload.LoadOVS(
					writeDocument(t, testCase.document),
					schema,
				); err == nil || !strings.Contains(err.Error(), testCase.loadWant) {
					t.Errorf("LoadOVS error = %v, want %q", err, testCase.loadWant)
				}

				if _, err := networkjson.Decode(testCase.document); err == nil ||
					!strings.Contains(err.Error(), testCase.want) {
					t.Errorf("Decode error = %v, want %q", err, testCase.want)
				}
			},
		)
	}
}
