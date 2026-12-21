package networkload_test

// Next-hop MAC placeholder tests check accepted flow actions and group
// buckets, indirect group rejection, unknown WAN and disabled family
// rejections, and direct loading of the commented OVS example.
//
// Example:
//
//	docs/ovs/one-isp-vlan-dhcp.jsonc -> validated br-mwan bridge and OpenFlow rules

import (
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

const (
	nextHopTestSchema        = "../yangpub/schema"
	nextHopTestFixedBucket   = `{"id": 1, "name": "output", "argument": "wan0"}`
	nextHopTestReferringFlow = `{"id": 1, "name": "group", "argument": "1"}`
	nextHopTestV4MACAction   = `{"id": 1, "name": "mod_dl_dst", ` +
		`"argument": "${ipv4-next-hop-mac:uplink-a}"}`
	nextHopTestV6MACAction = `{"id": 1, "name": "mod_dl_dst", ` +
		`"argument": "${ipv6-next-hop-mac:uplink-a}"}`
	nextHopTestIndirectErr = "an indirect group bucket cannot reference runtime placeholders"
)

func nextHopTestFixtures(t *testing.T) ([]byte, []byte) {
	t.Helper()

	base := replaceOnce(
		t,
		readFile(t, "testdata/ovs-health.json"),
		`"id": 7, "condition": {"healthy-connection": "uplink-a"}`,
		`"id": 7`,
	)
	dualStack := replaceOnce(
		t,
		base,
		`"goodkind-mwan-steering:link-files": "hand-authored",`,
		`"goodkind-mwan-steering:owner": "mwan",
      "ietf-ip:ipv4": {"enabled": true, "goodkind-mwan-steering:gateway": "192.0.2.1"},
      "ietf-ip:ipv6": {"enabled": true, "goodkind-mwan-steering:gateway": "fe80::1"},`,
	)

	return base, dualStack
}

func TestOVSNextHopMACAcceptedLocations(t *testing.T) {
	_, dualStack := nextHopTestFixtures(t)
	failoverBase := replaceOnce(
		t,
		replaceOnce(t, dualStack, `"type": "select"`, `"type": "fast-failover"`),
		`"id": 7,`,
		`"id": 7, "watch-port": "wan0",`,
	)

	cases := []struct {
		name     string
		document []byte
	}{
		{
			name:     "IPv4 next-hop MAC in flow action",
			document: replaceOnce(t, dualStack, nextHopTestReferringFlow, nextHopTestV4MACAction),
		},
		{
			name:     "IPv6 next-hop MAC in flow action",
			document: replaceOnce(t, dualStack, nextHopTestReferringFlow, nextHopTestV6MACAction),
		},
		{
			name:     "IPv4 next-hop MAC in select bucket",
			document: replaceOnce(t, dualStack, nextHopTestFixedBucket, nextHopTestV4MACAction),
		},
		{
			name:     "IPv6 next-hop MAC in select bucket",
			document: replaceOnce(t, dualStack, nextHopTestFixedBucket, nextHopTestV6MACAction),
		},
		{
			name:     "IPv4 next-hop MAC in fast-failover bucket",
			document: replaceOnce(t, failoverBase, nextHopTestFixedBucket, nextHopTestV4MACAction),
		},
	}

	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				path := writeDocument(t, testCase.document)
				if _, err := networkload.LoadOVS(path, nextHopTestSchema); err != nil {
					t.Errorf("LoadOVS rejected valid next-hop MAC: %v", err)
				}

				if _, err := networkjson.Decode(testCase.document); err != nil {
					t.Errorf("Decode rejected valid next-hop MAC: %v", err)
				}
			},
		)
	}
}

func TestOVSNextHopMACRejectedLocations(t *testing.T) {
	base, dualStack := nextHopTestFixtures(t)
	indirectBase := replaceOnce(t, dualStack, `"type": "select"`, `"type": "indirect"`)
	v4Disabled := replaceOnce(
		t,
		base,
		`"goodkind-mwan-steering:link-files": "hand-authored",`,
		`"goodkind-mwan-steering:link-files": "hand-authored",
      "ietf-ip:ipv4": {"enabled": false},`,
	)
	v6Disabled := replaceOnce(
		t,
		base,
		`"goodkind-mwan-steering:link-files": "hand-authored",`,
		`"goodkind-mwan-steering:link-files": "hand-authored",
      "ietf-ip:ipv6": {"enabled": false},`,
	)
	unknownV4Action := `{"id": 1, "name": "mod_dl_dst", ` +
		`"argument": "${ipv4-next-hop-mac:missing}"}`
	unknownV6Action := `{"id": 1, "name": "mod_dl_dst", ` +
		`"argument": "${ipv6-next-hop-mac:missing}"}`

	cases := []struct {
		name     string
		document []byte
		want     string
	}{
		{
			name:     "indirect bucket with IPv4 next-hop MAC",
			document: replaceOnce(t, indirectBase, nextHopTestFixedBucket, nextHopTestV4MACAction),
			want:     nextHopTestIndirectErr,
		},
		{
			name:     "indirect bucket with IPv6 next-hop MAC",
			document: replaceOnce(t, indirectBase, nextHopTestFixedBucket, nextHopTestV6MACAction),
			want:     nextHopTestIndirectErr,
		},
		{
			name:     "unknown WAN connection for IPv4 next-hop MAC",
			document: replaceOnce(t, dualStack, nextHopTestReferringFlow, unknownV4Action),
			want:     `unknown WAN connection "missing"`,
		},
		{
			name:     "unknown WAN connection for IPv6 next-hop MAC",
			document: replaceOnce(t, dualStack, nextHopTestReferringFlow, unknownV6Action),
			want:     `unknown WAN connection "missing"`,
		},
		{
			name:     "IPv4 omitted on WAN",
			document: replaceOnce(t, base, nextHopTestReferringFlow, nextHopTestV4MACAction),
			want:     "does not use ipv4-next-hop-mac",
		},
		{
			name:     "IPv6 omitted on WAN",
			document: replaceOnce(t, base, nextHopTestReferringFlow, nextHopTestV6MACAction),
			want:     "does not use ipv6-next-hop-mac",
		},
		{
			name:     "IPv4 disabled on WAN",
			document: replaceOnce(t, v4Disabled, nextHopTestReferringFlow, nextHopTestV4MACAction),
			want:     "does not use ipv4-next-hop-mac",
		},
		{
			name:     "IPv6 disabled on WAN",
			document: replaceOnce(t, v6Disabled, nextHopTestReferringFlow, nextHopTestV6MACAction),
			want:     "does not use ipv6-next-hop-mac",
		},
	}

	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				path := writeDocument(t, testCase.document)
				if _, err := networkload.LoadOVS(path, nextHopTestSchema); err == nil ||
					!strings.Contains(err.Error(), testCase.want) {
					t.Errorf("LoadOVS error = %v, want %q", err, testCase.want)
				}

				if _, err := networkjson.Decode(testCase.document); err == nil ||
					!strings.Contains(err.Error(), testCase.want) {
					t.Errorf("Decode error = %v, want %q", err, testCase.want)
				}
			},
		)
	}
}

func TestDocsOVSOneISPVLANDHCPExampleValidates(t *testing.T) {
	const examplePath = "../../docs/ovs/one-isp-vlan-dhcp.jsonc"

	loaded, err := networkload.LoadOVS(examplePath, nextHopTestSchema)
	if err != nil {
		t.Fatalf("LoadOVS(%s) failed: %v", examplePath, err)
	}

	if loaded.Bridge != "br-mwan" {
		t.Fatalf("Bridge = %q, want br-mwan", loaded.Bridge)
	}

	if loaded.OpenFlow == nil {
		t.Fatal("OpenFlow configuration is missing from example document")
	}

	hasPlaceholder := func(flowName string, placeholder string) bool {
		for _, flow := range loaded.OpenFlow.Flows {
			if flow.Name != flowName {
				continue
			}

			return slices.ContainsFunc(
				flow.Actions,
				func(action ovsconfig.Action) bool {
					return action.Name == "mod_dl_dst" && action.Argument == placeholder
				},
			)
		}

		return false
	}

	if !hasPlaceholder("prefix-out", "${ipv6-next-hop-mac:isp}") {
		t.Fatal("prefix-out flow does not contain mod_dl_dst ${ipv6-next-hop-mac:isp}")
	}

	for _, flowName := range []string{"shared-new", "shared-known", "shared-retransmit"} {
		if !hasPlaceholder(flowName, "${ipv4-next-hop-mac:isp}") {
			t.Fatalf("%s flow does not contain mod_dl_dst ${ipv4-next-hop-mac:isp}", flowName)
		}
	}
}
