package networkload_test

// Validation tests verify that ${local-mac:<connection-id>} is accepted on
// OpenFlow set-eth-src for any configured interface connection ID (WAN or
// non-WAN) and rejected for unknown connection IDs, set-eth-dst, and indirect
// group buckets.
//
// Example:
//
//	set-eth-src "${local-mac:ibgp-link}" with interface connection-id "ibgp-link" -> accepted
//	set-eth-src "${local-mac:missing}" -> rejected with "unknown interface connection"

import (
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

const (
	localMACTestSchema     = "../yangpub/schema"
	localMACTestGroupEntry = `{"id": 1, "group": 1}`
	localMACTestBucket     = `{"id": 1, "output": "wan0"}`
)

func localMACTestBaseDocument(t *testing.T) []byte {
	t.Helper()

	base := readFile(t, "testdata/ovs-health.json")
	base = replaceOnce(
		t,
		base,
		`"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
		`"id": 7`,
	)
	base = replaceOnce(
		t,
		base,
		`"priority": 100,
          "condition": {"family": "any", "healthy-connection": "uplink-a"},`,
		`"priority": 100,`,
	)

	return replaceOnce(
		t,
		base,
		`"interface": [{`,
		`"interface": [{
      "name": "ibgp0",
      "type": "iana-if-type:other",
      "goodkind-mwan-steering:connection-id": "ibgp-link"
    }, {`,
	)
}

func TestOVSLocalMACPlaceholderValidation(t *testing.T) {
	t.Parallel()

	base := localMACTestBaseDocument(t)

	for _, testCase := range []struct {
		name     string
		document []byte
	}{
		{
			name: "WAN connection in flow set-eth-src",
			document: replaceOnce(
				t,
				base,
				localMACTestGroupEntry,
				`{"id": 1, "set-eth-src": "${local-mac:uplink-a}"}, {"id": 2, "output": "wan0"}`,
			),
		},
		{
			name: "non-WAN interface connection in flow set-eth-src",
			document: replaceOnce(
				t,
				base,
				localMACTestGroupEntry,
				`{"id": 1, "set-eth-src": "${local-mac:ibgp-link}"}, {"id": 2, "output": "wan0"}`,
			),
		},
		{
			name: "non-WAN interface connection in select group bucket set-eth-src",
			document: replaceOnce(
				t,
				base,
				localMACTestBucket,
				`{"id": 1, "set-eth-src": "${local-mac:ibgp-link}"}, {"id": 2, "output": "wan0"}`,
			),
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				if _, err := networkload.LoadOVS(
					writeDocument(t, testCase.document),
					localMACTestSchema,
				); err != nil {
					t.Errorf("LoadOVS rejected %s: %v", testCase.name, err)
				}

				if _, err := networkjson.Decode(testCase.document); err != nil {
					t.Errorf("Decode rejected %s: %v", testCase.name, err)
				}
			},
		)
	}
}

func TestOVSLocalMACPlaceholderRejections(t *testing.T) {
	t.Parallel()

	base := localMACTestBaseDocument(t)
	indirectBase := replaceOnce(t, base, `"type": "select"`, `"type": "indirect"`)

	for _, testCase := range []struct {
		name     string
		document []byte
		want     string
	}{
		{
			name: "unknown connection ID",
			document: replaceOnce(
				t,
				base,
				localMACTestGroupEntry,
				`{"id": 1, "set-eth-src": "${local-mac:missing-conn}"}, {"id": 2, "output": "wan0"}`,
			),
			want: "unknown interface connection",
		},
		{
			name: "local-mac on set-eth-dst",
			document: replaceOnce(
				t,
				base,
				localMACTestGroupEntry,
				`{"id": 1, "set-eth-dst": "${local-mac:uplink-a}"}, {"id": 2, "output": "wan0"}`,
			),
			want: "expected ${dhcpv4:connection-id}",
		},
		{
			name: "local-mac on indirect group bucket",
			document: replaceOnce(
				t,
				indirectBase,
				localMACTestBucket,
				`{"id": 1, "set-eth-src": "${local-mac:uplink-a}"}, {"id": 2, "output": "wan0"}`,
			),
			want: "an indirect group bucket cannot reference runtime placeholders",
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				if _, err := networkload.LoadOVS(
					writeDocument(t, testCase.document),
					localMACTestSchema,
				); err == nil || !strings.Contains(err.Error(), testCase.want) {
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
