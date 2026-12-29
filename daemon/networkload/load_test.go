package networkload_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/bgpsession"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
	"goodkind.io/mwan/daemon/yangpub/schema"
	"goodkind.io/mwan/daemon/yangschema"
)

const (
	instanceGlob   = "../yang/instances/*.json"
	networkMinPath = "../yang/instances/network-min.json"

	managementLink = `{ "name": "enmgmt0", "type": "iana-if-type:other" }`
	unknownMember  = `{ "name": "enmgmt0", "type": "iana-if-type:other", "unknown-member": true }`
	duplicateName  = `{ "name": "enmgmt0", "name": "enmgmt0", "type": "iana-if-type:other" }`

	uniqueTable           = `"table-id": 300,`
	duplicateTable        = `"table-id": 200,`
	duplicateTableMessage = "table-id 200 is already taken"
)

type rejectionSummary struct {
	Interface string
	Provider  string
	Err       string
}

func writeSchemaDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	for _, module := range schema.Modules() {
		content, err := schema.Read(module.File)
		if err != nil {
			t.Fatalf("read the embedded module: %v", err)
		}

		if err := os.WriteFile(filepath.Join(dir, module.File), content, 0o600); err != nil {
			t.Fatalf("write %s: %v", module.File, err)
		}
	}

	return dir
}

func loadEmbedded(t *testing.T) *yangschema.Schema {
	t.Helper()
	loaded, err := yangschema.LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}

	t.Cleanup(loaded.Close)

	return loaded
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	return data
}

func writeDocument(t *testing.T, document []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}

	return path
}

func replaceOnce(t *testing.T, base []byte, old string, replacement string) []byte {
	t.Helper()
	if count := strings.Count(string(base), old); count != 1 {
		t.Fatalf("edit target %q occurs %d times, want 1", old, count)
	}

	return []byte(strings.Replace(string(base), old, replacement, 1))
}

func summarizeRejections(rejected []networkjson.Rejection) []rejectionSummary {
	summaries := make([]rejectionSummary, 0, len(rejected))
	for _, rejection := range rejected {
		summaries = append(
			summaries,
			rejectionSummary{
				Interface: rejection.Interface,
				Provider:  rejection.Provider,
				Err:       rejection.Err.Error(),
			},
		)
	}

	return summaries
}

func requireSameConfig(t *testing.T, want *networkjson.Config, got *networkjson.Config) {
	t.Helper()
	wantRejected := summarizeRejections(want.Rejected)
	gotRejected := summarizeRejections(got.Rejected)
	if !reflect.DeepEqual(wantRejected, gotRejected) {
		t.Fatalf("Rejected differs:\nwant %+v\ngot  %+v", wantRejected, gotRejected)
	}

	wantRest := *want
	gotRest := *got
	wantRest.Rejected = nil
	gotRest.Rejected = nil
	if !reflect.DeepEqual(wantRest, gotRest) {
		t.Fatalf("Config differs:\nwant %+v\ngot  %+v", wantRest, gotRest)
	}
}

func TestValidateAndDecodeMatchesLoadForValidDocuments(t *testing.T) {
	documents, err := filepath.Glob(instanceGlob)
	if err != nil {
		t.Fatalf("glob %s: %v", instanceGlob, err)
	}

	if len(documents) == 0 {
		t.Fatalf("no network document matches %s", instanceGlob)
	}

	schemaDir := writeSchemaDir(t)

	for _, path := range documents {
		t.Run(
			filepath.Base(path),
			func(t *testing.T) {
				data := readFile(t, path)
				loaded, err := networkload.Load(path, schemaDir)
				if err != nil {
					t.Fatalf("Load: %v", err)
				}

				decoded, err := networkload.ValidateAndDecode(data, loadEmbedded(t))
				if err != nil {
					t.Fatalf("ValidateAndDecode: %v", err)
				}

				requireSameConfig(t, loaded, decoded)
				canonical, err := networkjson.Canonicalize(data)
				if err != nil {
					t.Fatalf("Canonicalize: %v", err)
				}

				decodedCanonical, err := networkload.ValidateAndDecode(canonical, loadEmbedded(t))
				if err != nil {
					t.Fatalf("ValidateAndDecode canonical: %v", err)
				}

				requireSameConfig(t, loaded, decodedCanonical)
			},
		)
	}
}

func TestValidateAndDecodeClassifiesRejections(t *testing.T) {
	base := readFile(t, networkMinPath)

	t.Run(
		"duplicate member",
		func(t *testing.T) {
			document := replaceOnce(t, base, managementLink, duplicateName)
			_, err := networkload.ValidateAndDecode(document, loadEmbedded(t))
			var malformed *networkload.JSONError
			if !errors.As(err, &malformed) {
				t.Fatalf("error = %v, want a JSONError", err)
			}

			if !strings.Contains(err.Error(), `"name" appears more than once`) {
				t.Fatalf("error = %q, want the duplicate member", err)
			}
		},
	)

	t.Run(
		"trailing data",
		func(t *testing.T) {
			document := append(append([]byte{}, base...), []byte("{}")...)
			_, err := networkload.ValidateAndDecode(document, loadEmbedded(t))
			var malformed *networkload.JSONError
			if !errors.As(err, &malformed) {
				t.Fatalf("error = %v, want a JSONError", err)
			}
		},
	)

	t.Run(
		"unknown member",
		func(t *testing.T) {
			document := replaceOnce(t, base, managementLink, unknownMember)
			_, err := networkload.ValidateAndDecode(document, loadEmbedded(t))
			var rejected *networkload.SchemaError
			if !errors.As(err, &rejected) {
				t.Fatalf("error = %v, want a SchemaError", err)
			}

			if !strings.Contains(err.Error(), "unknown-member") {
				t.Fatalf("error = %q, want the unknown member", err)
			}
		},
	)

	t.Run(
		"semantic defect",
		func(t *testing.T) {
			document := replaceOnce(t, base, uniqueTable, duplicateTable)
			_, err := networkload.ValidateAndDecode(document, loadEmbedded(t))
			if err == nil || !strings.Contains(err.Error(), duplicateTableMessage) {
				t.Fatalf("error = %v, want the duplicate table", err)
			}

			var malformed *networkload.JSONError
			var rejected *networkload.SchemaError
			if errors.As(err, &malformed) || errors.As(err, &rejected) {
				t.Fatalf("error = %v, want an unclassified semantic error", err)
			}
		},
	)

	t.Run(
		"closed schema",
		func(t *testing.T) {
			closed := loadEmbedded(t)
			closed.Close()
			loaded, err := networkload.ValidateAndDecode(base, closed)
			if !errors.Is(err, yangschema.ErrSchemaClosed) {
				t.Fatalf("error = %v, want ErrSchemaClosed", err)
			}

			if loaded != nil {
				t.Fatal("ValidateAndDecode decoded a document without schema validation")
			}
		},
	)

	t.Run(
		"absent schema",
		func(t *testing.T) {
			loaded, err := networkload.ValidateAndDecode(base, nil)
			if !errors.Is(err, yangschema.ErrSchemaClosed) {
				t.Fatalf("error = %v, want ErrSchemaClosed", err)
			}

			if loaded != nil {
				t.Fatal("ValidateAndDecode decoded a document without schema validation")
			}
		},
	)
}

func TestLoadReturnsPathQualifiedErrors(t *testing.T) {
	base := readFile(t, networkMinPath)
	schemaDir := writeSchemaDir(t)
	absentPath := filepath.Join(t.TempDir(), "absent.json")
	absentSchemaDir := filepath.Join(t.TempDir(), "absent")
	unknownPath := writeDocument(t, replaceOnce(t, base, managementLink, unknownMember))
	duplicatePath := writeDocument(t, replaceOnce(t, base, managementLink, duplicateName))
	truncatedPath := writeDocument(t, []byte(`{"ietf-interfaces:interf`))
	semanticPath := writeDocument(t, replaceOnce(t, base, uniqueTable, duplicateTable))

	cases := []struct {
		name      string
		path      string
		schemaDir string
		prefix    string
		message   string
	}{
		{
			name:      "unreadable document",
			path:      absentPath,
			schemaDir: schemaDir,
			prefix:    "read " + absentPath + ": ",
			message:   "no such file",
		},
		{
			name:      "unloadable schema",
			path:      networkMinPath,
			schemaDir: absentSchemaDir,
			prefix:    "load schema from " + absentSchemaDir + ": ",
			message:   "ly_ctx_new",
		},
		{
			name:      "schema violation",
			path:      unknownPath,
			schemaDir: schemaDir,
			prefix:    "validate " + unknownPath + ": ",
			message:   "unknown-member",
		},
		{
			name:      "duplicate member",
			path:      duplicatePath,
			schemaDir: schemaDir,
			prefix:    "decode " + duplicatePath + ": ",
			message:   "appears more than once",
		},
		{
			name:      "truncated document",
			path:      truncatedPath,
			schemaDir: schemaDir,
			prefix:    "decode " + truncatedPath + ": ",
			message:   "unexpected EOF",
		},
		{
			name:      "semantic defect",
			path:      semanticPath,
			schemaDir: schemaDir,
			prefix:    semanticPath + ": ",
			message:   duplicateTableMessage,
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				loaded, err := networkload.Load(testCase.path, testCase.schemaDir)
				if err == nil {
					t.Fatal("Load succeeded")
				}

				if loaded != nil {
					t.Fatalf("Load returned a configuration with error %v", err)
				}

				if !strings.HasPrefix(err.Error(), testCase.prefix) {
					t.Fatalf("error = %q, want prefix %q", err, testCase.prefix)
				}

				if !strings.Contains(err.Error(), testCase.message) {
					t.Fatalf("error = %q, want it to contain %q", err, testCase.message)
				}
			},
		)
	}
}

func TestOVSIndirectBucketRejectsDelegatedNPTv6Connection(t *testing.T) {
	const (
		context = "OpenFlow group 1 bucket 7: an indirect group bucket cannot " +
			"reference runtime placeholders"
		guidance = "Put runtime-dependent actions on referring flows"
	)

	base := replaceOnce(
		t,
		readFile(t, "testdata/ovs-health.json"),
		`"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
		`"id": 7, "connection": "uplink-a"`,
	)
	base = replaceOnce(
		t,
		base,
		`"goodkind-mwan-steering:connection-id": "uplink-a",`,
		`"goodkind-mwan-steering:connection-id": "uplink-a",
      "goodkind-mwan-steering:link": {"match": {"driver": "virtio_net"}},
      "ietf-ip:ipv6": {
        "goodkind-mwan-steering:dhcp": true,
        "goodkind-mwan-steering:delegation": {
          "hint": "::/56",
          "duid-type": "link-layer-time",
          "duid": "00:01:2a:5b:3c:4d:02:00:5e:00:53:01",
          "without-ra": "solicit"
        },
        "goodkind-mwan-steering:translation": {
          "mode": "ietf-nat:nptv6",
          "nptv6": {
            "internal-prefix": "fd00:10::/48",
            "external-source": "delegated"
          }
        }
      },`,
	)
	base = replaceOnce(
		t,
		base,
		`"priority": 100,`,
		`"priority": 100, "match": {"protocol": "ipv6"},`,
	)

	for _, test := range []struct {
		name      string
		groupType string
		reject    bool
	}{
		{"indirect delegated NPTv6 bucket", "indirect", true},
		{"select delegated NPTv6 bucket", "select", false},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(t, base, `"type": "select"`, `"type": "`+test.groupType+`"`)
				_, loadErr := networkload.LoadOVS(writeDocument(t, document), "../yangpub/schema")
				_, decodeErr := networkjson.Decode(document)

				for _, result := range []struct {
					entryPoint string
					err        error
				}{
					{"LoadOVS", loadErr},
					{"Decode", decodeErr},
				} {
					if !test.reject {
						if result.err != nil {
							t.Errorf("%s rejected the document: %v", result.entryPoint, result.err)
						}

						continue
					}

					if result.err == nil || !strings.Contains(result.err.Error(), context) ||
						!strings.Contains(result.err.Error(), guidance) {
						t.Errorf(
							"%s error = %v, want %q and %q",
							result.entryPoint,
							result.err,
							context,
							guidance,
						)
					}
				}
			},
		)
	}
}

func TestStoreRetainsValidatedSnapshotOnReloadFailure(t *testing.T) {
	original := readFile(t, networkMinPath)
	path := writeDocument(t, original)
	store, err := networkload.NewStore(path, writeSchemaDir(t))
	if err != nil {
		t.Fatal(err)
	}

	first := store.Current()
	if changed, err := store.Reload(); err != nil || changed {
		t.Fatalf("unchanged document: changed=%t err=%v", changed, err)
	}

	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	if changed, err := store.Reload(); err == nil || changed || store.Current() != first {
		t.Fatalf("invalid document replaced snapshot: changed=%t err=%v", changed, err)
	}
}

func TestOVSPortBFD(t *testing.T) {
	schema := loadEmbedded(t)
	base := readFile(t, "testdata/ovs-health.json")
	const port = `"name": "wan0", "type": "system"`
	const tunnel = `"name":"vxa", "type":"vxlan", "options":[{"name":"remote_ip","value":"192.0.2.2"}]`
	const enabled = `"bfd":{"connection":"uplink-a","min-tx-millis":100,"min-rx-millis":300,"multiplier":3}`
	document := replaceOnce(t, base, port, tunnel+","+enabled)
	document = replaceOnce(t, document, `"output": "wan0"`, `"output": "vxa"`)
	loaded, err := networkload.ValidateAndDecode(document, schema)
	if err != nil {
		t.Fatal(err)
	}

	want := ovsconfig.BFD{
		Connection: "uplink-a",
		Timers:     bfd.Timers{MinTxMillis: 100, MinRxMillis: 300, Multiplier: 3},
	}
	if actual := loaded.OVS.Ports[0].BFD; actual == nil || *actual != want {
		t.Fatalf("loaded BFD = %+v, want %+v", actual, want)
	}

	tests := []struct{ name, old, replacement, want string }{
		{"missing WAN", enabled, `"bfd":{}`, "connection"},
		{"unknown WAN", enabled, `"bfd":{"connection":"wan0"}`, `OVS port "vxa" BFD`},
		{"probe disabled", `"enabled": true`, `"enabled": false`, `OVS port "vxa" BFD`},
		{"zero interval", `"min-rx-millis":300`, `"min-rx-millis":0`, "out of the allowed range"},
		{
			"overflow",
			`"min-tx-millis":100`,
			`"min-tx-millis":2147483648`,
			"out of the allowed range",
		},
		{"zero multiplier", `"multiplier":3`, `"multiplier":0`, "out of the allowed range"},
		{
			"two ports",
			enabled,
			enabled + `},{"name":"other","type":"system",` + enabled,
			"connection",
		},
	}
	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				invalid := replaceOnce(t, document, tc.old, tc.replacement)
				if _, err := networkload.ValidateAndDecode(invalid, schema); err == nil ||
					!strings.Contains(err.Error(), tc.want) {
					t.Fatalf("BFD error = %v, want %q", err, tc.want)
				}
			},
		)
	}

	withoutRules := replaceOnce(
		t,
		readFile(t, "testdata/ovs.json"),
		`"name": "p0"`,
		`"name": "p0",`+enabled,
	)
	if _, err := networkload.ValidateAndDecode(withoutRules, schema); err == nil ||
		!strings.Contains(err.Error(), "OVS port BFD requires OpenFlow") {
		t.Fatalf("BFD without OpenFlow error = %v", err)
	}
}

func TestBGPBFD(t *testing.T) {
	schema := loadEmbedded(t)
	base := readFile(t, "../yang/instances/network-bgp-direct.json")
	const metric = `"route-metric": 300,`
	const enabled = `"bfd":{"min-tx-millis":100,"min-rx-millis":300,"multiplier":3}`
	document := replaceOnce(t, base, metric, metric+enabled+",")
	loaded, err := networkload.ValidateAndDecode(document, schema)
	if err != nil {
		t.Fatal(err)
	}

	session := loaded.WAN["transit-a"].BGPSessions[0].Session
	want := bgpsession.BFD{MinTxMillis: 100, MinRxMillis: 300, Multiplier: 3}
	if session.BFD == nil || *session.BFD != want ||
		loaded.WAN["transit-b"].BGPSessions[0].Session.BFD != nil {
		t.Fatalf("unexpected BFD settings for transit-a and transit-b: %+v", loaded.WAN)
	}

	copySession, err := bgpsession.Validated(session)
	if err != nil {
		t.Fatal(err)
	}

	copySession.BFD.MinTxMillis = 4294968
	if session.BFD.MinTxMillis != 100 {
		t.Fatal("validating a BGP session retained a pointer to the source BFD settings")
	}

	if _, err := bgpsession.Validated(copySession); err == nil {
		t.Fatal("BGP accepted a BFD interval that overflows the microsecond field")
	}

	for _, invalid := range []string{
		`"min-tx-millis":0`,
		`"min-rx-millis":4294968`,
		`"multiplier":256`,
	} {
		bad := replaceOnce(t, document, enabled, `"bfd":{`+invalid+`}`)
		if _, err := networkload.ValidateAndDecode(bad, schema); err == nil {
			t.Fatalf("accepted invalid BGP BFD field %s", invalid)
		}
	}
}

func TestBGPBFDListenerOwnership(t *testing.T) {
	schema := loadEmbedded(t)
	base := readFile(t, "../yang/instances/network-bgp-tunnel.json")
	const start = `"bgp-session": [`
	const extra = `{"name":"second","peer-address":"2001:db8:6::9","local-as":64512,
		"remote-as":64513,"keepalive":10,"hold":30,"route-metric":400,"bfd":{}},`
	one := replaceOnce(t, base, start, start+extra)
	loaded, err := networkload.ValidateAndDecode(one, schema)
	if err != nil {
		t.Fatal(err)
	}

	sessions := loaded.WAN["tunnel-6in4"].BGPSessions
	if len(sessions) != 2 || sessions[0].Session.BFD == nil || sessions[1].Session.BFD != nil {
		t.Fatalf("expected one BFD session alongside a plain BGP session, got %+v", sessions)
	}

	two := replaceOnce(t, one, `"name": "vps",`, `"name":"vps","bfd":{},`)
	if _, err := networkload.ValidateAndDecode(two, schema); err == nil ||
		!strings.Contains(err.Error(), "BFD listener ports") {
		t.Fatalf("two BFD sessions on one interface returned %v", err)
	}
}

func TestOVSBucketLeaseReferences(t *testing.T) {
	const (
		fixedBucket   = `{"id": 1, "output": "wan0"}`
		referringFlow = `{"id": 1, "group": 1}`
		leasedFlow    = `{"id": 1, "set-field": {"ipv4-src": "${dhcpv4:uplink-a}"}},` +
			`{"id": 2, "group": 1}`
		dhcpv4Action = `{"id": 1, "set-field": {"ipv4-src": "${dhcpv4:uplink-a}"}}`
		dhcpv6Action = `{"id": 1, "set-field": {"ipv6-src": "${dhcpv6-pd:uplink-a}"}}`
		cloneAction  = `{"id": 1, "clone": {"action": [` +
			`{"id": 1, "set-field": {"ipv4-src": "${dhcpv4:uplink-a}"}},` +
			`{"id": 2, "output": "wan0"}]}}`
		context = "OpenFlow group 1 bucket 7: an indirect group bucket cannot " +
			"reference runtime placeholders"
		guidance = "Put runtime-dependent actions on referring flows"
	)
	base := replaceOnce(
		t,
		readFile(t, "testdata/ovs-health.json"),
		`"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
		`"id": 7`,
	)
	base = replaceOnce(
		t,
		base,
		`"goodkind-mwan-steering:connection-id": "uplink-a",`,
		`"goodkind-mwan-steering:connection-id": "uplink-a",
      "goodkind-mwan-steering:link": {"match": {"driver": "virtio_net"}},
      "ietf-ip:ipv4": {"goodkind-mwan-steering:dhcp": true, "goodkind-mwan-steering:route-metric": 100},
      "ietf-ip:ipv6": {
        "goodkind-mwan-steering:dhcp": true,
        "goodkind-mwan-steering:delegation": {
          "hint": "::/56",
          "duid-type": "link-layer-time",
          "duid": "00:01:2a:5b:3c:4d:02:00:5e:00:53:01",
          "without-ra": "solicit"
        }
      },`,
	)

	base = replaceOnce(t, base, `"priority": 100,`, `"priority": 100, "match": {"protocol": "ip"},`)

	for _, test := range []struct {
		name          string
		groupType     string
		bucketActions string
		flowActions   string
		reject        bool
	}{
		{"indirect DHCPv4 bucket", "indirect", dhcpv4Action, referringFlow, true},
		{"indirect DHCPv6 PD bucket", "indirect", dhcpv6Action, referringFlow, true},
		{"indirect bucket with nested DHCP action", "indirect", cloneAction, referringFlow, true},
		{"indirect fixed bucket", "indirect", fixedBucket, referringFlow, false},
		{
			"indirect group with DHCP action on referring flow",
			"indirect",
			fixedBucket,
			leasedFlow,
			false,
		},
		{"select DHCP bucket", "select", dhcpv4Action, referringFlow, false},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(t, base, `"type": "select"`, `"type": "`+test.groupType+`"`)
				document = replaceOnce(t, document, fixedBucket, test.bucketActions)
				document = replaceOnce(t, document, referringFlow, test.flowActions)

				_, loadErr := networkload.LoadOVS(writeDocument(t, document), "../yangpub/schema")
				_, decodeErr := networkjson.Decode(document)

				for _, result := range []struct {
					entryPoint string
					err        error
				}{
					{"LoadOVS", loadErr},
					{"Decode", decodeErr},
				} {
					if !test.reject {
						if result.err != nil {
							t.Errorf("%s rejected the document: %v", result.entryPoint, result.err)
						}

						continue
					}

					if result.err == nil || !strings.Contains(result.err.Error(), context) ||
						!strings.Contains(result.err.Error(), guidance) {
						t.Errorf(
							"%s error = %v, want %q and %q",
							result.entryPoint,
							result.err,
							context,
							guidance,
						)
					}
				}
			},
		)
	}
}

func TestOVSRejectsInvalidLeasePlaceholders(t *testing.T) {
	const (
		schema        = "../yangpub/schema"
		fixedBucket   = `{"id": 1, "output": "wan0"}`
		referringFlow = `{"id": 1, "group": 1}`
	)

	base := replaceOnce(
		t,
		readFile(t, "testdata/ovs-health.json"),
		`"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
		`"id": 7`,
	)
	withDHCP := replaceOnce(
		t,
		base,
		`"goodkind-mwan-steering:connection-id": "uplink-a",`,
		`"goodkind-mwan-steering:connection-id": "uplink-a",
      "goodkind-mwan-steering:link": {"match": {"driver": "virtio_net"}},
      "ietf-ip:ipv4": {"goodkind-mwan-steering:dhcp": true, "goodkind-mwan-steering:route-metric": 100},
      "ietf-ip:ipv6": {
        "goodkind-mwan-steering:dhcp": true,
        "goodkind-mwan-steering:delegation": {
          "hint": "::/56",
          "duid-type": "link-layer-time",
          "duid": "00:01:2a:5b:3c:4d:02:00:5e:00:53:01",
          "without-ra": "solicit"
        }
      },`,
	)

	for _, test := range []struct {
		name     string
		document []byte
		loadWant string
		want     string
	}{
		{
			name: "unknown kind in flow match",
			document: replaceOnce(
				t,
				withDHCP,
				`"priority": 100,`,
				`"priority": 100, "match": {"ipv6-dst": "${dhcpv6:uplink-a}"},`,
			),
			loadWant: "Invalid union value",
			want:     `unknown runtime placeholder kind "dhcpv6"`,
		},
		{
			name: "unknown kind in flow action",
			document: replaceOnce(
				t,
				withDHCP,
				referringFlow,
				`{"id": 1, "set-field": {"ipv4-src": "${bogus:uplink-a}"}}`,
			),
			loadWant: "Invalid union value",
			want:     `unknown runtime placeholder kind "bogus"`,
		},
		{
			name: "unknown kind in bucket action",
			document: replaceOnce(
				t,
				withDHCP,
				fixedBucket,
				`{"id": 1, "set-field": {"ipv4-src": "${bogus:uplink-a}"}}`,
			),
			loadWant: "Invalid union value",
			want:     `unknown runtime placeholder kind "bogus"`,
		},
		{
			name: "unknown WAN ID in flow match",
			document: replaceOnce(
				t,
				withDHCP,
				`"priority": 100,`,
				`"priority": 100, "match": {"ipv6-dst": "${dhcpv6-pd:missing}"},`,
			),
			loadWant: `unknown WAN connection "missing"`,
			want:     `unknown WAN connection "missing"`,
		},
		{
			name: "unknown WAN ID in bucket action",
			document: replaceOnce(
				t,
				withDHCP,
				fixedBucket,
				`{"id": 1, "set-field": {"ipv4-src": "${dhcpv4:missing}"}}`,
			),
			loadWant: `unknown WAN connection "missing"`,
			want:     `unknown WAN connection "missing"`,
		},
		{
			name: "WAN without DHCPv4 in flow action",
			document: replaceOnce(
				t,
				base,
				referringFlow,
				`{"id": 1, "set-field": {"ipv4-src": "${dhcpv4:uplink-a}"}}`,
			),
			loadWant: `does not use dhcpv4`,
			want:     `does not use dhcpv4`,
		},
		{
			name: "WAN without DHCPv6-PD in flow match",
			document: replaceOnce(
				t,
				base,
				`"priority": 100,`,
				`"priority": 100, "match": {"ipv6-dst": "${dhcpv6-pd:uplink-a}"},`,
			),
			loadWant: `does not use dhcpv6-pd`,
			want:     `does not use dhcpv6-pd`,
		},
		{
			name: "WAN without DHCPv4 in bucket action",
			document: replaceOnce(
				t,
				base,
				fixedBucket,
				`{"id": 1, "set-field": {"ipv4-src": "${dhcpv4:uplink-a}"}}`,
			),
			loadWant: `does not use dhcpv4`,
			want:     `does not use dhcpv4`,
		},
		{
			name: "malformed placeholder in flow action",
			document: replaceOnce(
				t,
				withDHCP,
				referringFlow,
				`{"id": 1, "set-field": {"ipv4-src": "${dhcpv4:uplink-a"}}`,
			),
			loadWant: "Invalid union value",
			want: `expected ${dhcpv4:connection-id}, ${dhcpv6-pd:connection-id}, ` +
				`${ipv4-next-hop-mac:connection-id}, ${ipv6-next-hop-mac:connection-id}, ` +
				`or ${local-mac:connection-id}`,
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				if _, err := networkload.LoadOVS(
					writeDocument(t, test.document),
					schema,
				); err == nil || !strings.Contains(err.Error(), test.loadWant) {
					t.Errorf("LoadOVS error = %v, want %q", err, test.loadWant)
				}

				if _, err := networkjson.Decode(test.document); err == nil ||
					!strings.Contains(err.Error(), test.want) {
					t.Errorf("Decode error = %v, want %q", err, test.want)
				}
			},
		)
	}
}

func TestOVSAcceptsStructuredLeaseOperands(t *testing.T) {
	const (
		schema        = "../yangpub/schema"
		fixedBucket   = `{"id": 1, "output": "wan0"}`
		referringFlow = `{"id": 1, "group": 1}`
	)

	base := replaceOnce(
		t,
		readFile(t, "testdata/ovs-health.json"),
		`"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
		`"id": 7`,
	)
	withDHCP := replaceOnce(
		t,
		base,
		`"goodkind-mwan-steering:connection-id": "uplink-a",`,
		`"goodkind-mwan-steering:connection-id": "uplink-a",
      "goodkind-mwan-steering:link": {"match": {"driver": "virtio_net"}},
      "ietf-ip:ipv4": {"goodkind-mwan-steering:dhcp": true, "goodkind-mwan-steering:route-metric": 100},
      "ietf-ip:ipv6": {
        "goodkind-mwan-steering:dhcp": true,
        "goodkind-mwan-steering:delegation": {
          "hint": "::/56",
          "duid-type": "link-layer-time",
          "duid": "00:01:2a:5b:3c:4d:02:00:5e:00:53:01",
          "without-ra": "solicit"
        }
      },`,
	)

	for _, test := range []struct {
		name     string
		protocol string
		target   string
		action   string
	}{
		{
			name:     "NAT port range with DHCPv4 in flow action",
			protocol: "ip",
			target:   referringFlow,
			action:   `{"id": 1, "ct": {"commit": true, "nat": {"direction": "src", "address": "${dhcpv4:uplink-a}", "port-min": 1024, "port-max": 65535}}}`,
		},
		{
			name:     "NAT port range with DHCPv4 in bucket action",
			protocol: "ip",
			target:   fixedBucket,
			action:   `{"id": 1, "ct": {"commit": true, "nat": {"direction": "src", "address": "${dhcpv4:uplink-a}", "port-min": 1024, "port-max": 65535}}}`,
		},
		{
			name:     "DHCPv6-PD in flow set-field action",
			protocol: "ipv6",
			target:   referringFlow,
			action:   `{"id": 1, "set-field": {"ipv6-src": "${dhcpv6-pd:uplink-a}"}}`,
		},
		{
			name:     "DHCPv4 in bucket set-field action",
			protocol: "ip",
			target:   fixedBucket,
			action:   `{"id": 1, "set-field": {"ipv4-src": "${dhcpv4:uplink-a}"}}`,
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(
					t,
					withDHCP,
					`"priority": 100,`,
					`"priority": 100, "match": {"protocol": "`+test.protocol+`"},`,
				)
				document = replaceOnce(t, document, test.target, test.action)
				if _, err := networkload.LoadOVS(writeDocument(t, document), schema); err != nil {
					t.Errorf("LoadOVS rejected %s: %v", test.name, err)
				}

				if _, err := networkjson.Decode(document); err != nil {
					t.Errorf("Decode rejected %s: %v", test.name, err)
				}
			},
		)
	}
}

func TestOVSDelegatedTranslationWithDHCPv6RequestPrefix(t *testing.T) {
	const (
		schema       = "../yangpub/schema"
		expectedCIDR = "2001:db8:1::/48"
	)

	document := readFile(t, "testdata/ovs-health.json")
	document = []byte(
		strings.ReplaceAll(
			string(document),
			`"condition": {"family": "any", "healthy-connection": "uplink-a"}`,
			`"connection": "uplink-a"`,
		),
	)
	document = replaceOnce(
		t,
		document,
		`"type": "iana-if-type:other",`,
		`"type": "iana-if-type:ethernetCsmacd",`,
	)
	document = replaceOnce(
		t,
		document,
		`"goodkind-mwan-steering:connection-id": "uplink-a",`,
		`"goodkind-mwan-steering:connection-id": "uplink-a",
      "goodkind-mwan-steering:owner": "mwan",
      "goodkind-mwan-steering:link": {"match": {"hardware-address": "02:00:5e:00:53:77"}},
      "ietf-ip:ipv6": {
        "goodkind-mwan-steering:dhcp": true,
        "goodkind-mwan-steering:dhcpv6-client": {
          "duid": "00:01:2a:5b:3c:4d:02:00:5e:00:53:01",
          "prefix-iaid": 41,
          "request-prefix": true,
          "without-ra": "solicit"
        },
        "goodkind-mwan-steering:translation": {
          "mode": "ietf-nat:nptv6",
          "nptv6": {
            "internal-prefix": "fd01:203:405::/48",
            "external-source": "delegated",
            "expected-prefix": "`+expectedCIDR+`"
          }
        }
      },`,
	)

	loaded, err := networkload.LoadOVS(writeDocument(t, document), schema)
	if err != nil {
		t.Fatalf("LoadOVS rejected DHCPv6 request-prefix translation: %v", err)
	}

	if got := loaded.OpenFlow.Mappings["uplink-a"].ExpectedPrefix.String(); got != expectedCIDR {
		t.Fatalf("LoadOVS ExpectedPrefix = %q, want %q", got, expectedCIDR)
	}

	decoded, err := networkjson.Decode(document)
	if err != nil {
		t.Fatalf("Decode rejected DHCPv6 request-prefix translation: %v", err)
	}

	if got := decoded.OVS.OpenFlow.Mappings["uplink-a"].ExpectedPrefix.String(); got != expectedCIDR {
		t.Fatalf("Decode ExpectedPrefix = %q, want %q", got, expectedCIDR)
	}

	withoutPrefix := replaceOnce(
		t,
		document,
		`"prefix-iaid": 41,
          "request-prefix": true,`,
		`"address-iaid": 41,
          "request-address": true,
          "request-prefix": false,`,
	)
	const wantErr = "delegated NPTv6 requires DHCPv6 delegation configuration"
	if _, err := networkload.LoadOVS(writeDocument(t, withoutPrefix), schema); err == nil ||
		!strings.Contains(err.Error(), wantErr) {
		t.Fatalf("LoadOVS without prefix request error = %v, want %q", err, wantErr)
	}

	if _, err := networkjson.Decode(withoutPrefix); err == nil ||
		!strings.Contains(err.Error(), wantErr) {
		t.Fatalf("Decode without prefix request error = %v, want %q", err, wantErr)
	}
}

func TestValidateAndDecodePopulatesSchemaDefaultsAndForwardingTriState(t *testing.T) {
	t.Parallel()

	schema, err := yangschema.LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	defer schema.Close()

	bgpRaw, err := os.ReadFile("../yang/instances/network-bgp-tunnel.json")
	if err != nil {
		t.Fatalf("read network-bgp-tunnel.json: %v", err)
	}

	doc := string(bgpRaw)
	doc = strings.Replace(doc, `"hash-mode": "source",`, ``, 1)
	doc = strings.Replace(doc, `"weight": 1`, ``, 1)
	doc = strings.Replace(doc, `"tier": 0,`+"\n"+`          `, `"tier": 0`, 1)
	doc = strings.Replace(doc, `"peer-port": 179,`, ``, 1)
	doc = strings.Replace(doc, `"family": ["ipv6-unicast"],`, ``, 1)
	doc = strings.Replace(
		doc,
		`"address": [{ "ip": "2001:db8:6::2", "prefix-length": 64 }]`,
		`"forwarding": false, "address": [{ "ip": "2001:db8:6::2", "prefix-length": 64 }]`,
		1,
	)
	doc = strings.Replace(
		doc,
		`"goodkind-mwan-steering:translation": { "mode": "ietf-nat:napt44" }`,
		`"forwarding": true, "goodkind-mwan-steering:translation": { "mode": "ietf-nat:napt44" }`,
		1,
	)

	loaded, err := networkload.ValidateAndDecode([]byte(doc), schema)
	if err != nil {
		t.Fatalf("ValidateAndDecode: %v", err)
	}

	if loaded.HashMode != "random" {
		t.Fatalf("HashMode = %q, want schema default random", loaded.HashMode)
	}

	if got := loaded.WAN["isp"].Weight; got != 1 {
		t.Fatalf("isp Weight = %d, want schema default 1", got)
	}

	session := loaded.WAN["tunnel-6in4"].BGPSessions[0].Session
	if session.PeerPort != 179 {
		t.Fatalf("PeerPort = %d, want schema default 179", session.PeerPort)
	}

	if len(session.Families) != 1 || session.Families[0].String() != "ipv6-unicast" {
		t.Fatalf("Families = %v, want [ipv6-unicast]", session.Families)
	}

	for _, conn := range loaded.Connections {
		switch conn.Name {
		case "enisp0":
			if conn.IPv4 == nil || conn.IPv4.Forwarding == nil || !*conn.IPv4.Forwarding {
				t.Fatalf("enisp0 ipv4 forwarding = %+v, want explicit true", conn.IPv4)
			}
		case "tun6in4":
			if conn.IPv6 == nil || conn.IPv6.Forwarding == nil || *conn.IPv6.Forwarding {
				t.Fatalf("tun6in4 ipv6 forwarding = %+v, want explicit false", conn.IPv6)
			}
		}
	}

	minRaw, err := os.ReadFile("../yang/instances/network-min.json")
	if err != nil {
		t.Fatalf("read network-min.json: %v", err)
	}

	minLoaded, err := networkload.ValidateAndDecode(minRaw, schema)
	if err != nil {
		t.Fatalf("ValidateAndDecode(network-min.json): %v", err)
	}

	for _, conn := range minLoaded.Connections {
		if conn.IPv4 != nil && conn.IPv4.Forwarding != nil {
			t.Fatalf("%s omitted ipv4 forwarding = %v, want nil", conn.Name, *conn.IPv4.Forwarding)
		}

		if conn.IPv6 != nil && conn.IPv6.Forwarding != nil {
			t.Fatalf("%s omitted ipv6 forwarding = %v, want nil", conn.Name, *conn.IPv6.Forwarding)
		}
	}
}
