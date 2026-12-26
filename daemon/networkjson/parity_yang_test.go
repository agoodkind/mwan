//go:build cgo

package networkjson_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/bgpsession"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func TestLoadMWANOwnedNamedLink(t *testing.T) {
	t.Parallel()

	t.Run(
		"non-Ethernet without link container",
		func(t *testing.T) {
			t.Parallel()

			for _, ifType := range []string{"iana-if-type:other", "iana-if-type:propVirtual"} {
				t.Run(
					ifType,
					func(t *testing.T) {
						t.Parallel()
						named := `{ "name": "ovsbr0", "type": "` + ifType + `",
        "goodkind-mwan-steering:connection-id": "named-link",
        "goodkind-mwan-steering:owner": "mwan",
        "ietf-ip:ipv4": { "address": [ { "ip": "192.0.2.10", "prefix-length": 24 } ] },
        "ietf-ip:ipv6": { "address": [ { "ip": "2001:db8:1::10", "prefix-length": 64 } ] } },`
						body := strings.Replace(
							validDocument,
							`{ "name": "enmwanbr0", "type": "iana-if-type:other" }`,
							named+` { "name": "enmwanbr0", "type": "iana-if-type:other" }`,
							1,
						)
						loaded, err := networkload.Load(writeDocument(t, body), schemaDirForTest(t))
						if err != nil {
							t.Fatalf("Load: %v", err)
						}

						connection := requireConnection(t, loaded.Connections, "ovsbr0")
						if connection.ID != "named-link" ||
							connection.Owner != interfaceintent.OwnerMWAN ||
							connection.Link == nil ||
							connection.Link.Kind != interfaceintent.KindNamed {
							t.Fatalf("named connection = %+v", connection)
						}

						if connection.Link.MTU != nil ||
							connection.Link.HardwareAddress != "" ||
							connection.Link.BridgeMaster != "" {
							t.Fatalf("named link settings = %+v, want empty", connection.Link)
						}

						var linkClaims int

						for _, claim := range loaded.Claims {
							if claim.ConnectionID != connection.ID ||
								claim.Kind != interfaceintent.ResourceLink {
								continue
							}

							linkClaims++
							if claim.Key != "ovsbr0" ||
								claim.Writer != interfaceintent.WriterMWANLink {
								t.Fatalf("named link claim = %+v", claim)
							}
						}

						if linkClaims != 1 {
							t.Fatalf("named link claims = %d, want 1", linkClaims)
						}
					},
				)
			}
		},
	)

	t.Run(
		"non-Ethernet with optional link settings",
		func(t *testing.T) {
			t.Parallel()
			named := `{ "name": "br0", "type": "iana-if-type:bridge",
        "goodkind-mwan-steering:connection-id": "bridge-master",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": {} },
      { "name": "virt0", "type": "iana-if-type:propVirtual",
        "goodkind-mwan-steering:connection-id": "named-opts",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": {
          "mtu": 1400,
          "hardware-address": "02:00:5e:00:53:88",
          "bridge-master": "br0"
        } },`
			body := strings.Replace(
				validDocument,
				`{ "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				named+` { "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				1,
			)
			loaded, err := networkload.Load(writeDocument(t, body), schemaDirForTest(t))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			connection := requireConnection(t, loaded.Connections, "virt0")
			if connection.Link == nil || connection.Link.Kind != interfaceintent.KindNamed {
				t.Fatalf("named link = %+v, want KindNamed", connection.Link)
			}

			if connection.Link.MTU == nil || *connection.Link.MTU != 1400 ||
				connection.Link.HardwareAddress != "02:00:5e:00:53:88" ||
				connection.Link.BridgeMaster != "br0" {
				t.Fatalf("named link settings = %+v", connection.Link)
			}
		},
	)

	t.Run(
		"physical Ethernet without match rejects empty link",
		func(t *testing.T) {
			t.Parallel()
			owned := `{ "name": "enphys0", "type": "iana-if-type:ethernetCsmacd",
        "goodkind-mwan-steering:connection-id": "phys-no-match",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": { "mtu": 1500 } },`
			body := strings.Replace(
				validDocument,
				`{ "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				owned+` { "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				1,
			)
			if _, err := networkload.Load(
				writeDocument(t, body),
				schemaDirForTest(t),
			); err == nil ||
				!strings.Contains(err.Error(), "requires exactly one identity") {
				t.Fatalf("Ethernet without match error = %v, want identity error", err)
			}
		},
	)

	t.Run(
		"bridge without link container keeps KindBridge",
		func(t *testing.T) {
			t.Parallel()
			bridge := `{ "name": "br-owned", "type": "iana-if-type:bridge",
        "goodkind-mwan-steering:connection-id": "owned-bridge",
        "goodkind-mwan-steering:owner": "mwan" },`
			body := strings.Replace(
				validDocument,
				`{ "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				bridge+` { "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				1,
			)
			loaded, err := networkload.Load(writeDocument(t, body), schemaDirForTest(t))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			connection := requireConnection(t, loaded.Connections, "br-owned")
			if connection.Link == nil || connection.Link.Kind != interfaceintent.KindBridge {
				t.Fatalf("bridge link = %+v, want KindBridge", connection.Link)
			}
		},
	)
}

const (
	layerSchema = "schema"
	layerDecode = "decode"

	instanceDir = "../yang/instances"

	// The test edits the unpinned provider because rejecting the pinned provider
	// would fail the firewall pin check first.
	monkeybrainsSteering = `"tier": 2,` + "\n" + `          "weight": 1`

	internalLink = `{ "name": "enmwanbr0", "type": "iana-if-type:other" }`
)

func monkeybrainsWeight(value string) documentEdit {
	return documentEdit{
		old:         monkeybrainsSteering,
		replacement: `"tier": 2,` + "\n" + `          "weight": ` + value,
	}
}

func internalRouteMembers(members string) documentEdit {
	return documentEdit{
		old: internalLink,
		replacement: `{ "name": "enmwanbr0", "type": "iana-if-type:other", "ietf-ip:ipv4": ` +
			`{ "goodkind-mwan-steering:route": [{ ` + members + ` }] } }`,
	}
}

type documentEdit struct {
	old         string
	replacement string
}

type rejectionSummary struct {
	Interface string
	Provider  string
	Err       string
}

func readInstance(t *testing.T, name string) (string, []byte) {
	t.Helper()
	path := filepath.Join(instanceDir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	return path, data
}

func editDocument(t *testing.T, base string, edit documentEdit) string {
	t.Helper()
	if count := strings.Count(base, edit.old); count != 1 {
		t.Fatalf("edit target %q occurs %d times, want 1", edit.old, count)
	}

	return strings.Replace(base, edit.old, edit.replacement, 1)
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

// Rejected errors require comparison by text because each decode creates
// new error values.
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

func rejectionText(loaded *networkjson.Config, err error) string {
	if err != nil {
		return err.Error()
	}

	if len(loaded.Rejected) > 0 {
		return loaded.Rejected[0].Err.Error()
	}

	return ""
}

func TestDecodeMatchesLoadForValidDocuments(t *testing.T) {
	schemaDir := schemaDirForTest(t)

	for _, name := range []string{
		"network-min.json",
		"network-routes.json",
		"network-tunnel.json",
		"network-tunnel-provider.json",
	} {
		t.Run(
			name,
			func(t *testing.T) {
				path, data := readInstance(t, name)
				loaded, err := networkload.Load(path, schemaDir)
				if err != nil {
					t.Fatalf("Load: %v", err)
				}

				canonical, err := networkjson.Canonicalize(data)
				if err != nil {
					t.Fatalf("Canonicalize: %v", err)
				}

				loadedCanonical, err := networkload.Load(
					writeDocument(t, string(canonical)),
					schemaDir,
				)
				if err != nil {
					t.Fatalf("Load canonical: %v", err)
				}

				requireSameConfig(t, loaded, loadedCanonical)
				requireSameProjections(t, loaded, loadedCanonical)
			},
		)
	}
}

func TestDecodeRejectsOnlySemanticDefects(t *testing.T) {
	schemaDir := schemaDirForTest(t)
	_, data := readInstance(t, "network-min.json")
	base := string(data)
	managementLink := `{ "name": "enmgmt0", "type": "iana-if-type:other" }`
	internalRoute := func(destination string, gateway string) documentEdit {
		return internalRouteMembers(
			`"destination": "` + destination + `", "gateway": "` + gateway + `"`,
		)
	}

	cases := []struct {
		name              string
		layer             string
		edit              documentEdit
		decodeError       string
		canonicalizeError string
	}{
		{
			name:  "unknown member in an interface entry",
			layer: layerSchema,
			edit: documentEdit{
				old:         managementLink,
				replacement: `{ "name": "enmgmt0", "type": "iana-if-type:other", "unknown-member": true }`,
			},
		},
		{
			name:  "hash-mode outside the enumeration",
			layer: layerSchema,
			edit:  documentEdit{old: `"hash-mode": "source"`, replacement: `"hash-mode": "bogus"`},
		},
		{
			name:  "health ping-count above uint8",
			layer: layerSchema,
			edit: documentEdit{
				old:         `"ping-count": 3,` + "\n" + `            "success-threshold": 2,`,
				replacement: `"ping-count": 256,` + "\n" + `            "success-threshold": 2,`,
			},
		},
		{
			name:        "wan fw-mark below its range",
			layer:       layerDecode,
			edit:        documentEdit{old: `"fw-mark": 3,`, replacement: `"fw-mark": 0,`},
			decodeError: "has a zero or duplicated mark",
		},
		{
			name:  "interface without the mandatory type",
			layer: layerSchema,
			edit:  documentEdit{old: managementLink, replacement: `{ "name": "enmgmt0" }`},
		},
		{
			name:  "wan without the mandatory name",
			layer: layerSchema,
			edit:  documentEdit{old: `"name": "monkeybrains",`, replacement: ``},
		},
		{
			name:        "route destination with host bits",
			layer:       layerDecode,
			edit:        internalRoute("198.51.100.1/24", "192.0.2.1"),
			decodeError: "must be a canonical same-family network prefix",
		},
		{
			name:        "route gateway unspecified",
			layer:       layerDecode,
			edit:        internalRoute("198.51.100.0/24", "0.0.0.0"),
			decodeError: "has invalid same-family gateway",
		},
		{
			name:        "route gateway multicast",
			layer:       layerDecode,
			edit:        internalRoute("198.51.100.0/24", "224.0.0.1"),
			decodeError: "has invalid same-family gateway",
		},
		{
			name:  "steering weight null",
			layer: layerSchema,
			edit:  monkeybrainsWeight(`null`),
		},
		{
			name:  "forced-dscp null",
			layer: layerSchema,
			edit:  documentEdit{old: `"forced-dscp": 8`, replacement: `"forced-dscp": null`},
		},
		{
			name:  "probe-timeout null",
			layer: layerDecode,
			edit: documentEdit{
				old:         `"probe-timeout": 2000`,
				replacement: `"probe-timeout": null`,
			},
			decodeError: "steering-group/health/probe-timeout is required",
		},
		{
			name:  "duplicate route destination member",
			layer: layerSchema,
			edit: internalRouteMembers(
				`"destination": "198.51.100.0/24", "destination": "203.0.113.0/24", "gateway": "192.0.2.1"`,
			),
			canonicalizeError: `object member "destination" appears more than once`,
		},
		{
			name:  "case-variant route destination member",
			layer: layerSchema,
			edit: internalRouteMembers(
				`"Destination": "198.51.100.0/24", "destination": "203.0.113.0/24", "gateway": "192.0.2.1"`,
			),
			canonicalizeError: `object members "Destination" and "destination" differ only in letter case`,
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				document := editDocument(t, base, testCase.edit)
				loaded, loadErr := networkload.Load(writeDocument(t, document), schemaDir)
				if rejectionText(loaded, loadErr) == "" {
					t.Fatalf("Load accepted the %s-layer defect", testCase.layer)
				}

				if testCase.canonicalizeError != "" {
					_, canonicalizeErr := networkjson.Canonicalize([]byte(document))
					if canonicalizeErr == nil ||
						!strings.Contains(canonicalizeErr.Error(), testCase.canonicalizeError) {
						t.Fatalf(
							"Canonicalize error = %v, want it to contain %q",
							canonicalizeErr,
							testCase.canonicalizeError,
						)
					}
				}

				decoded, decodeErr := networkjson.Decode([]byte(document))
				decodeRejection := rejectionText(decoded, decodeErr)
				if testCase.layer == layerSchema {
					if decodeRejection != "" {
						t.Fatalf("Decode rejected a schema-only defect: %s", decodeRejection)
					}

					return
				}

				if !strings.Contains(decodeRejection, testCase.decodeError) {
					t.Fatalf(
						"Decode rejection = %q, want it to contain %q",
						decodeRejection,
						testCase.decodeError,
					)
				}
			},
		)
	}
}

func TestDecodeTreatsNullAsAbsent(t *testing.T) {
	_, data := readInstance(t, "network-min.json")
	base := string(data)

	cases := []struct {
		name   string
		null   documentEdit
		absent documentEdit
	}{
		{
			name:   "steering weight",
			null:   monkeybrainsWeight(`null`),
			absent: documentEdit{old: monkeybrainsSteering, replacement: `"tier": 2`},
		},
		{
			name: "forced-dscp",
			null: documentEdit{old: `"forced-dscp": 8`, replacement: `"forced-dscp": null`},
			absent: documentEdit{
				old:         `"from-prio": 55,` + "\n" + `          "forced-dscp": 8`,
				replacement: `"from-prio": 55`,
			},
		},
		{
			name: "probe-timeout",
			null: documentEdit{
				old:         `"probe-timeout": 2000`,
				replacement: `"probe-timeout": null`,
			},
			absent: documentEdit{old: `{ "probe-timeout": 2000 }`, replacement: `{}`},
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				withNull, nullErr := networkjson.Decode(
					[]byte(editDocument(t, base, testCase.null)),
				)
				withoutMember, absentErr := networkjson.Decode(
					[]byte(editDocument(t, base, testCase.absent)),
				)
				if nullErr != nil || absentErr != nil {
					if nullErr == nil || absentErr == nil || nullErr.Error() != absentErr.Error() {
						t.Fatalf("Decode errors differ: null %v, absent %v", nullErr, absentErr)
					}

					return
				}

				requireSameConfig(t, withoutMember, withNull)
			},
		)
	}
}

func TestDecodeKeepsTheLastDuplicateMember(t *testing.T) {
	_, data := readInstance(t, "network-min.json")
	base := string(data)
	duplicate := internalRouteMembers(
		`"destination": "198.51.100.0/24", "destination": "203.0.113.0/24", "gateway": "192.0.2.1"`,
	)
	lastValue := internalRouteMembers(`"destination": "203.0.113.0/24", "gateway": "192.0.2.1"`)
	withDuplicate, err := networkjson.Decode([]byte(editDocument(t, base, duplicate)))
	if err != nil {
		t.Fatalf("Decode duplicate: %v", err)
	}

	withLastValue, err := networkjson.Decode([]byte(editDocument(t, base, lastValue)))
	if err != nil {
		t.Fatalf("Decode last value: %v", err)
	}

	if rejection := rejectionText(withDuplicate, nil); rejection != "" {
		t.Fatalf("Decode rejected the duplicate member: %s", rejection)
	}

	requireSameConfig(t, withLastValue, withDuplicate)
}

const (
	bgpTunnelRemoteAS  = `"remote-as": 64512,`
	bgpTunnelKeepalive = `"keepalive": 10,`
)

func TestLoadSchemaRejectsInvalidBGPSessions(t *testing.T) {
	schemaDir := schemaDirForTest(t)
	path, data := readInstance(t, "network-bgp-tunnel.json")
	if _, err := networkload.Load(path, schemaDir); err != nil {
		t.Fatalf("Load rejected the valid instance: %v", err)
	}

	base := string(data)

	cases := []struct {
		name string
		edit documentEdit
	}{
		{name: "hold of zero", edit: documentEdit{old: bgpTunnelHold, replacement: `"hold": 0,`}},
		{
			name: "hold below three seconds",
			edit: documentEdit{old: bgpTunnelHold, replacement: `"hold": 2,`},
		},
		{
			name: "keepalive equal to hold",
			edit: documentEdit{old: `"keepalive": 10,`, replacement: `"keepalive": 30,`},
		},
		{
			name: "keepalive above hold",
			edit: documentEdit{old: `"keepalive": 10,`, replacement: `"keepalive": 31,`},
		},
		{
			name: "connect-retry below two seconds",
			edit: documentEdit{
				old:         `"keepalive": 10,`,
				replacement: `"keepalive": 10, "connect-retry": 1,`,
			},
		},
		{
			name: "graceful-restart-time of zero",
			edit: documentEdit{
				old:         `"keepalive": 10,`,
				replacement: `"keepalive": 10, "graceful-restart-time": 0,`,
			},
		},
		{
			name: "graceful-restart-time above the capability field",
			edit: documentEdit{
				old:         `"keepalive": 10,`,
				replacement: `"keepalive": 10, "graceful-restart-time": 4096,`,
			},
		},
		{
			name: "backup-for with the mode always",
			edit: documentEdit{
				old:         `"mode": "always",`,
				replacement: `"mode": "always", "backup-for": ["isp"],`,
			},
		},
		{
			name: "the mode backup without backup-for",
			edit: documentEdit{old: `"mode": "always",`, replacement: `"mode": "backup",`},
		},
		{
			name: "remote-as of zero",
			edit: documentEdit{old: bgpTunnelRemoteAS, replacement: `"remote-as": 0,`},
		},
		{
			name: "route-metric of zero",
			edit: documentEdit{old: bgpTunnelMetric, replacement: `"route-metric": 0,`},
		},
		{
			name: "route-metric of the kernel default",
			edit: documentEdit{old: bgpTunnelMetric, replacement: `"route-metric": 1024,`},
		},
		{
			name: "export without a next hop",
			edit: documentEdit{old: `"next-hop": "2001:db8:6::2",`, replacement: ``},
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				document := editDocument(t, base, testCase.edit)
				_, err := networkload.Load(writeDocument(t, document), schemaDir)
				if err == nil || !strings.HasPrefix(err.Error(), "validate ") {
					t.Fatalf("Load error = %v, want a schema validation error", err)
				}
			},
		)
	}
}

func withTunnelSessionMembers(t *testing.T, base string, members string) string {
	t.Helper()
	start := strings.Index(base, bgpTunnelRemoteAS)
	end := strings.Index(base, bgpTunnelKeepalive)
	if start < 0 || end < start {
		t.Fatalf("the tunnel session lacks %s before %s", bgpTunnelRemoteAS, bgpTunnelKeepalive)
	}

	start += len(bgpTunnelRemoteAS)

	return base[:start] + " " + members + " " + base[end:]
}

func requireSchemaFailure(t *testing.T, document string, want string) {
	t.Helper()
	_, err := networkload.Load(writeDocument(t, document), schemaDirForTest(t))
	if err == nil || !strings.HasPrefix(err.Error(), "validate ") {
		t.Fatalf("Load error = %v, want a schema validation error", err)
	}

	if failure := errors.Unwrap(err).Error(); !strings.Contains(failure, want) {
		t.Fatalf("schema error = %s, want text %s", failure, want)
	}
}

func TestLoadRejectsBGPSessionWithoutValidFamily(t *testing.T) {
	_, data := readInstance(t, "network-bgp-tunnel.json")
	document := withTunnelSessionMembers(t, string(data), `"family": ["ipv4-unicast"],`)
	requireSchemaFailure(t, document, `Invalid enumeration value "ipv4-unicast"`)
}

func TestLoadDefaultsAbsentBGPSessionFamily(t *testing.T) {
	_, data := readInstance(t, "network-bgp-tunnel.json")
	base := string(data)
	cases := []struct {
		name    string
		members string
	}{
		{name: "empty family", members: `"family": [],`},
		{name: "absent family", members: ``},
	}
	want := []bgpsession.Family{bgpsession.FamilyIPv6Unicast}

	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				document := withTunnelSessionMembers(t, base, testCase.members)
				loaded, err := networkload.Load(writeDocument(t, document), schemaDirForTest(t))
				if err != nil {
					t.Fatalf("Load: %v", err)
				}

				session := onlyBGPSession(t, loaded, "tunnel-6in4")
				if !slices.Equal(session.Session.Families, want) {
					t.Fatalf("families = %v, want %v", session.Session.Families, want)
				}
			},
		)
	}
}
