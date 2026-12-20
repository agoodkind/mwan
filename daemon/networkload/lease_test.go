package networkload_test

// Both network document entry points check where OpenFlow can use a DHCP lease.
// One case tries an address rewrite inside an indirect group's bucket and on
// the flow that calls the group. It also checks a lease inside a nested clone
// action and a lease on a select group's bucket.

import (
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/networkjson"
	"goodkind.io/mwan/gateway/networkload"
)

func TestOVSBucketLeaseReferences(t *testing.T) {
	const (
		fixedBucket   = `{"id": 1, "name": "output", "argument": "wan0"}`
		referringFlow = `{"id": 1, "name": "group", "argument": "1"}`
		leasedFlow    = `{"id": 1, "name": "set_field", "argument": "${dhcpv4:uplink-a}->ip_src"},` +
			`{"id": 2, "name": "group", "argument": "1"}`
		dhcpv4Action = `{"id": 1, "name": "set_field", "argument": "${dhcpv4:uplink-a}->ip_src"}`
		dhcpv6Action = `{"id": 1, "name": "set_field", "argument": "${dhcpv6-pd:uplink-a}->ipv6_src"}`
		cloneAction  = `{"id": 1, "name": "clone", ` +
			`"argument": "set_field:${dhcpv4:uplink-a}->ip_src,output:wan0"}`
		context  = "OpenFlow group 1 bucket 7: an indirect group bucket cannot reference DHCP leases"
		guidance = "Put lease-dependent actions on referring flows"
	)
	base := replaceOnce(
		t,
		readFile(t, "testdata/ovs-health.json"),
		`"id": 7, "condition": {"healthy-connection": "uplink-a"}`,
		`"id": 7`,
	)
	base = replaceOnce(
		t,
		base,
		`"goodkind-mwan-steering:link-files": "hand-authored",`,
		`"goodkind-mwan-steering:link-files": "rendered",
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
		fixedBucket   = `{"id": 1, "name": "output", "argument": "wan0"}`
		referringFlow = `{"id": 1, "name": "group", "argument": "1"}`
	)

	base := replaceOnce(
		t,
		readFile(t, "testdata/ovs-health.json"),
		`"id": 7, "condition": {"healthy-connection": "uplink-a"}`,
		`"id": 7`,
	)
	withDHCP := replaceOnce(
		t,
		base,
		`"goodkind-mwan-steering:link-files": "hand-authored",`,
		`"goodkind-mwan-steering:link-files": "rendered",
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
		want     string
	}{
		{
			name: "unknown kind in flow match",
			document: replaceOnce(
				t,
				withDHCP,
				`"priority": 100,`,
				`"priority": 100, "match": [{"field": "ipv6_dst", "value": "${dhcpv6:uplink-a}"}],`,
			),
			want: `unknown DHCP placeholder kind "dhcpv6"`,
		},
		{
			name: "unknown kind in flow action",
			document: replaceOnce(
				t,
				withDHCP,
				referringFlow,
				`{"id": 1, "name": "set_field", "argument": "${bogus:uplink-a}->ip_src"}`,
			),
			want: `unknown DHCP placeholder kind "bogus"`,
		},
		{
			name: "unknown kind in bucket action",
			document: replaceOnce(
				t,
				withDHCP,
				fixedBucket,
				`{"id": 1, "name": "set_field", "argument": "${bogus:uplink-a}->ip_src"}`,
			),
			want: `unknown DHCP placeholder kind "bogus"`,
		},
		{
			name: "unknown WAN ID in flow match",
			document: replaceOnce(
				t,
				withDHCP,
				`"priority": 100,`,
				`"priority": 100, "match": [{"field": "ipv6_dst", "value": "${dhcpv6-pd:missing}"}],`,
			),
			want: `unknown WAN connection "missing"`,
		},
		{
			name: "unknown WAN ID in bucket action",
			document: replaceOnce(
				t,
				withDHCP,
				fixedBucket,
				`{"id": 1, "name": "set_field", "argument": "${dhcpv4:missing}->ip_src"}`,
			),
			want: `unknown WAN connection "missing"`,
		},
		{
			name: "WAN without DHCPv4 in flow action",
			document: replaceOnce(
				t,
				base,
				referringFlow,
				`{"id": 1, "name": "set_field", "argument": "${dhcpv4:uplink-a}->ip_src"}`,
			),
			want: `does not use dhcpv4`,
		},
		{
			name: "WAN without DHCPv6-PD in flow match",
			document: replaceOnce(
				t,
				base,
				`"priority": 100,`,
				`"priority": 100, "match": [{"field": "ipv6_dst", "value": "${dhcpv6-pd:uplink-a}"}],`,
			),
			want: `does not use dhcpv6-pd`,
		},
		{
			name: "WAN without DHCPv4 in bucket action",
			document: replaceOnce(
				t,
				base,
				fixedBucket,
				`{"id": 1, "name": "set_field", "argument": "${dhcpv4:uplink-a}->ip_src"}`,
			),
			want: `does not use dhcpv4`,
		},
		{
			name: "malformed placeholder in flow action",
			document: replaceOnce(
				t,
				withDHCP,
				referringFlow,
				`{"id": 1, "name": "set_field", "argument": "${dhcpv4:uplink-a->ip_src"}`,
			),
			want: `expected ${dhcpv4:connection-id} or ${dhcpv6-pd:connection-id}`,
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				if _, err := networkload.LoadOVS(
					writeDocument(t, test.document),
					schema,
				); err == nil || !strings.Contains(err.Error(), test.want) {
					t.Errorf("LoadOVS error = %v, want %q", err, test.want)
				}

				if _, err := networkjson.Decode(test.document); err == nil ||
					!strings.Contains(err.Error(), test.want) {
					t.Errorf("Decode error = %v, want %q", err, test.want)
				}
			},
		)
	}
}

func TestOVSAcceptsColonAndSlashLeaseOperands(t *testing.T) {
	const (
		schema        = "../yangpub/schema"
		fixedBucket   = `{"id": 1, "name": "output", "argument": "wan0"}`
		referringFlow = `{"id": 1, "name": "group", "argument": "1"}`
	)

	base := replaceOnce(
		t,
		readFile(t, "testdata/ovs-health.json"),
		`"id": 7, "condition": {"healthy-connection": "uplink-a"}`,
		`"id": 7`,
	)
	withDHCP := replaceOnce(
		t,
		base,
		`"goodkind-mwan-steering:link-files": "hand-authored",`,
		`"goodkind-mwan-steering:link-files": "rendered",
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
		name   string
		target string
		action string
	}{
		{
			name:   "colon port range after DHCPv4 in flow action",
			target: referringFlow,
			action: `{"id": 1, "name": "ct", "argument": "commit,nat(src=${dhcpv4:uplink-a}:1024-65535)"}`,
		},
		{
			name:   "colon port range after DHCPv4 in bucket action",
			target: fixedBucket,
			action: `{"id": 1, "name": "ct", "argument": "commit,nat(src=${dhcpv4:uplink-a}:1024-65535)"}`,
		},
		{
			name:   "slash prefix length after DHCPv6-PD in flow action",
			target: referringFlow,
			action: `{"id": 1, "name": "set_field", "argument": "${dhcpv6-pd:uplink-a}/64->ipv6_src"}`,
		},
		{
			name:   "slash prefix length after DHCPv4 in bucket action",
			target: fixedBucket,
			action: `{"id": 1, "name": "set_field", "argument": "${dhcpv4:uplink-a}/32->ip_src"}`,
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(t, withDHCP, test.target, test.action)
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
			`"condition": {"healthy-connection": "uplink-a"}`,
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
		`"goodkind-mwan-steering:link-files": "hand-authored",`,
		`"goodkind-mwan-steering:owner": "mwan",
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
