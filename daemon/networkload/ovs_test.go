package networkload_test

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func TestOVSConnectionTranslation(t *testing.T) {
	const schema = "../yangpub/schema"
	document := readFile(t, "testdata/ovs-health.json")
	document = []byte(
		strings.ReplaceAll(
			string(document),
			`"condition": {"family": "any", "healthy-connection": "uplink-a"}`,
			`"connection": "uplink-a"`,
		),
	)
	document = replaceOnce(t, document, `"enabled": true`, `"enabled": false`)

	for _, entryPoint := range []struct {
		name string
		err  func([]byte) error
	}{
		{
			name: "LoadOVS",
			err: func(raw []byte) error {
				_, loadErr := networkload.LoadOVS(writeDocument(t, raw), schema)

				return loadErr
			},
		},
		{
			name: "Decode",
			err: func(raw []byte) error {
				_, decodeErr := networkjson.Decode(raw)

				return decodeErr
			},
		},
	} {
		flowOnly := replaceOnce(t, document, `"id": 7, "connection": "uplink-a"`, `"id": 7`)
		if err := entryPoint.err(flowOnly); err == nil ||
			!strings.Contains(err.Error(), `NPTv6 translation mapping "uplink-a"`) {
			t.Fatalf("%s flow without NPTv6 error = %v", entryPoint.name, err)
		}

		bucketOnly := replaceOnce(
			t,
			document,
			"\"priority\": 100,\n          \"connection\": \"uplink-a\",",
			"\"priority\": 100,",
		)
		if err := entryPoint.err(bucketOnly); err == nil ||
			!strings.Contains(err.Error(), `NPTv6 translation mapping "uplink-a"`) {
			t.Fatalf("%s bucket without NPTv6 error = %v", entryPoint.name, err)
		}
	}

	const policy = `"ietf-ip:ipv6":{"goodkind-mwan-steering:translation":{
		"mode":"ietf-nat:nptv6","nptv6":{"internal-prefix":"fd01:203:405::/48",
		"external-source":"configured","external-prefix":"2001:db8:1::/48"}}},`
	configured := replaceOnce(
		t,
		document,
		`"goodkind-mwan-steering:wan":`,
		policy+`"goodkind-mwan-steering:wan":`,
	)
	settings, err := networkload.LoadOVS(writeDocument(t, configured), schema)
	if err != nil {
		t.Fatal(err)
	}

	mapping := settings.OpenFlow.Mappings["uplink-a"]
	if mapping.InternalPrefix.String() != "fd01:203:405::/48" ||
		mapping.ExternalPrefix.String() != "2001:db8:1::/48" {
		t.Fatalf("unexpected NPTv6 mapping: %+v", mapping)
	}

	implicit := replaceOnce(t, configured, `"external-source":"configured",`, "")
	settings, err = networkload.LoadOVS(writeDocument(t, implicit), schema)
	if err != nil {
		t.Fatal(err)
	}

	if got := settings.OpenFlow.Mappings["uplink-a"]; !reflect.DeepEqual(got, mapping) {
		t.Fatalf("implicit prefix source produced %+v, want %+v", got, mapping)
	}

	unknown := replaceOnce(
		t,
		configured,
		`"id": 7, "connection": "uplink-a"`,
		`"id": 7, "connection": "wan0"`,
	)
	if _, err := networkload.LoadOVS(writeDocument(t, unknown), schema); err == nil ||
		!strings.Contains(err.Error(), `unknown WAN connection "wan0"`) {
		t.Fatalf("unexpected result for interface name in connection: %v", err)
	}

	delegated := replaceOnce(
		t,
		configured,
		`"ietf-ip:ipv6":{`,
		`"ietf-ip:ipv6":{
		"goodkind-mwan-steering:dhcp":true, "goodkind-mwan-steering:delegation":{
		"hint":"::/48","duid-type":"link-layer-time","duid":"00:01:2a:5b:3c:4d:02:00:5e:00:53:01"},`,
	)
	delegated = replaceOnce(
		t,
		delegated,
		`"configured","external-prefix"`,
		`"delegated","expected-prefix"`,
	)
	settings, err = networkload.LoadOVS(writeDocument(t, delegated), schema)
	if err != nil {
		t.Fatal(err)
	}

	mapping = settings.OpenFlow.Mappings["uplink-a"]
	if mapping.ExternalPrefix.IsValid() || mapping.ExpectedPrefix.String() != "2001:db8:1::/48" {
		t.Fatalf("unexpected delegated NPTv6 mapping: %+v", mapping)
	}

	conflict := replaceOnce(t, delegated, `"expected-prefix"`, `"external-prefix"`)
	_, err = networkload.LoadOVS(writeDocument(t, conflict), schema)
	if err == nil ||
		!strings.Contains(err.Error(), "delegated source cannot configure external-prefix") {
		t.Fatalf("unexpected result for conflicting delegated and configured sources: %v", err)
	}
}

func TestLoadOVSRejectsCollidingRuleCookies(t *testing.T) {
	const schema = "../yangpub/schema"
	base := readFile(t, "testdata/ovs-openflow.json")
	colliding := replaceOnce(
		t,
		base,
		`"flow": [`,
		`"flow": [
          {
            "name": "wan-1f12547414d7f8ec",
            "priority": 10,
            "action": [{"id": 1, "drop": {}}]
          },
          {
            "name": "wan-4796b608b453eb1a",
            "priority": 20,
            "action": [{"id": 1, "drop": {}}]
          },`,
	)

	if _, err := networkload.LoadOVS(writeDocument(t, colliding), schema); err == nil ||
		!strings.Contains(err.Error(), "cookie conflict") {
		t.Fatalf("LoadOVS colliding cookies error = %v, want cookie conflict", err)
	}

	if _, err := networkjson.Decode(colliding); err == nil ||
		!strings.Contains(err.Error(), "cookie conflict") {
		t.Fatalf("Decode colliding cookies error = %v, want cookie conflict", err)
	}
}

func TestLoadOVS(t *testing.T) {
	settings, err := networkload.LoadOVS("testdata/ovs.json", "../yangpub/schema")
	if err != nil {
		t.Fatal(err)
	}

	if settings.Bridge != "br-mwan" || settings.DatapathType != "doca" ||
		settings.Offload != "doca" || len(settings.Ports) != 4 || settings.Ports[0].Type != "doca" {
		t.Fatalf("unexpected OVS settings: %+v", settings)
	}

	if _, err := networkload.LoadOVS(
		"../yang/instances/network-min.json",
		"../yangpub/schema",
	); err == nil {
		t.Fatal("LoadOVS accepted a kernel network document")
	}
}

func TestLoadOVSPortNumber(t *testing.T) {
	const schema = "../yangpub/schema"
	base := readFile(t, "testdata/ovs.json")
	document := replaceOnce(t, base, `"name": "p0"`, `"name": "p0", "ofport-request": 65279`)
	settings, err := networkload.LoadOVS(writeDocument(t, document), schema)
	if err != nil {
		t.Fatal(err)
	}

	number := settings.Ports[0].OFPortRequest
	if number == nil || *number != 65279 || settings.Ports[1].OFPortRequest != nil {
		t.Fatal("expected port 65279 on p0 and an automatic port number on p1")
	}

	for _, invalid := range []string{"0", "65280", "65279"} {
		rejected := replaceOnce(
			t,
			document,
			`"name": "p1"`,
			`"name": "p1", "ofport-request": `+invalid,
		)
		if _, err := networkload.LoadOVS(writeDocument(t, rejected), schema); err == nil {
			t.Fatalf("LoadOVS accepted ofport-request %s on p1", invalid)
		}
	}
}

func TestLoadOVSPortMTU(t *testing.T) {
	const schema = "../yangpub/schema"
	base := readFile(t, "testdata/ovs.json")
	document := replaceOnce(t, base, `"name": "p0"`, `"name": "p0", "mtu": 1600`)
	settings, err := networkload.LoadOVS(writeDocument(t, document), schema)
	if err != nil {
		t.Fatal(err)
	}

	if mtu := settings.Ports[0].MTU; mtu == nil || *mtu != 1600 || settings.Ports[1].MTU != nil {
		t.Fatal("expected an MTU of 1600 on p0 and an unset MTU on p1")
	}

	invalid := replaceOnce(t, document, `"mtu": 1600`, `"mtu": 67`)
	if _, err := networkload.LoadOVS(writeDocument(t, invalid), schema); err == nil ||
		!strings.Contains(err.Error(), "out of the allowed range") {
		t.Fatalf("LoadOVS returned %v for an MTU below 68 bytes", err)
	}
}

func TestIndirectGroupHealthCondition(t *testing.T) {
	const schema = "../yangpub/schema"
	base, err := os.ReadFile("testdata/ovs-health.json")
	if err != nil {
		t.Fatal(err)
	}

	indirect := replaceOnce(t, base, `"type": "select"`, `"type": "indirect"`)
	const want = "Apply health conditions to referring flows"
	if _, err := networkload.LoadOVS(writeDocument(t, indirect), schema); err == nil ||
		!strings.Contains(err.Error(), want) {
		t.Fatalf("LoadOVS returned an unexpected result for a conditional indirect bucket: %v", err)
	}

	if _, err := networkjson.Decode(indirect); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Decode returned an unexpected result for a conditional indirect bucket: %v", err)
	}

	unconditional := replaceOnce(
		t,
		indirect,
		`"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
		`"id": 7`,
	)
	if _, err := networkload.LoadOVS(writeDocument(t, unconditional), schema); err != nil {
		t.Fatalf("LoadOVS rejected a conditional flow that refers to an indirect group: %v", err)
	}
}

func TestLoadOVSHealthConditions(t *testing.T) {
	const fixture = "testdata/ovs-health.json"
	const schema = "../yangpub/schema"
	base, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}

	settings, err := networkload.LoadOVS(fixture, schema)
	if err != nil {
		t.Fatal(err)
	}

	flow := settings.OpenFlow.Flows[0]
	bucket := settings.OpenFlow.Groups[0].Buckets[0]
	if flow.Condition == nil || bucket.Condition == nil ||
		flow.Condition.Family != "any" ||
		bucket.Condition.Family != "any" ||
		flow.Condition.HealthyConnection != "uplink-a" ||
		bucket.Condition.HealthyConnection != "uplink-a" {
		t.Fatalf("loaded conditions: flow %+v, bucket %+v", flow.Condition, bucket.Condition)
	}

	// A WAN without an explicit connection ID uses its WAN name instead.
	implicit := replaceOnce(t, base, `"goodkind-mwan-steering:connection-id": "uplink-a",`, "")
	implicit = replaceOnce(t, implicit, `"name": "provider-a"`, `"name": "uplink-a"`)
	if _, err := networkload.LoadOVS(writeDocument(t, implicit), schema); err != nil {
		t.Fatalf("WAN name condition: %v", err)
	}

	tests := []struct{ name, before, after, want string }{
		{
			name:   "unknown bucket connection",
			before: `"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
			after:  `"id": 7, "condition": {"family": "any", "healthy-connection": "unknown"}`,
			want:   `OpenFlow group 1 bucket 7: health condition requires an enabled WAN health probe: "unknown"`,
		},
		{
			name:   "disabled flow probe",
			before: `"enabled": true`,
			after:  `"enabled": false`,
			want:   `OpenFlow flow "send-to-uplink": health condition requires an enabled WAN health probe: "uplink-a"`,
		},
		{
			name:   "empty condition",
			before: `"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
			after:  `"id": 7, "condition": {}`,
			want:   "connection-verdict",
		},
		{
			name:   "missing family",
			before: `"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
			after:  `"id": 7, "condition": {"healthy-connection": "uplink-a"}`,
			want:   "family",
		},
		{
			name:   "invalid family",
			before: `"id": 7, "condition": {"family": "any", "healthy-connection": "uplink-a"}`,
			after:  `"id": 7, "condition": {"family": "bogus", "healthy-connection": "uplink-a"}`,
			want:   "bogus",
		},
	}
	for _, test := range tests {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(t, base, test.before, test.after)
				_, err := networkload.LoadOVS(writeDocument(t, document), schema)
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("LoadOVS returned %v, want %q", err, test.want)
				}
			},
		)
	}
}

func TestLoadOVSUnhealthyConnection(t *testing.T) {
	base := string(readFile(t, "testdata/ovs-health.json"))
	document := strings.ReplaceAll(base, `"healthy-connection"`, `"unhealthy-connection"`)
	settings, err := networkload.LoadOVS(writeDocument(t, []byte(document)), "../yangpub/schema")
	if err != nil {
		t.Fatal(err)
	}

	if settings.OpenFlow.Flows[0].Condition.UnhealthyConnection != "uplink-a" ||
		settings.OpenFlow.Groups[0].Buckets[0].Condition.UnhealthyConnection != "uplink-a" {
		t.Fatal("missing unhealthy connection on the configured flow or bucket")
	}

	both := strings.Replace(
		document,
		`"unhealthy-connection":`,
		`"healthy-connection": "uplink-a", "unhealthy-connection":`,
		1,
	)
	if _, err := networkload.LoadOVS(
		writeDocument(t, []byte(both)),
		"../yangpub/schema",
	); err == nil {
		t.Fatal("LoadOVS accepted two health conditions on one entry")
	}

	if _, err := networkjson.Decode([]byte(both)); err == nil {
		t.Fatal("Decode accepted two health conditions on one entry")
	}
}

func TestLoadOVSGroupBucketCount(t *testing.T) {
	const wantError = "An indirect OpenFlow group requires exactly one bucket."

	base := readFile(t, "testdata/ovs.json")

	tests := []struct {
		name  string
		group string
		valid bool
	}{
		{name: "empty indirect", group: `{"id":1,"type":"indirect"}`},
		{
			name:  "one indirect bucket",
			group: `{"id":1,"type":"indirect","bucket":[{"id":1}]}`,
			valid: true,
		},
		{
			name:  "two indirect buckets",
			group: `{"id":1,"type":"indirect","bucket":[{"id":1},{"id":2}]}`,
		},
		{name: "empty select", group: `{"id":1,"type":"select"}`, valid: true},
	}
	for _, test := range tests {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(
					t,
					base,
					`"port":`,
					`"openflow":{"socket":"/run/openvswitch/br-mwan.mgmt","update-timeout-millis":2500,"reconnect-max-millis":1000,`+
						`"group":[`+test.group+`]},"port":`,
				)
				_, err := networkload.LoadOVS(writeDocument(t, document), "../yangpub/schema")
				if test.valid {
					if err != nil {
						t.Fatal(err)
					}

					return
				}

				if err == nil || !strings.Contains(err.Error(), wantError) {
					t.Fatalf("LoadOVS error = %v, want %q", err, wantError)
				}
			},
		)
	}
}

func TestLoadOVSRejectsKernelOnlySettings(t *testing.T) {
	const schema = "../yangpub/schema"

	base := readFile(t, "testdata/ovs.json")

	tests := []struct {
		name   string
		inject string
		want   string
	}{
		{
			name: "address mapping",
			inject: `"interface": [{
				"name": "wan0",
				"type": "iana-if-type:other",
				"ietf-ip:ipv6": {
					"goodkind-mwan-steering:translation": {
						"mode": "ietf-nat:nptv6",
						"nptv6": {
							"internal-prefix": "fd01:203:405::/48",
							"external-source": "configured",
							"external-prefix": "2001:db8:1::/48",
							"address-mapping": [{
								"name": "web",
								"internal": "fd01:203:405::10",
								"external-address": "2001:db8:1::10",
								"direction": "both",
								"delivery": "routed"
							}]
						}
					}
				}
			}],`,
			want: "ipv6/translation/nptv6/address-mapping",
		},
		{
			name: "steering policy",
			inject: `"goodkind-mwan-steering:steering-group": {
				"firewall": {},
				"policy": [{"name": "dns", "connection-id": "uplink-a", "protocol": "udp"}]
			},`,
			want: "steering-group/policy",
		},
	}

	for _, test := range tests {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(
					t,
					base,
					`"goodkind-mwan-steering:dataplane":`,
					test.inject+`"goodkind-mwan-steering:dataplane":`,
				)
				_, err := networkload.LoadOVS(writeDocument(t, document), schema)
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("LoadOVS error = %v, want %q", err, test.want)
				}
			},
		)
	}
}

func TestOVSGroupBucketValidation(t *testing.T) {
	const schema = "../yangpub/schema"
	const groupBlock = `{
          "id": 18, "type": "select",
          "bucket": [
            {"id": 1, "weight": 200, "action": [{"id": 1, "output": "mwan-of-a"}]},
            {"id": 2, "weight": 100, "action": [{"id": 1, "output": "mwan-of-b"}]}
          ]
        }`

	base := readFile(t, "testdata/ovs-openflow.json")

	validFF := replaceOnce(
		t,
		base,
		groupBlock,
		`{
          "id": 18, "type": "fast-failover",
          "bucket": [
            {"id": 1, "watch-port": "mwan-of-a", "action": [{"id": 1, "output": "mwan-of-a"}]},
            {"id": 2, "watch-group": 17, "action": [{"id": 1, "group": 17}]},
            {"id": 3, "watch-port": "LOCAL", "action": [{"id": 1, "output": "LOCAL"}]}
          ]
        }`,
	)
	settings, err := networkload.LoadOVS(writeDocument(t, validFF), schema)
	if err != nil {
		t.Fatalf("LoadOVS rejected valid fast-failover group: %v", err)
	}

	buckets := settings.OpenFlow.Groups[1].Buckets
	if buckets[0].WatchPort != "mwan-of-a" || buckets[0].WatchGroup != nil ||
		buckets[1].WatchGroup == nil || *buckets[1].WatchGroup != 17 ||
		buckets[2].WatchPort != "LOCAL" {
		t.Fatalf("unexpected fast-failover buckets: %+v", buckets)
	}

	validSelectWatch := replaceOnce(
		t,
		base,
		groupBlock,
		`{
          "id": 18, "type": "select", "selection-method": "hash",
          "bucket": [
            {"id": 1, "weight": 200, "watch-port": "mwan-of-a", "action": [{"id": 1, "output": "mwan-of-a"}]},
            {"id": 2, "weight": 100, "watch-group": 17, "action": [{"id": 1, "group": 17}]}
          ]
        }`,
	)
	selectSettings, err := networkload.LoadOVS(writeDocument(t, validSelectWatch), schema)
	if err != nil {
		t.Fatalf("LoadOVS rejected valid select group with watch properties: %v", err)
	}

	selectBuckets := selectSettings.OpenFlow.Groups[1].Buckets
	if selectBuckets[0].WatchPort != "mwan-of-a" || selectBuckets[0].Weight == nil ||
		*selectBuckets[0].Weight != 200 ||
		selectBuckets[1].WatchGroup == nil || *selectBuckets[1].WatchGroup != 17 {
		t.Fatalf("unexpected select group buckets: %+v", selectBuckets)
	}

	cases := []struct {
		name  string
		group string
		want  string
	}{
		{
			name: "weight on all group",
			group: `{
				"id": 18, "type": "all",
				"bucket": [{"id": 1, "weight": 10, "action": [{"id": 1, "output": "mwan-of-a"}]}]
			}`,
			want: "select",
		},
		{
			name: "weight on indirect group",
			group: `{
				"id": 18, "type": "indirect",
				"bucket": [{"id": 1, "weight": 10, "action": [{"id": 1, "output": "mwan-of-a"}]}]
			}`,
			want: "select",
		},
		{
			name: "weight on fast-failover group",
			group: `{
				"id": 18, "type": "fast-failover",
				"bucket": [{"id": 1, "weight": 10, "watch-port": "mwan-of-a", "action": [{"id": 1, "output": "mwan-of-a"}]}]
			}`,
			want: "select",
		},
		{
			name: "fast-failover bucket missing watch",
			group: `{
				"id": 18, "type": "fast-failover",
				"bucket": [{"id": 1, "action": [{"id": 1, "output": "mwan-of-a"}]}]
			}`,
			want: "watch-port or watch-group",
		},
		{
			name: "watch-port on all group",
			group: `{
				"id": 18, "type": "all",
				"bucket": [{"id": 1, "watch-port": "mwan-of-a", "action": [{"id": 1, "output": "mwan-of-a"}]}]
			}`,
			want: "fast-failover and select",
		},
		{
			name: "watch-group on indirect group",
			group: `{
				"id": 18, "type": "indirect",
				"bucket": [{"id": 1, "watch-group": 17, "action": [{"id": 1, "group": 17}]}]
			}`,
			want: "fast-failover and select",
		},
		{
			name: "unknown watch-port",
			group: `{
				"id": 18, "type": "fast-failover",
				"bucket": [{"id": 1, "watch-port": "missing-port", "action": [{"id": 1, "output": "mwan-of-a"}]}]
			}`,
			want: "watch-port",
		},
		{
			name: "unknown watch-group",
			group: `{
				"id": 18, "type": "fast-failover",
				"bucket": [{"id": 1, "watch-group": 99, "action": [{"id": 1, "output": "mwan-of-a"}]}]
			}`,
			want: "watch-group",
		},
		{
			name: "self watch-group",
			group: `{
				"id": 18, "type": "fast-failover",
				"bucket": [{"id": 1, "watch-group": 18, "action": [{"id": 1, "output": "mwan-of-a"}]}]
			}`,
			want: "watch-group",
		},
	}

	for _, test := range cases {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(t, base, groupBlock, test.group)
				if _, err := networkload.LoadOVS(writeDocument(t, document), schema); err == nil ||
					!strings.Contains(err.Error(), test.want) {
					t.Fatalf("LoadOVS error = %v, want %q", err, test.want)
				}

				if _, err := networkjson.Decode(document); err == nil ||
					!strings.Contains(err.Error(), test.want) {
					t.Fatalf("Decode error = %v, want %q", err, test.want)
				}
			},
		)
	}
}

func TestLoadOVSTimingSettings(t *testing.T) {
	const schema = "../yangpub/schema"

	type ovsTimings struct {
		startupTimeout uint32
		statusPoll     uint32
		portRetryMax   uint32
		updateTimeout  uint32
		reconnectMax   uint32
	}

	requireTimings := func(t *testing.T, document []byte, want ovsTimings) {
		t.Helper()

		loaded, err := networkload.LoadOVS(writeDocument(t, document), schema)
		if err != nil {
			t.Fatalf("LoadOVS returned error: %v", err)
		}

		if loaded.OpenFlow == nil {
			t.Fatal("LoadOVS returned nil OpenFlow config")
		}

		gotLoaded := ovsTimings{
			startupTimeout: loaded.TimeoutMillis,
			statusPoll:     loaded.StatusPollMillis,
			portRetryMax:   loaded.PortRetryMaxMillis,
			updateTimeout:  loaded.OpenFlow.UpdateTimeoutMillis,
			reconnectMax:   loaded.OpenFlow.ReconnectMaxMillis,
		}
		if gotLoaded != want {
			t.Fatalf("LoadOVS timings = %+v, want %+v", gotLoaded, want)
		}

		decoded, err := networkjson.Decode(document)
		if err != nil {
			t.Fatalf("Decode returned error: %v", err)
		}

		if decoded.OVS == nil || decoded.OVS.OpenFlow == nil {
			t.Fatalf("Decode returned incomplete OVS config: %+v", decoded.OVS)
		}

		gotDecoded := ovsTimings{
			startupTimeout: decoded.OVS.TimeoutMillis,
			statusPoll:     decoded.OVS.StatusPollMillis,
			portRetryMax:   decoded.OVS.PortRetryMaxMillis,
			updateTimeout:  decoded.OVS.OpenFlow.UpdateTimeoutMillis,
			reconnectMax:   decoded.OVS.OpenFlow.ReconnectMaxMillis,
		}
		if gotDecoded != want {
			t.Fatalf("Decode timings = %+v, want %+v", gotDecoded, want)
		}
	}

	base := readFile(t, "testdata/ovs-openflow.json")

	custom := replaceOnce(
		t,
		base,
		`"startup-timeout-millis": 10000,`,
		`"startup-timeout-millis": 15000,`,
	)
	custom = replaceOnce(t, custom, `"status-poll-millis": 50,`, `"status-poll-millis": 125,`)
	custom = replaceOnce(
		t,
		custom,
		`"port-retry-max-millis": 300000,`,
		`"port-retry-max-millis": 45000,`,
	)
	custom = replaceOnce(
		t,
		custom,
		`"reconnect-max-millis": 1000,`,
		`"reconnect-max-millis": 2500,`,
	)

	customWant := ovsTimings{
		startupTimeout: 15000,
		statusPoll:     125,
		portRetryMax:   45000,
		updateTimeout:  2500,
		reconnectMax:   2500,
	}
	requireTimings(t, custom, customWant)

	defaultCases := []struct {
		name   string
		remove []string
		want   ovsTimings
	}{
		{
			name:   "omit startup-timeout-millis",
			remove: []string{`"startup-timeout-millis": 15000,`},
			want: ovsTimings{
				startupTimeout: 10000,
				statusPoll:     125,
				portRetryMax:   45000,
				updateTimeout:  2500,
				reconnectMax:   2500,
			},
		},
		{
			name:   "omit status-poll-millis",
			remove: []string{`"status-poll-millis": 125,`},
			want: ovsTimings{
				startupTimeout: 15000,
				statusPoll:     50,
				portRetryMax:   45000,
				updateTimeout:  2500,
				reconnectMax:   2500,
			},
		},
		{
			name:   "omit port-retry-max-millis",
			remove: []string{`"port-retry-max-millis": 45000,`},
			want: ovsTimings{
				startupTimeout: 15000,
				statusPoll:     125,
				portRetryMax:   300000,
				updateTimeout:  2500,
				reconnectMax:   2500,
			},
		},
		{
			name:   "omit update-timeout-millis",
			remove: []string{`"update-timeout-millis": 2500,`},
			want: ovsTimings{
				startupTimeout: 15000,
				statusPoll:     125,
				portRetryMax:   45000,
				updateTimeout:  10000,
				reconnectMax:   2500,
			},
		},
		{
			name:   "omit reconnect-max-millis",
			remove: []string{`"reconnect-max-millis": 2500,`},
			want: ovsTimings{
				startupTimeout: 15000,
				statusPoll:     125,
				portRetryMax:   45000,
				updateTimeout:  2500,
				reconnectMax:   1000,
			},
		},
		{
			name: "omit all five timing fields",
			remove: []string{
				`"startup-timeout-millis": 15000,`,
				`"status-poll-millis": 125,`,
				`"port-retry-max-millis": 45000,`,
				`"update-timeout-millis": 2500,`,
				`"reconnect-max-millis": 2500,`,
			},
			want: ovsTimings{
				startupTimeout: 10000,
				statusPoll:     50,
				portRetryMax:   300000,
				updateTimeout:  10000,
				reconnectMax:   1000,
			},
		},
	}

	for _, test := range defaultCases {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := custom

				for _, target := range test.remove {
					document = replaceOnce(t, document, target, "")
				}

				requireTimings(t, document, test.want)
			},
		)
	}

	zeroCases := []struct {
		name        string
		old         string
		replacement string
		decodeWant  string
		schemaWant  string
	}{
		{
			name:        "zero startup-timeout-millis",
			old:         `"startup-timeout-millis": 10000,`,
			replacement: `"startup-timeout-millis": 0,`,
			decodeWant:  "startup-timeout-millis",
			schemaWant:  "Unsatisfied range",
		},
		{
			name:        "zero status-poll-millis",
			old:         `"status-poll-millis": 50,`,
			replacement: `"status-poll-millis": 0,`,
			decodeWant:  "status-poll-millis",
			schemaWant:  "Unsatisfied range",
		},
		{
			name:        "zero port-retry-max-millis",
			old:         `"port-retry-max-millis": 300000,`,
			replacement: `"port-retry-max-millis": 0,`,
			decodeWant:  "port-retry-max-millis",
			schemaWant:  "Unsatisfied range",
		},
		{
			name:        "zero update-timeout-millis",
			old:         `"update-timeout-millis": 2500,`,
			replacement: `"update-timeout-millis": 0,`,
			decodeWant:  "update-timeout-millis",
			schemaWant:  "Unsatisfied range",
		},
		{
			name:        "zero reconnect-max-millis",
			old:         `"reconnect-max-millis": 1000,`,
			replacement: `"reconnect-max-millis": 0,`,
			decodeWant:  "reconnect-max-millis",
			schemaWant:  "Unsatisfied range",
		},
	}

	for _, test := range zeroCases {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(t, base, test.old, test.replacement)
				if _, err := networkjson.Decode(document); err == nil ||
					!strings.Contains(err.Error(), test.decodeWant) {
					t.Fatalf("Decode error = %v, want %q", err, test.decodeWant)
				}

				if _, err := networkload.LoadOVS(
					writeDocument(t, document),
					schema,
				); err == nil || !strings.Contains(err.Error(), test.schemaWant) {
					t.Fatalf("LoadOVS error = %v, want %q", err, test.schemaWant)
				}
			},
		)
	}
}

func TestOVSLinkMTUOperand(t *testing.T) {
	const reference = `"${link-mtu:mwan-of-a}"`
	base := readFile(t, "testdata/ovs-openflow.json")
	base = replaceOnce(
		t,
		base,
		`"set-field": {"ipv4-src": "203.0.113.45"}`,
		`"check-pkt-larger": {"bytes": `+reference+`, "register": 0, "bit": 1}`,
	)

	for _, test := range []struct {
		name, mtu, operand, rejection string
		want                          uint16
	}{
		{"tunnel", "1450", reference, "", 1464},
		{"larger link", "1550", reference, "", 1564},
		{"literal bytes", "", "1500", "", 1500},
		{"missing MTU", "", reference, "set link/mtu", 0},
		{"missing interface", "1450", `"${link-mtu:bad}"`, "unknown interface", 0},
		{"frame too large", "65522", reference, "check-pkt-larger limit", 0},
		{"invalid placeholder", "1450", `"${link-mtu:}"`, "Invalid union value", 0},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(t, base, reference, test.operand)
				if test.mtu != "" {
					document = replaceOnce(
						t,
						document,
						`"name": "mwan-of-a", "type": "iana-if-type:other"`,
						`"name": "mwan-of-a", "type": "iana-if-type:other",`+
							`"goodkind-mwan-steering:link":{"mtu":`+test.mtu+`}`,
					)
				}

				settings, err := networkload.LoadOVS(
					writeDocument(t, document),
					"../yangpub/schema",
				)
				if test.rejection != "" {
					if err == nil || !strings.Contains(err.Error(), test.rejection) {
						t.Fatalf("LoadOVS error = %v, want %q", err, test.rejection)
					}

					return
				}

				if err != nil {
					t.Fatal(err)
				}

				got := settings.OpenFlow.Flows[0].Actions[0].CheckPktLarger
				if got == nil || got.Bytes.Bytes != test.want || got.Bytes.LinkMTU != "" ||
					got.Register != 0 || got.Bit != 1 {
					t.Fatalf("check-pkt-larger = %+v, want bytes=%d reg0[1]", got, test.want)
				}
			},
		)
	}
}

func TestLoadOVSRejectsUnknownRuleFields(t *testing.T) {
	base := readFile(t, "testdata/ovs-health.json")

	for _, test := range []struct {
		name, entry, field string
	}{
		{"flow raw match", `"name": "send-to-uplink",`, `"raw-match": ["gAAKAggA"],`},
		{
			"flow raw instruction",
			`"name": "send-to-uplink",`,
			`"raw-instruction": ["AAEACAEAAAA="],`,
		},
		{"flow input", `"name": "send-to-uplink",`, `"in-port": "wan0",`},
		{"flow protocol", `"name": "send-to-uplink",`, `"ether-type": 2048,`},
		{"flow output", `"name": "send-to-uplink",`, `"output": ["wan0"],`},
		{"flow group", `"name": "send-to-uplink",`, `"group-id": 1,`},
		{"group property", `"type": "select",`, `"raw-property": ["AAAAAAA="],`},
		{"bucket action", `"id": 7,`, `"raw-action": ["AAAAAAA="],`},
		{"bucket property", `"id": 7,`, `"raw-property": ["AAAAAAA="],`},
		{"bucket output", `"id": 7,`, `"output": "wan0",`},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(t, base, test.entry, test.entry+test.field)
				_, err := networkload.LoadOVS(writeDocument(t, document), "../yangpub/schema")
				if err == nil || !strings.Contains(err.Error(), "not found") {
					t.Fatalf("LoadOVS did not reject an unsupported rule field: %v", err)
				}
			},
		)
	}
}
