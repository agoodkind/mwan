package networkload_test

// Dataplane restriction tests verify that libyang rejects kernel-only settings
// in OVS documents and rejects unread IETF and state leaves in both dataplanes,
// while accepting valid kernel and OVS documents.
//
// Example:
//
//	Setting wan/table-id on an OVS document fails ValidateAndDecode during
//	libyang schema validation because table-id requires dataplane = 'kernel'.

import (
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/networkload"
)

func TestOVSSchemaRejectsKernelOnlySettings(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"
	base := readFile(t, "testdata/ovs-health.json")

	cases := []struct {
		name   string
		before string
		after  string
		want   string
	}{
		{
			name:   "wan table-id",
			before: `"name": "provider-a",`,
			after:  `"name": "provider-a", "table-id": 100,`,
			want:   "When condition",
		},
		{
			name:   "wan fw-mark",
			before: `"name": "provider-a",`,
			after:  `"name": "provider-a", "fw-mark": 1,`,
			want:   "When condition",
		},
		{
			name:   "wan fw-mark-prio",
			before: `"name": "provider-a",`,
			after:  `"name": "provider-a", "fw-mark-prio": 100,`,
			want:   "When condition",
		},
		{
			name:   "wan from-prio",
			before: `"name": "provider-a",`,
			after:  `"name": "provider-a", "from-prio": 55,`,
			want:   "When condition",
		},
		{
			name:   "wan forced-dscp",
			before: `"name": "provider-a",`,
			after:  `"name": "provider-a", "forced-dscp": 8,`,
			want:   "When condition",
		},
		{
			name:   "interface steering container",
			before: `"goodkind-mwan-steering:wan": {`,
			after:  `"goodkind-mwan-steering:steering": {"tier": 0, "weight": 1}, "goodkind-mwan-steering:wan": {`,
			want:   "When condition",
		},
		{
			name:   "steering-group hash-mode",
			before: `"goodkind-mwan-steering:steering-group": {`,
			after:  `"goodkind-mwan-steering:steering-group": {"hash-mode": "source",`,
			want:   "When condition",
		},
		{
			name:   "steering-group reserved-tables",
			before: `"goodkind-mwan-steering:steering-group": {`,
			after:  `"goodkind-mwan-steering:steering-group": {"reserved-tables": [100],`,
			want:   "When condition",
		},
		{
			name:   "steering-group routes internal-network-v4",
			before: `"goodkind-mwan-steering:steering-group": {`,
			after:  `"goodkind-mwan-steering:steering-group": {"routes": {"internal-network-v4": ["10.0.0.0/24"]},`,
			want:   "When condition",
		},
		{
			name:   "steering-group policy",
			before: `"goodkind-mwan-steering:steering-group": {`,
			after: `"goodkind-mwan-steering:steering-group": {
				"firewall": {},
				"policy": [{"name": "dns", "connection-id": "uplink-a", "protocol": "udp"}],`,
			want: "When condition",
		},
		{
			name:   "ipv4 translation",
			before: `"goodkind-mwan-steering:wan": {`,
			after: `"ietf-ip:ipv4": {
				"goodkind-mwan-steering:translation": {"mode": "ietf-nat:napt44"}
			}, "goodkind-mwan-steering:wan": {`,
			want: "When condition",
		},
		{
			name:   "ipv6 translation native",
			before: `"goodkind-mwan-steering:wan": {`,
			after: `"ietf-ip:ipv6": {
				"goodkind-mwan-steering:translation": {"mode": "native"}
			}, "goodkind-mwan-steering:wan": {`,
			want: "OVS dataplane only supports ietf-nat:nptv6",
		},
		{
			name:   "ipv6 translation masquerade",
			before: `"goodkind-mwan-steering:wan": {`,
			after: `"ietf-ip:ipv6": {
				"goodkind-mwan-steering:translation": {"mode": "masquerade"}
			}, "goodkind-mwan-steering:wan": {`,
			want: "OVS dataplane only supports ietf-nat:nptv6",
		},
		{
			name:   "ipv6 nptv6 address-mapping",
			before: `"goodkind-mwan-steering:wan": {`,
			after: `"ietf-ip:ipv6": {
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
			}, "goodkind-mwan-steering:wan": {`,
			want: "When condition",
		},
		{
			name:   "wan bgp-session backup export",
			before: `"name": "provider-a",`,
			after: `"name": "provider-a",
				"bgp-session": [{
					"name": "upstream",
					"peer-address": "2001:db8:179::1",
					"local-as": 64512,
					"remote-as": 64513,
					"keepalive": 10,
					"hold": 30,
					"route-metric": 300,
					"export": [{
						"prefix": "2001:db8:b01::/60",
						"mode": "backup",
						"backup-for": ["uplink-a"],
						"next-hop": "2001:db8:179::2"
					}]
				}],`,
			want: "backup-for requires kernel ISP forwarding readiness",
		},
	}

	for _, test := range cases {
		t.Run(
			test.name,
			func(t *testing.T) {
				t.Parallel()
				document := replaceOnce(t, base, test.before, test.after)
				_, err := networkload.Load(writeDocument(t, document), schema)
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("Load error = %v, want %q", err, test.want)
				}
			},
		)
	}
}

func TestOVSSchemaAcceptsSupportedSettings(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"
	base := readFile(t, "testdata/ovs-health.json")

	// OVS allows routes/internal-interface, ipv6 nptv6 translation, and always BGP export.
	document := replaceOnce(
		t,
		base,
		`"interface": [`,
		`"interface": [{"name": "lan0", "type": "iana-if-type:other"},`,
	)
	document = replaceOnce(
		t,
		document,
		`"goodkind-mwan-steering:steering-group": {`,
		`"goodkind-mwan-steering:steering-group": {"routes": {"internal-interface": ["lan0"]},`,
	)
	document = replaceOnce(
		t,
		document,
		`"goodkind-mwan-steering:wan": {`,
		`"ietf-ip:ipv6": {
			"goodkind-mwan-steering:translation": {
				"mode": "ietf-nat:nptv6",
				"nptv6": {
					"internal-prefix": "fd01:203:405::/48",
					"external-source": "configured",
					"external-prefix": "2001:db8:1::/48"
				}
			}
		}, "goodkind-mwan-steering:wan": {`,
	)
	document = replaceOnce(
		t,
		document,
		`"name": "provider-a",`,
		`"name": "provider-a",
			"bgp-session": [{
				"name": "upstream",
				"peer-address": "2001:db8:179::1",
				"local-as": 64512,
				"remote-as": 64513,
				"keepalive": 10,
				"hold": 30,
				"route-metric": 300,
				"export": [{
					"prefix": "2001:db8:b01::/60",
					"mode": "always",
					"next-hop": "2001:db8:179::2"
				}]
			}],`,
	)

	if _, err := networkload.Load(writeDocument(t, document), schema); err != nil {
		t.Fatalf("Load rejected valid OVS settings: %v", err)
	}
}

func TestSchemaRejectsUnreadLeaves(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"
	kernelBase := readFile(t, "../yang/instances/network-min.json")

	cases := []struct {
		name   string
		before string
		after  string
	}{
		{
			name:   "interface description",
			before: `"name": "enwan0",`,
			after:  `"name": "enwan0", "description": "primary uplink",`,
		},
		{
			name:   "ipv4 mtu",
			before: `"match": { "driver": "igc" }` + "\n" + `        },` + "\n" + `        "ietf-ip:ipv4": {`,
			after:  `"match": { "driver": "igc" } }, "ietf-ip:ipv4": {"mtu": 1500,`,
		},
		{
			name:   "ipv6 mtu",
			before: `"goodkind-mwan-steering:dhcp": false,`,
			after:  `"mtu": 1500, "goodkind-mwan-steering:dhcp": false,`,
		},
		{
			name:   "ipv4 neighbor",
			before: `"match": { "driver": "igc" }` + "\n" + `        },` + "\n" + `        "ietf-ip:ipv4": {`,
			after:  `"match": { "driver": "igc" } }, "ietf-ip:ipv4": {"neighbor": [{"ip": "192.0.2.1", "link-layer-address": "02:00:5e:00:53:01"}],`,
		},
		{
			name:   "ipv6 neighbor",
			before: `"goodkind-mwan-steering:dhcp": false,`,
			after:  `"neighbor": [{"ip": "2001:db8::1", "link-layer-address": "02:00:5e:00:53:01"}], "goodkind-mwan-steering:dhcp": false,`,
		},
		{
			name:   "ipv6 dup-addr-detect-transmits",
			before: `"goodkind-mwan-steering:dhcp": false,`,
			after:  `"dup-addr-detect-transmits": 1, "goodkind-mwan-steering:dhcp": false,`,
		},
		{
			name:   "ietf-ip ipv6 autoconf container",
			before: `"goodkind-mwan-steering:dhcp": false,`,
			after:  `"autoconf": {"create-global-addresses": true}, "goodkind-mwan-steering:dhcp": false,`,
		},
		{
			name:   "wan v4-source state leaf",
			before: `"table-id": 100,`,
			after:  `"table-id": 100, "v4-source": "203.0.113.2",`,
		},
		{
			name:   "steering probe-policy state leaf",
			before: `"tier": 0,`,
			after:  `"tier": 0, "probe-policy": "isp1",`,
		},
	}

	for _, test := range cases {
		t.Run(
			test.name,
			func(t *testing.T) {
				t.Parallel()
				document := replaceOnce(t, kernelBase, test.before, test.after)
				if _, err := networkload.Load(writeDocument(t, document), schema); err == nil {
					t.Fatalf("Load accepted unsupported leaf %s", test.name)
				}
			},
		)
	}
}
