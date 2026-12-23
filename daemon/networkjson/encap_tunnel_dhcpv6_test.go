//go:build cgo

package networkjson_test

import (
	"context"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller/moduleconfig"
	"goodkind.io/mwan/daemon/internal/controller/modules/addresses"
	ovsdp "goodkind.io/mwan/daemon/internal/dataplane/ovs"
	"goodkind.io/mwan/daemon/internal/wanconfig"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func TestIPv6AddressMappingsDecodeAndPublish(t *testing.T) {
	t.Parallel()

	document := mappingDocument(
		`{"name":"service-b","internal":"fd00:10:2::10","external-host":"::102","direction":"both","delivery":"local"},
		  {"name":"service-a","internal":"fd00:10:1::10","external-address":"2001:db8:100::101","direction":"inbound","delivery":"routed"}`,
	)
	loaded, err := networkload.Load(writeDocument(t, document), schemaDirForTest(t))
	if err != nil {
		t.Fatal(err)
	}

	var cfg config.Config
	loaded.Apply(&cfg)
	provider := cfg.Daemon.WAN["webpass"]
	if provider.TranslationV6 == nil || provider.TranslationV6.NPT == nil {
		t.Fatalf("missing NPT policy: %+v", loaded.Rejected)
	}

	want := []config.IPv6AddressMapping{
		{
			Name:         "service-b",
			Internal:     netip.MustParseAddr("fd00:10:2::10"),
			ExternalHost: netip.MustParseAddr("::102"),
			Direction:    config.AddressMappingBoth,
			Delivery:     interfaceintent.DeliveryLocal,
		},
		{
			Name:            "service-a",
			Internal:        netip.MustParseAddr("fd00:10:1::10"),
			ExternalAddress: netip.MustParseAddr("2001:db8:100::101"),
			Direction:       config.AddressMappingInbound,
			Delivery:        interfaceintent.DeliveryRouted,
		},
	}
	if got := provider.TranslationV6.NPT.AddressMappings; !slices.Equal(got, want) {
		t.Fatalf("decoded mappings = %+v, want %+v", got, want)
	}

	gateway := wanconfig.Gateway{
		InternalInterfaces: loaded.InternalInterfaces,
		Connections:        cfg.Daemon.Connections,
		Members: []wanconfig.Member{
			{
				Name:            "webpass",
				Iface:           provider.Iface,
				Tier:            provider.Tier,
				Weight:          uint16(provider.Weight),
				TableID:         uint32(provider.TableID),
				FwMark:          uint32(provider.FwMark),
				FwMarkPrio:      uint32(provider.FwMarkPrio),
				FromPrio:        uint32(provider.FromPrio),
				TranslationV6:   provider.TranslationV6,
				TranslationIDV4: wanconfig.TranslationInstanceID("webpass", "ipv4"),
				TranslationIDV6: wanconfig.TranslationInstanceID("webpass", "ipv6"),
			},
		},
	}
	var publisher mappingPublisher
	if err := wanconfig.Publish(t.Context(), slog.Default(), &publisher, gateway); err != nil {
		t.Fatal(err)
	}

	const base = "/ietf-interfaces:interfaces/interface[name='enwebpass0']/ietf-ip:ipv6/goodkind-mwan-steering:translation/nptv6/address-mapping"
	const mappingB = base + "[name='service-b']"
	const mappingA = base + "[name='service-a']"
	wantItems := []wanconfig.Item{
		{Path: mappingB + "/internal", Value: "fd00:10:2::10"},
		{Path: mappingB + "/direction", Value: "both"},
		{Path: mappingB + "/delivery", Value: "local"},
		{Path: mappingB + "/external-host", Value: "::102"},
		{Path: mappingA + "/internal", Value: "fd00:10:1::10"},
		{Path: mappingA + "/direction", Value: "inbound"},
		{Path: mappingA + "/delivery", Value: "routed"},
		{Path: mappingA + "/external-address", Value: "2001:db8:100::101"},
	}
	if !slices.Equal(publisher.mappings, wantItems) {
		t.Fatalf("published mappings = %+v, want %+v", publisher.mappings, wantItems)
	}
}

type mappingPublisher struct {
	mappings []wanconfig.Item
}

func (publisher *mappingPublisher) ReplaceConfig(
	_ context.Context,
	_ []string,
	items []wanconfig.Item,
) error {
	for _, item := range items {
		if strings.Contains(item.Path, "/address-mapping[") {
			publisher.mappings = append(publisher.mappings, item)
		}
	}

	return nil
}

func TestIPv6AddressMappingsRejectAmbiguity(t *testing.T) {
	t.Parallel()

	const validMapping = `{"name":"service-a","internal":"fd00:10:1::10","external-host":"::101","direction":"both","delivery":"routed"}`

	cases := []struct {
		name     string
		mappings string
		want     string
	}{
		{
			name:     "missing selector",
			mappings: strings.Replace(validMapping, `"external-host":"::101",`, "", 1),
			want:     "requires exactly one of",
		},
		{
			name: "both selectors",
			mappings: strings.Replace(
				validMapping,
				`"external-host"`,
				`"external-address":"2001:db8:100::101","external-host"`,
				1,
			),
			want: "requires exactly one of",
		},
		{
			name:     "invalid internal",
			mappings: strings.Replace(validMapping, "fd00:10:1::10", "ff02::1", 1),
			want:     "internal must be an IPv6 unicast address",
		},
		{
			name: "invalid fixed address",
			mappings: strings.Replace(
				validMapping,
				`"external-host":"::101"`,
				`"external-address":"192.0.2.1"`,
				1,
			),
			want: "external-address 192.0.2.1 must be",
		},
		{
			name:     "duplicate name",
			mappings: validMapping + "," + validMapping,
			want:     "duplicate address-mapping name",
		},
		{
			name: "duplicate inbound external address",
			mappings: validMapping +
				`,{"name":"other","internal":"fd00:10:2::10","external-address":"2001:db8:100::101","direction":"inbound","delivery":"routed"}`,
			want: "duplicate inbound external address",
		},
		{
			name: "conflicting outbound internal address",
			mappings: validMapping +
				`,{"name":"other","internal":"fd00:10:1::10","external-host":"::102","direction":"outbound","delivery":"routed"}`,
			want: "conflict for outbound internal address",
		},
		{
			name:     "overlapping host bits",
			mappings: strings.Replace(validMapping, "::101", "2001:db8:100::101", 1),
			want:     "overlaps external prefix",
		},
		{
			name:     "IPv4-mapped host",
			mappings: strings.Replace(validMapping, "::101", "::ffff:192.0.2.1", 1),
			want:     "must contain IPv6 host bits",
		},
	}

	for _, test := range cases {
		t.Run(
			test.name,
			func(t *testing.T) {
				t.Parallel()
				loaded, err := networkjson.Decode([]byte(mappingDocument(test.mappings)))
				if err != nil {
					t.Fatal(err)
				}

				requireOneRejection(t, loaded, "enwebpass0", "webpass", test.want)
			},
		)
	}
}

func mappingDocument(mappings string) string {
	return strings.Replace(
		validDocument,
		`"external-source": "delegated",
              "expected-prefix": "2001:db8:beef:200::/60"`,
		`"external-source": "configured",
              "external-prefix": "2001:db8:100::/48",
              "address-mapping": [`+mappings+`]`,
		1,
	)
}

func TestLoadSchemaRejectsInvalidTunnels(t *testing.T) {
	schemaDir := schemaDirForTest(t)
	_, data := readInstance(t, tunnelInstance)
	base := string(data)

	cases := []struct {
		name string
		edit documentEdit
	}{
		{
			name: "IPv6 remote-address",
			edit: documentEdit{old: tunnelRemote, replacement: `"remote-address": "2001:db8::1",`},
		},
		{
			name: "unspecified remote-address",
			edit: documentEdit{old: tunnelRemote, replacement: `"remote-address": "0.0.0.0",`},
		},
		{
			name: "multicast remote-address",
			edit: documentEdit{old: tunnelRemote, replacement: `"remote-address": "239.1.1.1",`},
		},
		{
			name: "limited broadcast remote-address",
			edit: documentEdit{
				old:         tunnelRemote,
				replacement: `"remote-address": "255.255.255.255",`,
			},
		},
		{
			name: "reserved remote-address",
			edit: documentEdit{old: tunnelRemote, replacement: `"remote-address": "240.0.0.1",`},
		},
		{
			name: "current network remote-address",
			edit: documentEdit{old: tunnelRemote, replacement: `"remote-address": "0.1.2.3",`},
		},
		{
			name: "loopback local-address",
			edit: documentEdit{old: tunnelLocal, replacement: `"local-address": "127.0.0.1",`},
		},
		{
			name: "multicast local-address",
			edit: documentEdit{old: tunnelLocal, replacement: `"local-address": "224.0.0.5",`},
		},
		{
			name: "limited broadcast local-address",
			edit: documentEdit{
				old:         tunnelLocal,
				replacement: `"local-address": "255.255.255.255",`,
			},
		},
		{
			name: "mtu below the IPv6 minimum",
			edit: documentEdit{old: tunnelMTU, replacement: `"mtu": 1279,`},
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

const testDUID = "00:01:2a:5b:3c:4d:02:00:5e:00:53:01"

func mwanDHCPv6Document(family string) string {
	owned := `{ "name": "endhcp6", "type": "iana-if-type:ethernetCsmacd",
        "goodkind-mwan-steering:connection-id": "owned-dhcp6",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": { "match": { "hardware-address": "02:00:5e:00:53:77" } },
        "ietf-ip:ipv6": ` + family + ` },`

	return strings.Replace(
		validDocument,
		`{ "name": "enmwanbr0", "type": "iana-if-type:other" }`,
		owned+` { "name": "enmwanbr0", "type": "iana-if-type:other" }`,
		1,
	)
}

func TestLoadMWANOwnedDHCPv6RequestModes(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name           string
		family         string
		wantAddress    bool
		wantDelegation bool
	}{
		{
			name: "address only",
			family: `{ "goodkind-mwan-steering:dhcp": true,
                "goodkind-mwan-steering:dhcpv6-client": {
                  "duid": "` + testDUID + `", "address-iaid": 41,
                  "request-address": true, "request-prefix": false,
                  "without-ra": "solicit", "use-dns": false } }`,
			wantAddress: true,
		},
		{
			name: "prefix only",
			family: `{ "goodkind-mwan-steering:dhcp": true,
                "goodkind-mwan-steering:delegation": {
                  "duid": "` + testDUID + `", "iaid": 41,
                  "hint": "::/60", "without-ra": "solicit" } }`,
			wantDelegation: true,
		},
		{
			name: "combined with equal numeric IAIDs",
			family: `{ "goodkind-mwan-steering:dhcp": true,
                "goodkind-mwan-steering:delegation": {
                  "duid": "` + testDUID + `", "iaid": 41,
                  "hint": "::/60", "without-ra": "solicit" },
                "goodkind-mwan-steering:dhcpv6-client": {
                  "address-iaid": 41, "request-address": true,
                  "request-prefix": true, "use-dns": false } }`,
			wantAddress:    true,
			wantDelegation: true,
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()
				loaded, err := networkload.Load(
					writeDocument(t, mwanDHCPv6Document(testCase.family)),
					schemaDirForTest(t),
				)
				if err != nil {
					t.Fatalf("Load: %v", err)
				}

				connection := requireConnection(t, loaded.Connections, "endhcp6")
				if connection.IPv6 == nil || connection.IPv6.DHCP == nil ||
					!*connection.IPv6.DHCP ||
					(connection.IPv6.Delegation != nil) != testCase.wantDelegation {
					t.Fatalf("DHCPv6 intent = %+v", connection.IPv6)
				}

				client := connection.IPv6.DHCPv6
				if testCase.wantAddress &&
					(client == nil || client.RequestAddress == nil || !*client.RequestAddress ||
						client.IANAIAID == nil || *client.IANAIAID != 41) {
					t.Fatalf("IA_NA intent = %+v", client)
				}

				foundClient := false
				foundAddress := false

				for _, claim := range loaded.Claims {
					if claim.ConnectionID != connection.ID || claim.Family != "ipv6" {
						continue
					}

					if claim.Kind == interfaceintent.ResourceDHCPv6 &&
						claim.Writer == interfaceintent.WriterMWANProtocol {
						foundClient = true
					}

					if claim.Kind == interfaceintent.ResourceAcquiredAddress &&
						claim.Writer == interfaceintent.WriterMWANAddress {
						foundAddress = true
					}
				}

				if !foundClient || !foundAddress {
					t.Fatalf("DHCPv6 ownership claims = %+v", loaded.Claims)
				}
			},
		)
	}
}

func TestLoadRejectsInvalidMWANOwnedDHCPv6Requests(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name   string
		family string
		want   string
	}{
		{
			name:   "neither association",
			family: `{ "goodkind-mwan-steering:dhcp": true, "goodkind-mwan-steering:dhcpv6-client": { "duid": "` + testDUID + `", "request-address": false, "request-prefix": false, "without-ra": "solicit" } }`,
			want:   "must request an address or prefix",
		},
		{
			name:   "missing address IAID",
			family: `{ "goodkind-mwan-steering:dhcp": true, "goodkind-mwan-steering:dhcpv6-client": { "duid": "` + testDUID + `", "request-address": true, "without-ra": "solicit" } }`,
			want:   "requires address IAID",
		},
		{
			name:   "missing prefix IAID",
			family: `{ "goodkind-mwan-steering:dhcp": true, "goodkind-mwan-steering:dhcpv6-client": { "duid": "` + testDUID + `", "request-prefix": true, "without-ra": "solicit" } }`,
			want:   "requires prefix IAID",
		},
		{
			name:   "information request",
			family: `{ "goodkind-mwan-steering:dhcp": true, "goodkind-mwan-steering:dhcpv6-client": { "duid": "` + testDUID + `", "address-iaid": 41, "request-address": true, "without-ra": "information-request" } }`,
			want:   "information-request cannot acquire",
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()
				_, err := networkload.Load(
					writeDocument(t, mwanDHCPv6Document(testCase.family)),
					schemaDirForTest(t),
				)
				if err == nil || !strings.Contains(err.Error(), testCase.want) {
					t.Fatalf("Load error = %v, want %q", err, testCase.want)
				}
			},
		)
	}
}

const (
	tunnelInstance = "network-tunnel.json"
	tunnelMTU      = `"mtu": 1480,`
	tunnelOwner    = `"goodkind-mwan-steering:owner": "mwan",`
	tunnelUnderlay = `"underlay": "enatt0",`
	tunnelRemote   = `"remote-address": "198.51.100.1",`
	tunnelLocal    = `"local-address": "192.0.2.130",`
)

func secondTunnel(underlay string, remote string) documentEdit {
	return documentEdit{
		old: internalLink,
		replacement: internalLink + `,
      {
        "name": "tun6in4b",
        "type": "iana-if-type:tunnel",
        "goodkind-mwan-steering:connection-id": "tunnel-6in4-b",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": {
          "tunnel": {
            "protocol": "6in4",
            "underlay": "` + underlay + `",
            "remote-address": "` + remote + `",
            "local-address": "192.0.2.130"
          }
        }
      }`,
	}
}

func TestLoadTunnelInstance(t *testing.T) {
	path, _ := readInstance(t, tunnelInstance)

	loaded, err := networkload.Load(path, schemaDirForTest(t))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	connection := requireConnection(t, loaded.Connections, "tun6in4")
	if connection.Owner != interfaceintent.OwnerMWAN || connection.Link == nil {
		t.Fatalf("tunnel connection = %+v", connection)
	}

	if connection.Link.Kind != interfaceintent.KindTunnel || connection.Link.MTU == nil ||
		*connection.Link.MTU != 1480 {
		t.Fatalf("tunnel link = %+v", connection.Link)
	}

	want := &interfaceintent.Tunnel{
		Protocol: interfaceintent.TunnelProtocol6in4,
		Underlay: "enatt0",
		Remote:   netip.MustParseAddr("198.51.100.1"),
		Local:    netip.MustParseAddr("192.0.2.130"),
		TTL:      new(uint8(64)),
	}
	if !reflect.DeepEqual(connection.Link.Tunnel, want) {
		t.Fatalf("tunnel = %+v, want %+v", connection.Link.Tunnel, want)
	}
}

func TestDecodeRejectsInvalidTunnels(t *testing.T) {
	_, data := readInstance(t, tunnelInstance)
	base := string(data)
	if _, err := networkjson.Decode(data); err != nil {
		t.Fatalf("Decode rejected the valid tunnel instance: %v", err)
	}

	cases := []struct {
		name string
		edit documentEdit
		want string
	}{
		{
			name: "owner other than mwan",
			edit: documentEdit{
				old:         tunnelOwner,
				replacement: `"goodkind-mwan-steering:owner": "external",`,
			},
			want: "tunnel link requires owner mwan",
		},
		{
			name: "underlay absent from the configuration",
			edit: documentEdit{old: tunnelUnderlay, replacement: `"underlay": "enmissing0",`},
			want: "tunnel underlay enmissing0 is not declared",
		},
		{
			name: "underlay is the tunnel",
			edit: documentEdit{old: tunnelUnderlay, replacement: `"underlay": "tun6in4",`},
			want: "tunnel underlay must be another interface",
		},
		{
			name: "underlay is another tunnel",
			edit: secondTunnel("tun6in4", "198.51.100.2"),
			want: "tunnel underlay tun6in4 is a tunnel",
		},
		{
			name: "tunnel with vlan",
			edit: documentEdit{
				old:         tunnelMTU,
				replacement: tunnelMTU + ` "vlan": { "parent": "enatt0", "id": 7 },`,
			},
			want: "link cannot include both a tunnel and a vlan",
		},
		{
			name: "tunnel with bridge-master",
			edit: documentEdit{
				old:         tunnelMTU,
				replacement: tunnelMTU + ` "bridge-master": "enmwanbr0",`,
			},
			want: "link cannot include both a tunnel and a bridge-master",
		},
		{
			name: "IPv6 remote-address",
			edit: documentEdit{old: tunnelRemote, replacement: `"remote-address": "2001:db8::1",`},
			want: "link/tunnel/remote-address 2001:db8::1 must be a unicast IPv4 address",
		},
		{
			name: "IPv6 local-address",
			edit: documentEdit{old: tunnelLocal, replacement: `"local-address": "2001:db8::2",`},
			want: "link/tunnel/local-address 2001:db8::2 must be a unicast IPv4 address",
		},
		{
			name: "limited broadcast remote-address",
			edit: documentEdit{
				old:         tunnelRemote,
				replacement: `"remote-address": "255.255.255.255",`,
			},
			want: "link/tunnel/remote-address 255.255.255.255 must be a unicast IPv4 address",
		},
		{
			name: "reserved remote-address",
			edit: documentEdit{old: tunnelRemote, replacement: `"remote-address": "240.0.0.1",`},
			want: "link/tunnel/remote-address 240.0.0.1 must be a unicast IPv4 address",
		},
		{
			name: "current network remote-address",
			edit: documentEdit{old: tunnelRemote, replacement: `"remote-address": "0.1.2.3",`},
			want: "link/tunnel/remote-address 0.1.2.3 must be a unicast IPv4 address",
		},
		{
			name: "loopback local-address",
			edit: documentEdit{old: tunnelLocal, replacement: `"local-address": "127.0.0.1",`},
			want: "link/tunnel/local-address 127.0.0.1 must be a unicast IPv4 address",
		},
		{
			name: "two tunnels with one underlay, local, and remote",
			edit: secondTunnel("enatt0", "198.51.100.1"),
			want: "interfaces tun6in4 and tun6in4b configure the same tunnel",
		},
		{
			name: "hardware-address on a tunnel",
			edit: documentEdit{
				old:         tunnelMTU,
				replacement: tunnelMTU + ` "hardware-address": "02:00:5e:00:53:09",`,
			},
			want: "tunnel link cannot include a hardware-address",
		},
		{
			name: "match on a tunnel",
			edit: documentEdit{
				old:         tunnelMTU,
				replacement: tunnelMTU + ` "match": { "driver": "igc" },`,
			},
			want: "tunnel link cannot include a device match",
		},
		{
			name: "protocol outside the enumeration",
			edit: documentEdit{old: `"protocol": "6in4",`, replacement: `"protocol": "gre",`},
			want: `link/tunnel/protocol "gre" is not supported`,
		},
		{
			name: "mtu below the IPv6 minimum",
			edit: documentEdit{old: tunnelMTU, replacement: `"mtu": 1279,`},
			want: "6in4 tunnel mtu 1279 is below the IPv6 minimum 1280",
		},
	}

	cases = append(
		cases,
		struct {
			name string
			edit documentEdit
			want string
		}{
			name: "IPv4 address on a 6in4 tunnel",
			edit: documentEdit{
				old:         `"ietf-ip:ipv6": {` + "\n" + `          "address": [{ "ip": "2001:db8:6::2", "prefix-length": 64 }]`,
				replacement: `"ietf-ip:ipv4": {` + "\n" + `          "address": [{ "ip": "192.0.2.131", "prefix-length": 30 }]`,
			},
			want: "a 6in4 tunnel transports only IPv6",
		},
	)
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				loaded, err := networkjson.Decode([]byte(editDocument(t, base, testCase.edit)))
				if rejection := rejectionText(loaded, err); !strings.Contains(
					rejection,
					testCase.want,
				) {
					t.Fatalf(
						"Decode rejection = %q, want it to contain %q",
						rejection,
						testCase.want,
					)
				}
			},
		)
	}
}

func TestDecodeRejectsTunnelMTUAboveConfiguredUnderlay(t *testing.T) {
	_, data := readInstance(t, tunnelInstance)
	ownedUnderlay := documentEdit{
		old: internalLink,
		replacement: internalLink + `,
      {
        "name": "brunder0",
        "type": "iana-if-type:bridge",
        "goodkind-mwan-steering:connection-id": "bridge-underlay",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": { "mtu": 1500 }
      }`,
	}
	document := editDocument(t, string(data), ownedUnderlay)
	document = editDocument(
		t,
		document,
		documentEdit{old: tunnelUnderlay, replacement: `"underlay": "brunder0",`},
	)
	if _, err := networkjson.Decode([]byte(document)); err != nil {
		t.Fatalf("Decode rejected tunnel mtu 1480 under underlay mtu 1500: %v", err)
	}

	document = editDocument(t, document, documentEdit{old: tunnelMTU, replacement: `"mtu": 1481,`})

	loaded, err := networkjson.Decode([]byte(document))
	want := "tunnel mtu 1481 exceeds underlay brunder0 mtu 1500 less the 20-byte outer header"
	if rejection := rejectionText(loaded, err); !strings.Contains(rejection, want) {
		t.Fatalf("Decode rejection = %q, want it to contain %q", rejection, want)
	}
}

func TestOVSLoadsHostServicesWithoutKernelTranslation(t *testing.T) {
	path := writeDocument(t, ovsHostDocument(validDocument))
	loaded, err := networkload.Load(path, schemaDirForTest(t))
	if err != nil {
		t.Fatal(err)
	}

	var settings config.Config
	loaded.Apply(&settings)
	modules, err := moduleconfig.Build(settings.Daemon, "wan", ovsdp.New(nil))
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"npt", "wan.routes", "steering"} {
		if _, selected := modules[name]; selected {
			t.Fatalf("OVS mode selected kernel module %s", name)
		}
	}

	local, ok := modules["addresses"].(addresses.Config)
	if !ok || len(local.Connections) != len(loaded.Connections) {
		t.Fatal("host address module did not receive configured interfaces")
	}

	for id, provider := range local.Providers {
		if provider.IPv4 != nil || provider.IPv6 != nil {
			t.Fatalf("host address module received translation settings for %s", id)
		}
	}

	if !loaded.Health["webpass"].Enabled {
		t.Fatal("OVS mode disabled probing for webpass")
	}
}

const managementGatewayInstance = "../yang/instances/network-min.json"

func TestLoadFirewallAllowsSSHOnManagementInterface(t *testing.T) {
	t.Parallel()
	loaded, err := networkload.Load(managementGatewayInstance, schemaDirForTest(t))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	ruleset, err := firewall.Compile(loaded.Firewall)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	for _, chain := range ruleset.Chains {
		if chain.Name != "input" {
			continue
		}

		for _, rule := range chain.Rules {
			if strings.Contains(rule.Expression+" ", "dport 22 ") &&
				strings.Contains(rule.Expression, "enmgmt0") {
				return
			}
		}
	}

	t.Fatal("input chain has no SSH accept on the management interface")
}
