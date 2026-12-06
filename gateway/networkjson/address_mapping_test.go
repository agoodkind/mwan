//go:build cgo

package networkjson_test

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/wanconfig"
	"goodkind.io/mwan/gateway/networkjson"
	"goodkind.io/mwan/gateway/networkload"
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
	provider := cfg.IfMgr.WAN["webpass"]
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
		Connections:        cfg.IfMgr.Connections,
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
