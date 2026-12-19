package wanconfig

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/interfaceintent"
)

func TestConfigItems_KindNamedOmitsEmptyLinkLeaves(t *testing.T) {
	t.Parallel()

	gateway := testGateway()
	owned := testConnection("ovsbr0")
	owned.Type = "iana-if-type:other"
	owned.Owner = interfaceintent.OwnerMWAN
	owned.Link = &interfaceintent.Link{Kind: interfaceintent.KindNamed}
	owned.IPv4 = &interfaceintent.IPv4{
		Family: interfaceintent.Family{
			Addresses: []interfaceintent.Address{
				{
					Prefix:  netip.MustParsePrefix("192.0.2.10/24"),
					Purpose: interfaceintent.PurposeLocal,
				},
			},
			Forwarding: new(true),
		},
	}
	owned.IPv6 = &interfaceintent.IPv6{
		Family: interfaceintent.Family{
			Addresses: []interfaceintent.Address{
				{
					Prefix:  netip.MustParsePrefix("2001:db8:1::10/64"),
					Purpose: interfaceintent.PurposeLocal,
				},
			},
		},
	}
	gateway.Connections = append(gateway.Connections, owned)

	items, err := ConfigItems(gateway)
	if err != nil {
		t.Fatalf("ConfigItems: %v", err)
	}

	base := "/ietf-interfaces:interfaces/interface[name='ovsbr0']"
	linkPrefix := base + "/goodkind-mwan-steering:link"
	served := make(map[string]string, len(items))

	for _, item := range items {
		if strings.HasPrefix(item.Path, linkPrefix) {
			t.Fatalf("unexpected link leaf %s = %q", item.Path, item.Value)
		}

		served[item.Path] = item.Value
	}

	for path, want := range map[string]string{
		base + "/type":                                                    "iana-if-type:other",
		base + "/goodkind-mwan-steering:owner":                            "mwan",
		base + "/ietf-ip:ipv4/forwarding":                                 "true",
		base + "/ietf-ip:ipv4/address[ip='192.0.2.10']/prefix-length":     "24",
		base + "/ietf-ip:ipv6/address[ip='2001:db8:1::10']/prefix-length": "64",
	} {
		if got := served[path]; got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}

func TestConfigItems_KindNamedEmitsConfiguredLinkSettings(t *testing.T) {
	t.Parallel()

	gateway := testGateway()
	owned := testConnection("virt0")
	owned.Type = "iana-if-type:propVirtual"
	owned.Owner = interfaceintent.OwnerMWAN
	mtu := uint32(1400)
	owned.Link = &interfaceintent.Link{
		Kind:            interfaceintent.KindNamed,
		MTU:             &mtu,
		HardwareAddress: "02:00:5e:00:53:88",
		BridgeMaster:    "eninternal0",
	}
	gateway.Connections = append(gateway.Connections, owned)

	items, err := ConfigItems(gateway)
	if err != nil {
		t.Fatalf("ConfigItems: %v", err)
	}

	base := "/ietf-interfaces:interfaces/interface[name='virt0']/goodkind-mwan-steering:link"

	served := make(map[string]string, len(items))
	for _, item := range items {
		served[item.Path] = item.Value
	}

	for path, want := range map[string]string{
		base + "/mtu":              "1400",
		base + "/hardware-address": "02:00:5e:00:53:88",
		base + "/bridge-master":    "eninternal0",
	} {
		if got := served[path]; got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}

func TestConfigItems_RejectsInvalidLinkKind(t *testing.T) {
	t.Parallel()

	gateway := testGateway()
	owned := testConnection("badkind0")
	owned.Owner = interfaceintent.OwnerMWAN
	owned.Link = &interfaceintent.Link{Kind: interfaceintent.Kind("unknown")}
	gateway.Connections = append(gateway.Connections, owned)

	_, err := ConfigItems(gateway)
	if !errors.Is(err, ErrInvalidGateway) {
		t.Fatalf("ConfigItems error = %v, want ErrInvalidGateway", err)
	}
}
