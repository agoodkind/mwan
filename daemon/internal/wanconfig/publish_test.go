package wanconfig

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
)

// recordingPublisher captures the one ReplaceConfig call Publish makes.
type recordingPublisher struct {
	ownedPaths []string
	items      []Item
	calls      int
	err        error
}

func (r *recordingPublisher) ReplaceConfig(
	_ context.Context,
	ownedPaths []string,
	items []Item,
) error {
	r.calls++
	r.ownedPaths = ownedPaths
	r.items = items

	return r.err
}

// TestPublish_ReplacesOwnedSubtreesWithTheProjection pins the write contract:
// one replace of exactly the owned subtrees carrying the projected items.
func TestPublish_ReplacesOwnedSubtreesWithTheProjection(t *testing.T) {
	t.Parallel()
	member := testMember("isp1", "enwan0")
	member.ProbePolicy = "isp1"
	member.TranslationV6 = &config.IPv6Translation{
		Mode: config.TranslationNPTv6,
		NPT: &config.NPTv6Translation{
			InternalPrefix: netip.MustParsePrefix("3d06:bad:b01:210::/60"),
			ExternalSource: config.PrefixConfigured,
			ExternalPrefix: netip.MustParsePrefix("2001:db8:a::/60"),
		},
	}
	gateway := testGateway(member)
	rec := &recordingPublisher{}

	if err := Publish(context.Background(), slog.Default(), rec, gateway); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	if rec.calls != 1 {
		t.Fatalf("ReplaceConfig calls = %d, want 1", rec.calls)
	}

	wantOwned := []string{
		"/ietf-interfaces:interfaces",
		"/ietf-nat:nat",
		"/goodkind-mwan-steering:daemon",
	}
	if !slices.Equal(rec.ownedPaths, wantOwned) {
		t.Fatalf("ownedPaths = %v, want %v", rec.ownedPaths, wantOwned)
	}

	wantItems, err := ConfigItems(gateway)
	if err != nil {
		t.Fatalf("ConfigItems: %v", err)
	}

	if !slices.Equal(rec.items, wantItems) {
		t.Fatalf("items = %v, want %v", rec.items, wantItems)
	}
}

// TestPublish_NeverWritesAnInvalidGateway pins that a gateway the projection
// rejects reaches the datastore zero times, so a bad config cannot half-write
// the tree.
func TestPublish_NeverWritesAnInvalidGateway(t *testing.T) {
	t.Parallel()

	rec := &recordingPublisher{}

	err := Publish(
		context.Background(),
		slog.Default(),
		rec,
		Gateway{InternalInterfaces: nil, Members: nil},
	)
	if !errors.Is(err, ErrInvalidGateway) {
		t.Fatalf("err = %v, want ErrInvalidGateway", err)
	}

	if rec.calls != 0 {
		t.Fatalf("ReplaceConfig calls = %d, want 0", rec.calls)
	}
}

// TestPublish_SurfacesTheDatastoreFailure pins that a datastore rejection
// comes back to the caller, who logs it and keeps the daemon running. The
// gateway is valid, so the error can only come from the datastore call.
func TestPublish_SurfacesTheDatastoreFailure(t *testing.T) {
	t.Parallel()
	rejection := errors.New("session start failed")
	rec := &recordingPublisher{err: rejection}
	err := Publish(
		context.Background(),
		slog.Default(),
		rec,
		testGateway(testMember("isp1", "enwan0")),
	)
	if rec.calls != 1 {
		t.Fatalf(
			"ReplaceConfig calls = %d, want 1: the gateway never reached the datastore",
			rec.calls,
		)
	}

	if !errors.Is(err, rejection) {
		t.Fatalf("err = %v, want the datastore rejection", err)
	}
}

func TestConfigItemsPublishesMWANOwnedDHCPv6RequestModes(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name        string
		ipv6        *interfaceintent.IPv6
		wantAddress bool
		wantPrefix  bool
	}{
		{
			name: "address only",
			ipv6: &interfaceintent.IPv6{
				Family: interfaceintent.Family{DHCP: new(true)},
				DHCPv6: &interfaceintent.DHCPv6{
					DUID:           "00:01:2a:5b:3c:4d:02:00:5e:00:53:01",
					IANAIAID:       new(uint32(41)),
					RequestAddress: new(true),
					RequestPrefix:  new(false),
					WithoutRA:      "solicit",
					UseDNS:         new(false),
				},
			},
			wantAddress: true,
		},
		{
			name: "prefix only",
			ipv6: &interfaceintent.IPv6{
				Family: interfaceintent.Family{DHCP: new(true)},
				Delegation: &interfaceintent.Delegation{
					DUID:      "00:01:2a:5b:3c:4d:02:00:5e:00:53:01",
					IAID:      new(uint32(41)),
					WithoutRA: "solicit",
				},
			},
			wantPrefix: true,
		},
		{
			name: "combined",
			ipv6: &interfaceintent.IPv6{
				Family: interfaceintent.Family{DHCP: new(true)},
				Delegation: &interfaceintent.Delegation{
					DUID:      "00:01:2a:5b:3c:4d:02:00:5e:00:53:01",
					IAID:      new(uint32(41)),
					WithoutRA: "solicit",
				},
				DHCPv6: &interfaceintent.DHCPv6{
					IANAIAID:       new(uint32(41)),
					RequestAddress: new(true),
				},
			},
			wantAddress: true,
			wantPrefix:  true,
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()
				gateway := testGateway()
				owned := testConnection("endhcp6")
				owned.Owner = interfaceintent.OwnerMWAN
				owned.Link = &interfaceintent.Link{Kind: interfaceintent.KindPhysical}
				owned.IPv6 = testCase.ipv6
				gateway.Connections = append(gateway.Connections, owned)
				items, err := ConfigItems(gateway)
				if err != nil {
					t.Fatalf("ConfigItems: %v", err)
				}

				served := make(map[string]string, len(items))
				for _, item := range items {
					served[item.Path] = item.Value
				}

				base := "/ietf-interfaces:interfaces/interface[name='endhcp6']/ietf-ip:ipv6/goodkind-mwan-steering:"
				if served[base+"dhcp"] != "true" {
					t.Fatalf("served DHCPv6 setting = %q", served[base+"dhcp"])
				}

				if testCase.wantAddress && served[base+"dhcpv6-client/address-iaid"] != "41" {
					t.Fatalf("served address IAID = %q", served[base+"dhcpv6-client/address-iaid"])
				}

				if testCase.wantPrefix && served[base+"delegation/iaid"] != "41" {
					t.Fatalf("served prefix IAID = %q", served[base+"delegation/iaid"])
				}
			},
		)
	}
}

func TestConfigItemsRejectsInvalidMWANOwnedDHCPv6Requests(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name   string
		client interfaceintent.DHCPv6
		want   string
	}{
		{
			name: "neither association",
			client: interfaceintent.DHCPv6{
				RequestAddress: new(false),
				RequestPrefix:  new(false),
				WithoutRA:      "solicit",
			},
			want: "must request an address or prefix",
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()
				gateway := testGateway()
				owned := testConnection("endhcp6")
				owned.Owner = interfaceintent.OwnerMWAN
				owned.Link = &interfaceintent.Link{Kind: interfaceintent.KindPhysical}
				testCase.client.DUID = "00:01:2a:5b:3c:4d:02:00:5e:00:53:01"
				owned.IPv6 = &interfaceintent.IPv6{
					Family: interfaceintent.Family{DHCP: new(true)},
					DHCPv6: &testCase.client,
				}
				gateway.Connections = append(gateway.Connections, owned)
				_, err := ConfigItems(gateway)
				if err == nil || !strings.Contains(err.Error(), testCase.want) {
					t.Fatalf("ConfigItems error = %v, want %q", err, testCase.want)
				}
			},
		)
	}
}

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
