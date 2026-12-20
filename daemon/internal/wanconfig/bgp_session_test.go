package wanconfig

import (
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/internal/bgpsession"
	"goodkind.io/mwan/gateway/internal/config"
)

func TestConfigItemsBGPBFD(t *testing.T) {
	member := testMember("transit", "wan0")
	member.BGPSessions = []config.BGPSession{
		{Session: bgpsession.Config{Name: "plain"}},
		{Session: bgpsession.Config{Name: "upstream", BFD: &bgpsession.BFD{MinRxMillis: 300}}},
	}
	items, err := ConfigItems(testGateway(member))
	if err != nil {
		t.Fatal(err)
	}

	var got []Item

	for _, item := range items {
		if strings.Contains(item.Path, "/bfd") {
			got = append(got, item)
		}
	}

	const base = "/ietf-interfaces:interfaces/interface[name='wan0']/goodkind-mwan-steering:wan/bgp-session[name='upstream']/bfd"
	want := []Item{{Path: base}, {Path: base + "/min-rx-millis", Value: "300"}}
	if !slices.Equal(got, want) {
		t.Fatalf("BFD items = %+v, want %+v", got, want)
	}
}
