package netif

import (
	"testing"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/gateway/connectionid"
	"goodkind.io/mwan/gateway/interfaceintent"
)

func TestLinkMatchesConnection_KindNamed(t *testing.T) {
	t.Parallel()

	connection := interfaceintent.Connection{
		ID:    connectionid.ID("named-1"),
		Name:  "ovsbr0",
		Owner: interfaceintent.OwnerMWAN,
		Link:  &interfaceintent.Link{Kind: interfaceintent.KindNamed},
	}

	cases := []struct {
		name  string
		link  netlink.Link
		conn  interfaceintent.Connection
		match bool
	}{
		{
			name:  "matching name without alias",
			link:  &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0"}},
			conn:  connection,
			match: true,
		},
		{
			name: "matching name with unrelated alias",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "ovs-internal"},
			},
			conn:  connection,
			match: true,
		},
		{
			name: "matching name with same connection alias",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "mwan-link:named-1"},
			},
			conn:  connection,
			match: true,
		},
		{
			name:  "different name",
			link:  &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ovsbr1"}},
			conn:  connection,
			match: false,
		},
		{
			name: "mwan alias belonging to different connection",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "mwan-link:other-1"},
			},
			conn:  connection,
			match: false,
		},
		{
			name: "mwan alias when connection ID is empty",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "mwan-link:other-1"},
			},
			conn: interfaceintent.Connection{
				Name:  "ovsbr0",
				Owner: interfaceintent.OwnerMWAN,
				Link:  &interfaceintent.Link{Kind: interfaceintent.KindNamed},
			},
			match: false,
		},
	}

	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()
				got := linkMatchesConnection(testCase.link, testCase.conn)
				if got != testCase.match {
					t.Fatalf("linkMatchesConnection = %v, want %v", got, testCase.match)
				}
			},
		)
	}
}
