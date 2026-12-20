package bgp

import (
	"net/netip"
	"testing"

	"goodkind.io/mwan/gateway/internal/bgpsession"
)

func TestProviderBFDLinkLocalScope(t *testing.T) {
	var session Session
	session.cfg.Interface = "wan0"
	session.cfg.LocalAddress = netip.MustParseAddr("fe80::1")
	session.cfg.PeerAddress = netip.MustParseAddr("fe80::2")
	session.peerKey = session.cfg.PeerAddress.String()
	check := func(local, remote string) {
		t.Helper()
		peer, err := session.peer()
		if err != nil {
			t.Fatal(err)
		}

		if peer.Transport.LocalAddress != local || peer.Conf.NeighborAddress != remote {
			t.Fatalf(
				"got local %s and remote %s, want %s and %s",
				peer.Transport.LocalAddress,
				peer.Conf.NeighborAddress,
				local,
				remote,
			)
		}
	}

	check("fe80::1", "fe80::2")
	session.cfg.BFD = new(bgpsession.BFD)
	check("fe80::1%wan0", "fe80::2%wan0")
	session.cfg.LocalAddress = netip.Addr{}
	session.cfg.PeerAddress = netip.MustParseAddr("2001:db8::2")
	check("", "2001:db8::2")
}

func TestProviderBFDParameters(t *testing.T) {
	var session Session
	session.cfg.Interface = "wan0"
	session.cfg.Families = []Family{FamilyIPv6Unicast}
	plain, err := session.peer()
	if err != nil || plain.Bfd != nil {
		t.Fatalf("peer without BFD: %v, %v", plain, err)
	}

	session.cfg.BFD = &bgpsession.BFD{MinTxMillis: 100, MinRxMillis: 300, Multiplier: 5}

	for _, test := range []struct {
		ttl      uint8
		port     uint32
		multihop bool
	}{
		{0, 3784, false},
		{1, 3784, false},
		{4, 4784, true},
	} {
		session.cfg.MultihopTTL = test.ttl
		peer, err := session.peer()
		if err != nil {
			t.Fatal(err)
		}

		bfd := peer.Bfd
		if bfd == nil || !bfd.Enabled || bfd.Port != test.port || bfd.Multihop != test.multihop ||
			bfd.DesiredMinimumTxInterval != 100000 || bfd.RequiredMinimumReceive != 300000 ||
			bfd.DetectionMultiplier != 5 || peer.Transport.BindInterface != "wan0" {
			t.Fatalf("TTL %d produced peer %v", test.ttl, peer)
		}
	}
}
