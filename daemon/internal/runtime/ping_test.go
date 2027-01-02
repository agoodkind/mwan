package runtime

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestICMPSpecForAddr(t *testing.T) {
	t.Parallel()

	v4Spec := icmpSpecForAddr(netip.MustParseAddr("192.0.2.1"))
	if v4Spec.isIPv6 || v4Spec.network != "ip4:icmp" || v4Spec.protoNum != icmpProtocolV4 {
		t.Fatalf("v4Spec=%+v unexpected", v4Spec)
	}

	v6Spec := icmpSpecForAddr(netip.MustParseAddr("2001:db8::1"))
	if !v6Spec.isIPv6 || v6Spec.network != "ip6:ipv6-icmp" || v6Spec.protoNum != icmpProtocolV6 {
		t.Fatalf("v6Spec=%+v unexpected", v6Spec)
	}
}

func TestMatchesICMPReply(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		addr      string
		replyType icmp.Type
		echoID    int
		seq       int
		wantID    int
		wantSeq   int
		want      bool
	}{
		{
			name:      "ipv4 matching reply",
			addr:      "192.0.2.1",
			replyType: ipv4.ICMPTypeEchoReply,
			echoID:    42,
			seq:       1,
			wantID:    42,
			wantSeq:   1,
			want:      true,
		},
		{
			name:      "ipv4 wrong sequence",
			addr:      "192.0.2.1",
			replyType: ipv4.ICMPTypeEchoReply,
			echoID:    42,
			seq:       2,
			wantID:    42,
			wantSeq:   1,
			want:      false,
		},
		{
			name:      "ipv4 request ignored",
			addr:      "192.0.2.1",
			replyType: ipv4.ICMPTypeEcho,
			echoID:    42,
			seq:       1,
			wantID:    42,
			wantSeq:   1,
			want:      false,
		},
		{
			name:      "ipv6 matching reply",
			addr:      "2001:db8::1",
			replyType: ipv6.ICMPTypeEchoReply,
			echoID:    99,
			seq:       3,
			wantID:    99,
			wantSeq:   3,
			want:      true,
		},
		{
			name:      "ipv6 wrong id",
			addr:      "2001:db8::1",
			replyType: ipv6.ICMPTypeEchoReply,
			echoID:    100,
			seq:       3,
			wantID:    99,
			wantSeq:   3,
			want:      false,
		},
	}

	for _, testCase := range tests {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				spec := icmpSpecForAddr(netip.MustParseAddr(testCase.addr))
				msg := icmp.Message{
					Type: testCase.replyType,
					Code: 0,
					Body: &icmp.Echo{
						ID:   testCase.echoID,
						Seq:  testCase.seq,
						Data: []byte("mwan-ping"),
					},
				}
				packet, err := msg.Marshal(nil)
				if err != nil {
					t.Fatalf("marshal: %v", err)
				}

				got := matchesICMPReply(packet, spec, testCase.wantID, testCase.wantSeq)
				if got != testCase.want {
					t.Fatalf("matchesICMPReply=%v want %v", got, testCase.want)
				}
			},
		)
	}
}

func TestPeerMatchesAddr(t *testing.T) {
	t.Parallel()

	v4Target := netip.MustParseAddr("192.0.2.10")
	if !peerMatchesAddr(&net.IPAddr{IP: net.ParseIP("192.0.2.10")}, v4Target) {
		t.Fatal("expected IPv4 match including IPv4-mapped slice")
	}

	if peerMatchesAddr(&net.IPAddr{IP: net.ParseIP("192.0.2.11")}, v4Target) {
		t.Fatal("expected IPv4 mismatch")
	}

	v6Target := netip.MustParseAddr("2001:db8::10")
	if !peerMatchesAddr(&net.IPAddr{IP: net.ParseIP("2001:db8::10")}, v6Target) {
		t.Fatal("expected IPv6 match")
	}

	if peerMatchesAddr(&net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: 53}, v6Target) {
		t.Fatal("expected non-IPAddr mismatch")
	}
}
