package netif

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func TestMatchesEchoReply4(t *testing.T) {
	t.Parallel()

	const (
		id  = 1234
		seq = 42
	)
	message := icmp.Message{
		Type: ipv4.ICMPTypeEchoReply,
		Code: 0,
		Body: &icmp.Echo{
			ID:   id,
			Seq:  seq,
			Data: []byte("mwan-v4probe"),
		},
	}
	packet, err := message.Marshal(nil)
	if err != nil {
		t.Fatalf("marshal echo reply: %v", err)
	}

	parsedMessage, err := icmp.ParseMessage(icmpV4Protocol, packet)
	if err != nil {
		t.Fatalf("parse echo reply: %v", err)
	}

	if !matchesEchoReply4(parsedMessage, id, seq) {
		t.Fatal("matching echo reply was rejected")
	}

	if matchesEchoReply4(parsedMessage, id, seq+1) {
		t.Fatal("echo reply with wrong sequence was accepted")
	}
}

func TestPeerMatchesTarget(t *testing.T) {
	t.Parallel()

	target := netip.MustParseAddr("1.1.1.1")
	if !peerMatchesTarget(&net.IPAddr{IP: net.ParseIP("1.1.1.1")}, target) {
		t.Fatal("reply from the target was rejected")
	}

	if peerMatchesTarget(&net.IPAddr{IP: net.ParseIP("8.8.8.8")}, target) {
		t.Fatal("reply from a different target was accepted")
	}

	if peerMatchesTarget(&net.UDPAddr{IP: net.ParseIP("1.1.1.1")}, target) {
		t.Fatal("reply with an unexpected peer type was accepted")
	}
}

func TestHTTPCheck4ReturnsStatusCode(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(
			func(
				response http.ResponseWriter,
				_ *http.Request,
			) {
				response.WriteHeader(http.StatusTeapot)
			},
		),
	)
	defer server.Close()

	statusCode, err := HTTPCheck4(context.Background(), "", server.URL, time.Second)
	if err != nil {
		t.Fatalf("HTTPCheck: %v", err)
	}

	if statusCode != http.StatusTeapot {
		t.Fatalf("HTTPCheck status = %d, want %d", statusCode, http.StatusTeapot)
	}
}

func TestHTTPProbeReturnsStatusAndTrimmedBody(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(
			func(
				response http.ResponseWriter,
				_ *http.Request,
			) {
				response.WriteHeader(http.StatusTeapot)
				if _, err := response.Write([]byte("  192.0.2.10\n")); err != nil {
					t.Errorf("write response: %v", err)
				}
			},
		),
	)
	defer server.Close()

	result, err := HTTPProbe(
		context.Background(),
		HTTPProbeSpec{
			Interface: "",
			Family:    "inet",
			Source:    netip.Addr{},
			URL:       server.URL,
			Method:    http.MethodGet,
			Timeout:   time.Second,
		},
	)
	if err != nil {
		t.Fatalf("HTTPProbe: %v", err)
	}

	if result.StatusCode != http.StatusTeapot {
		t.Fatalf("HTTPProbe status = %d, want %d", result.StatusCode, http.StatusTeapot)
	}

	if result.Body != "192.0.2.10" {
		t.Fatalf("HTTPProbe body = %q, want %q", result.Body, "192.0.2.10")
	}
}

func TestHTTPProbeRejectsResponseBodyOverLimit(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(
			func(
				response http.ResponseWriter,
				_ *http.Request,
			) {
				if _, err := response.Write([]byte(strings.Repeat("x", 4097))); err != nil {
					t.Errorf("write response: %v", err)
				}
			},
		),
	)
	defer server.Close()

	_, err := HTTPProbe(
		context.Background(),
		HTTPProbeSpec{
			Interface: "",
			Family:    "",
			Source:    netip.Addr{},
			URL:       server.URL,
			Method:    http.MethodGet,
			Timeout:   time.Second,
		},
	)
	if err == nil {
		t.Fatal("HTTPProbe accepted a response body larger than 4 KiB")
	}
}

func TestHTTPCheck4DoesNotApplyHTTPGetBodyLimit(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(
			func(
				response http.ResponseWriter,
				_ *http.Request,
			) {
				if _, err := response.Write([]byte(strings.Repeat("x", 4097))); err != nil {
					t.Errorf("write response: %v", err)
				}
			},
		),
	)
	defer server.Close()

	statusCode, err := HTTPCheck4(context.Background(), "", server.URL, time.Second)
	if err != nil {
		t.Fatalf("HTTPCheck: %v", err)
	}

	if statusCode != http.StatusOK {
		t.Fatalf("HTTPCheck status = %d, want %d", statusCode, http.StatusOK)
	}
}

func TestDHCPLeaseDeadlineAfterDelayedACK(t *testing.T) {
	for _, phase := range []string{
		"acquire",
		"restart",
		"renew",
		"rebind",
		"expired",
		"expired-renew",
	} {
		t.Run(
			phase,
			func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) { testDHCPLeaseDeadline(t, phase) })
			},
		)
	}
}

func testDHCPLeaseDeadline(t *testing.T, phase string) {
	t.Helper()
	const responseDelay = 1200 * time.Millisecond
	const renewal = 2 * time.Second
	const rebinding = 4 * time.Second
	const lifetime = 20 * time.Second
	address := net.IPv4(192, 0, 2, 8)
	server := net.IPv4(192, 0, 2, 1)
	requestSent := false
	requests := make(chan time.Time, 1)
	expired := phase == "expired" || phase == "expired-renew"

	reply := func(packet *dhcpv4.DHCPv4, send func(*dhcpv4.DHCPv4)) {
		if requestSent {
			return
		}

		responseType := dhcpv4.MessageTypeOffer
		responseLifetime := lifetime
		delay := time.Duration(0)
		if packet.MessageType() == dhcpv4.MessageTypeRequest {
			responseType = dhcpv4.MessageTypeAck
			renewing := !packet.ClientIPAddr.IsUnspecified()
			broadcast := packet.IsBroadcast()
			if phase == "rebind" && renewing && !broadcast {
				return
			}

			switch {
			case !renewing && (phase == "acquire" || phase == "restart" || phase == "expired"):
				delay = responseDelay
			case renewing && !broadcast && (phase == "renew" || phase == "expired-renew"):
				delay = responseDelay
			case renewing && broadcast && phase == "rebind":
				delay = responseDelay
			}
		}

		if delay != 0 {
			requestSent = true
			requests <- time.Now()
			if expired {
				responseLifetime = time.Second
			}
		}

		answer, err := dhcpv4.NewReplyFromRequest(
			packet,
			dhcpv4.WithMessageType(responseType),
			dhcpv4.WithYourIP(address),
			dhcpv4.WithOption(dhcpv4.OptServerIdentifier(server)),
			dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
			dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(renewal)),
			dhcpv4.WithOption(dhcpv4.OptRebindingTimeValue(rebinding)),
			dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(responseLifetime)),
		)
		if err != nil {
			t.Error(err)

			return
		}

		time.AfterFunc(delay, func() { send(answer) })
	}

	client := newDHCPTimingClient(t, time.Minute, reply)
	client.cfg.DiscoverTimeout = 5 * time.Second
	client.cfg.RequestTimeout = 5 * time.Second
	client.cfg.RenewTimeout = 5 * time.Second
	if phase == "restart" {
		client.cfg.CachedLease = &LeaseInfo{
			IP:               address,
			LinkHardwareAddr: client.origin.LinkHardwareAddr,
			ExpiresAt:        time.Now().Add(time.Minute),
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go client.run(ctx)
	deadline := time.After(lifetime)

	for {
		select {
		case event := <-client.Events:
			if event.State != LeaseBound && event.State != LeaseExpired {
				continue
			}

			var requestTime time.Time
			select {
			case requestTime = <-requests:
			default:
				continue
			}

			arrival := requestTime.Add(responseDelay)
			if !time.Now().Equal(arrival) {
				t.Fatalf(
					"received %s at %v, want ACK arrival at %v",
					event.State,
					time.Now(),
					arrival,
				)
			}

			if expired {
				if event.State != LeaseExpired || event.InvalidationEpoch != 1 {
					t.Fatalf("expired ACK published %v", event)
				}

				return
			}

			if event.State != LeaseBound || !event.IP.Equal(address) ||
				!event.AcquiredAt.Equal(arrival) ||
				!event.RenewAt.Equal(requestTime.Add(renewal)) ||
				!event.RebindAt.Equal(requestTime.Add(rebinding)) ||
				!event.ExpiresAt.Equal(requestTime.Add(lifetime)) {
				t.Fatalf(
					"assignment after delayed ACK at %v for request at %v = %+v",
					arrival,
					requestTime,
					event,
				)
			}

			return
		case <-deadline:
			t.Fatalf(
				"delayed %s ACK did not produce the expected assignment: %v",
				phase,
				client.LastLease(),
			)
		}
	}
}

func TestRulesMatch(t *testing.T) {
	cur := CurrentRule{
		Priority: 5,
		Mark:     0x42,
		IifName:  "lan0",
		UIDRange: "997-997",
		TableID:  500,
		Protocol: OwnedRuleProtocol,
	}

	cases := []struct {
		name string
		want DesiredRule
		ok   bool
	}{
		{
			"exact",
			DesiredRule{
				Priority: 5,
				Mark:     0x42,
				IifName:  "lan0",
				UIDRange: "997-997",
				TableID:  500,
			},
			true,
		},
		{
			"diff prio",
			DesiredRule{
				Priority: 6,
				Mark:     0x42,
				IifName:  "lan0",
				UIDRange: "997-997",
				TableID:  500,
			},
			false,
		},
		{
			"diff mark",
			DesiredRule{
				Priority: 5,
				Mark:     0x43,
				IifName:  "lan0",
				UIDRange: "997-997",
				TableID:  500,
			},
			false,
		},
		{
			"diff iif",
			DesiredRule{
				Priority: 5,
				Mark:     0x42,
				IifName:  "lan1",
				UIDRange: "997-997",
				TableID:  500,
			},
			false,
		},
		{
			"diff uid",
			DesiredRule{
				Priority: 5,
				Mark:     0x42,
				IifName:  "lan0",
				UIDRange: "996-996",
				TableID:  500,
			},
			false,
		},
		{
			"diff table",
			DesiredRule{
				Priority: 5,
				Mark:     0x42,
				IifName:  "lan0",
				UIDRange: "997-997",
				TableID:  254,
			},
			false,
		},
	}
	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				got := rulesMatch(cur, tc.want)
				if got != tc.ok {
					t.Fatalf("rulesMatch(%+v, %+v) = %v, want %v", cur, tc.want, got, tc.ok)
				}
			},
		)
	}
}

func TestRuleMarkAndIifRoundTrip(t *testing.T) {
	want := DesiredRule{
		Family:   "inet",
		Priority: 100,
		From:     "192.0.2.10",
		Mark:     0x42,
		IifName:  "lan0",
		UIDRange: "997-997",
		TableID:  500,
	}

	rule, err := buildNetlinkRule("inet", want)
	if err != nil {
		t.Fatalf("buildNetlinkRule: %v", err)
	}

	if rule.Mark != want.Mark {
		t.Fatalf("mark got %#x, want %#x", rule.Mark, want.Mark)
	}

	if rule.IifName != want.IifName {
		t.Fatalf("iif got %q, want %q", rule.IifName, want.IifName)
	}

	if rule.Protocol != OwnedRuleProtocol {
		t.Fatalf("protocol got %d, want %d", rule.Protocol, OwnedRuleProtocol)
	}

	current := ruleToCurrent(*rule)
	if current.Mark != want.Mark {
		t.Fatalf("current mark got %#x, want %#x", current.Mark, want.Mark)
	}

	if current.Protocol != OwnedRuleProtocol {
		t.Fatalf("current protocol got %d, want %d", current.Protocol, OwnedRuleProtocol)
	}

	if current.IifName != want.IifName {
		t.Fatalf("current iif got %q, want %q", current.IifName, want.IifName)
	}

	if !rulesMatch(current, want) {
		t.Fatalf("rulesMatch should match round-tripped rule: current=%+v want=%+v", current, want)
	}
}

func TestParseUIDRangeUint32(t *testing.T) {
	cases := []struct {
		in      string
		wantLo  uint32
		wantHi  uint32
		wantErr bool
	}{
		{"997-997", 997, 997, false},
		{"100-200", 100, 200, false},
		{"42", 42, 42, false},
		{"abc", 0, 0, true},
		{"100-x", 0, 0, true},
	}
	for _, tc := range cases {
		t.Run(
			tc.in,
			func(t *testing.T) {
				lo, hi, err := parseUIDRangeUint32(tc.in)
				if (err != nil) != tc.wantErr {
					t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
				}

				if !tc.wantErr && (lo != tc.wantLo || hi != tc.wantHi) {
					t.Fatalf("got %d-%d, want %d-%d", lo, hi, tc.wantLo, tc.wantHi)
				}
			},
		)
	}
}

func TestParseSelectorIPv6Single(t *testing.T) {
	// RFC 3849 documentation prefix
	ipnet, err := parseSelector("inet6", "2001:db8::1")
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	if ones, _ := ipnet.Mask.Size(); ones != 128 {
		t.Fatalf("expected /128 mask, got /%d", ones)
	}
}

func TestParseSelectorIPv4CIDR(t *testing.T) {
	// RFC 5737 documentation prefix
	ipnet, err := parseSelector("inet", "192.0.2.0/24")
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	if ones, _ := ipnet.Mask.Size(); ones != 24 {
		t.Fatalf("expected /24 mask, got /%d", ones)
	}

	if !ipnet.IP.Equal(net.ParseIP("192.0.2.0").To4()) {
		t.Fatalf("expected 192.0.2.0, got %s", ipnet.IP)
	}
}

func TestIsAllAddr(t *testing.T) {
	if !isAllAddr(nil) {
		t.Fatal("nil should be 'all'")
	}

	if !isAllAddr(&net.IPNet{
		IP:   net.IPv4zero,
		Mask: net.CIDRMask(0, 32),
	}) {
		t.Fatal("0.0.0.0/0 should be 'all'")
	}

	if !isAllAddr(&net.IPNet{
		IP:   net.IPv6unspecified,
		Mask: net.CIDRMask(0, 128),
	}) {
		t.Fatal("::/0 should be 'all'")
	}

	if isAllAddr(&net.IPNet{
		IP:   net.ParseIP("192.0.2.1"),
		Mask: net.CIDRMask(32, 32),
	}) {
		t.Fatal("192.0.2.1/32 should not be 'all'")
	}
}
