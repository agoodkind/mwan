package stream_test

import (
	"net/netip"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/result"
	"goodkind.io/mwan/fieldtest/internal/stream"
)

type fakeTraffic struct {
	snap stream.Snapshot
}

func (f fakeTraffic) Stop()                     {}
func (f fakeTraffic) Snapshot() stream.Snapshot { return f.snap }

func fourValidStreams() []stream.Stats {
	return []stream.Stats{
		{
			Name: "ipv4-out",
			Expected: stream.Packet{
				SrcAddr: netip.MustParseAddr("203.0.113.10"),
				SrcPort: 0,
				DstAddr: netip.MustParseAddr("198.51.100.2"),
				DstPort: 42001,
				TTL:     63,
			},
			Sent:     100,
			Received: 100,
			Observed: []stream.Packet{
				{
					SrcAddr: netip.MustParseAddr("203.0.113.10"),
					SrcPort: 54321,
					DstAddr: netip.MustParseAddr("198.51.100.2"),
					DstPort: 42001,
					TTL:     63,
				},
			},
		},
		{
			Name: "ipv4-reply",
			Expected: stream.Packet{
				SrcAddr: netip.MustParseAddr("198.51.100.2"),
				SrcPort: 42001,
				DstAddr: netip.MustParseAddr("10.0.0.2"),
				DstPort: 41001,
				TTL:     63,
			},
			Sent:     100,
			Received: 100,
			Observed: []stream.Packet{
				{
					SrcAddr: netip.MustParseAddr("198.51.100.2"),
					SrcPort: 42001,
					DstAddr: netip.MustParseAddr("10.0.0.2"),
					DstPort: 41001,
					TTL:     63,
				},
			},
		},
		{
			Name: "ipv6-out",
			Expected: stream.Packet{
				SrcAddr: netip.MustParseAddr("2001:db8:10:e9fe::2"),
				SrcPort: 41002,
				DstAddr: netip.MustParseAddr("2001:db8:20::2"),
				DstPort: 42002,
				TTL:     63,
			},
			Sent:     100,
			Received: 100,
			Observed: []stream.Packet{
				{
					SrcAddr: netip.MustParseAddr("2001:db8:10:e9fe::2"),
					SrcPort: 41002,
					DstAddr: netip.MustParseAddr("2001:db8:20::2"),
					DstPort: 42002,
					TTL:     63,
				},
			},
		},
		{
			Name: "ipv6-in",
			Expected: stream.Packet{
				SrcAddr: netip.MustParseAddr("2001:db8:20::2"),
				SrcPort: 42003,
				DstAddr: netip.MustParseAddr("fd00:10::2"),
				DstPort: 41003,
				TTL:     63,
			},
			Sent:     100,
			Received: 100,
			Observed: []stream.Packet{
				{
					SrcAddr: netip.MustParseAddr("2001:db8:20::2"),
					SrcPort: 42003,
					DstAddr: netip.MustParseAddr("fd00:10::2"),
					DstPort: 41003,
					TTL:     63,
				},
			},
		},
	}
}

func TestNoPacketLoss(t *testing.T) {
	nilRes := stream.NoPacketLoss(nil).Evaluate()
	if nilRes.State != result.StateNotMeasured || nilRes.Verdict != result.VerdictFail {
		t.Fatalf("nil traffic: got %+v", nilRes)
	}

	okRes := stream.NoPacketLoss(fakeTraffic{
		snap: stream.Snapshot{
			Streams:  fourValidStreams(),
			Sent:     400,
			Received: 400,
			Lost:     0,
			HasData:  true,
		},
	}).Evaluate()
	if okRes.State != result.StateMeasured || okRes.Verdict != result.VerdictPass {
		t.Fatalf("expected pass: got %+v", okRes)
	}

	lossRes := stream.NoPacketLoss(fakeTraffic{
		snap: stream.Snapshot{
			Streams:  fourValidStreams(),
			Sent:     400,
			Received: 395,
			Lost:     5,
			HasData:  true,
		},
	}).Evaluate()
	if lossRes.State != result.StateMeasured || lossRes.Verdict != result.VerdictFail ||
		!strings.Contains(lossRes.Detail, "5") {
		t.Fatalf("expected 5 lost packets fail: got %+v", lossRes)
	}
}

func TestArrivedAsExpected(t *testing.T) {
	okRes := stream.ArrivedAsExpected(fakeTraffic{
		snap: stream.Snapshot{
			Streams:  fourValidStreams(),
			Sent:     400,
			Received: 400,
			HasData:  true,
		},
	}).Evaluate()
	if okRes.State != result.StateMeasured || okRes.Verdict != result.VerdictPass {
		t.Fatalf("expected pass for all 4 valid streams: got %+v", okRes)
	}

	cases := []struct {
		name       string
		mutate     func([]stream.Stats)
		wantDetail string
	}{
		{
			name: "wrong ipv4 src addr",
			mutate: func(s []stream.Stats) {
				s[0].Observed[0].SrcAddr = netip.MustParseAddr("10.0.0.2")
			},
			wantDetail: "src addr",
		},
		{
			name: "wrong ipv6 src port (RFC 6296 forbids port translation)",
			mutate: func(s []stream.Stats) {
				s[2].Observed[0].SrcPort = 55555
			},
			wantDetail: "src port",
		},
		{
			name: "wrong ipv6 dst addr",
			mutate: func(s []stream.Stats) {
				s[3].Observed[0].DstAddr = netip.MustParseAddr("2001:db8:10:e9fe::2")
			},
			wantDetail: "dst addr",
		},
		{
			name: "wrong dst port",
			mutate: func(s []stream.Stats) {
				s[1].Observed[0].DstPort = 9999
			},
			wantDetail: "dst port",
		},
		{
			name: "wrong ttl (unrouted packet)",
			mutate: func(s []stream.Stats) {
				s[0].Observed[0].TTL = 64
			},
			wantDetail: "ttl 64, want 63",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				stats := fourValidStreams()
				tc.mutate(stats)
				res := stream.ArrivedAsExpected(fakeTraffic{
					snap: stream.Snapshot{Streams: stats, Sent: 400, Received: 400, HasData: true},
				}).Evaluate()
				if res.State != result.StateMeasured || res.Verdict != result.VerdictFail ||
					!strings.Contains(res.Detail, tc.wantDetail) {
					t.Fatalf("got %+v, want fail containing %q", res, tc.wantDetail)
				}
			},
		)
	}
}
