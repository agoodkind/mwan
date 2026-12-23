package loadgen_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/loadgen"
	"goodkind.io/mwan/fieldtest/internal/result"
	"goodkind.io/mwan/fieldtest/internal/stream"
)

func localListen(ctx context.Context, _ string, network string, addr string) (net.PacketConn, error) {
	var cfg net.ListenConfig

	return cfg.ListenPacket(ctx, network, addr)
}

func freeLocalPort(t *testing.T, network string, ip string) uint16 {
	t.Helper()
	var cfg net.ListenConfig
	conn, err := cfg.ListenPacket(context.Background(), network, net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("loopback %s %s unavailable: %v", network, ip, err)
	}
	defer func() { _ = conn.Close() }()

	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected local addr %T", conn.LocalAddr())
	}

	return uint16(udpAddr.Port)
}

func TestLoopbackIPv4ControlMessagesAndReplyTo(t *testing.T) {
	loopV4 := netip.MustParseAddr("127.0.0.1")
	probePort := freeLocalPort(t, "udp4", "127.0.0.1")
	ispPort := freeLocalPort(t, "udp4", "127.0.0.1")

	streams := []stream.Stream{
		{
			Name:   "ipv4-out",
			SendNS: "probe",
			RecvNS: "isp",
			Packet: stream.Packet{
				SrcAddr: loopV4,
				SrcPort: probePort,
				DstAddr: loopV4,
				DstPort: ispPort,
				TTL:     55,
			},
			Expected: stream.Packet{
				SrcAddr: loopV4,
				SrcPort: 0,
				DstAddr: loopV4,
				DstPort: ispPort,
				TTL:     55,
			},
			Rate:  500,
			Limit: 10,
		},
		{
			Name:   "ipv4-reply",
			SendNS: "isp",
			RecvNS: "probe",
			Packet: stream.Packet{
				SrcAddr: loopV4,
				SrcPort: ispPort,
				TTL:     57,
			},
			Expected: stream.Packet{
				SrcAddr: loopV4,
				SrcPort: ispPort,
				DstAddr: loopV4,
				DstPort: probePort,
				TTL:     57,
			},
			Rate:    500,
			Limit:   10,
			ReplyTo: "ipv4-out",
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	traffic, err := loadgen.Start(ctx, streams, localListen)
	if err != nil {
		t.Fatalf("Start IPv4 loopback streams: %v", err)
	}

	if err := traffic.Wait(ctx); err != nil {
		t.Fatalf("Wait IPv4 loopback streams: %v", err)
	}

	loss := stream.NoPacketLoss(traffic).Evaluate()
	if loss.State != result.StateMeasured || loss.Verdict != result.VerdictPass {
		t.Fatalf("NoPacketLoss failed: %+v", loss)
	}

	arrived := stream.ArrivedAsExpected(traffic).Evaluate()
	if arrived.State != result.StateMeasured || arrived.Verdict != result.VerdictPass {
		t.Fatalf("ArrivedAsExpected failed: %+v", arrived)
	}
}

func TestLoopbackIPv6ControlMessages(t *testing.T) {
	loopV6 := netip.MustParseAddr("::1")
	srcPort := freeLocalPort(t, "udp6", "::1")
	dstPort := freeLocalPort(t, "udp6", "::1")

	streams := []stream.Stream{
		{
			Name:   "ipv6-out",
			SendNS: "probe",
			RecvNS: "isp",
			Packet: stream.Packet{
				SrcAddr: loopV6,
				SrcPort: srcPort,
				DstAddr: loopV6,
				DstPort: dstPort,
				TTL:     59,
			},
			Expected: stream.Packet{
				SrcAddr: loopV6,
				SrcPort: srcPort,
				DstAddr: loopV6,
				DstPort: dstPort,
				TTL:     59,
			},
			Rate:  500,
			Limit: 10,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	traffic, err := loadgen.Start(ctx, streams, localListen)
	if err != nil {
		t.Fatalf("Start IPv6 loopback stream: %v", err)
	}

	if err := traffic.Wait(ctx); err != nil {
		t.Fatalf("Wait IPv6 loopback stream: %v", err)
	}

	arrived := stream.ArrivedAsExpected(traffic).Evaluate()
	if arrived.State != result.StateMeasured || arrived.Verdict != result.VerdictPass {
		t.Fatalf("IPv6 ArrivedAsExpected failed: %+v", arrived)
	}
}
