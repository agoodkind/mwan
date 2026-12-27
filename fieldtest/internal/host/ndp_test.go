package host_test

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/host"
)

func TestBuildUnsolicitedNAFrame(t *testing.T) {
	t.Parallel()

	mac := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x22}
	ipv6 := net.ParseIP("2001:db8:30::ffff")

	frame, err := host.BuildUnsolicitedNAFrame(mac, ipv6)
	if err != nil {
		t.Fatalf("BuildUnsolicitedNAFrame returned error: %v", err)
	}

	if len(frame) != 86 {
		t.Fatalf("len(frame) = %d, want 86", len(frame))
	}

	wantDstMAC := []byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x01}
	if !bytes.Equal(frame[0:6], wantDstMAC) {
		t.Fatalf("eth dst = %x, want %x", frame[0:6], wantDstMAC)
	}

	if !bytes.Equal(frame[6:12], mac) {
		t.Fatalf("eth src = %x, want %x", frame[6:12], mac)
	}

	if got := binary.BigEndian.Uint16(frame[12:14]); got != 0x86dd {
		t.Fatalf("ethertype = 0x%04x, want 0x86dd", got)
	}

	ipHdr := frame[14:54]
	if ipHdr[0] != 0x60 {
		t.Fatalf("ipv6 version byte = 0x%02x, want 0x60", ipHdr[0])
	}

	if got := binary.BigEndian.Uint16(ipHdr[4:6]); got != 32 {
		t.Fatalf("ipv6 payload length = %d, want 32", got)
	}

	if ipHdr[6] != 58 {
		t.Fatalf("ipv6 next header = %d, want 58", ipHdr[6])
	}

	if ipHdr[7] != 255 {
		t.Fatalf("ipv6 hop limit = %d, want 255", ipHdr[7])
	}

	wantSrc := netip.MustParseAddr("2001:db8:30::ffff").As16()
	wantDst := netip.MustParseAddr("ff02::1").As16()
	if !bytes.Equal(ipHdr[8:24], wantSrc[:]) {
		t.Fatalf("ipv6 src = %x, want %x", ipHdr[8:24], wantSrc[:])
	}

	if !bytes.Equal(ipHdr[24:40], wantDst[:]) {
		t.Fatalf("ipv6 dst = %x, want %x", ipHdr[24:40], wantDst[:])
	}

	icmp := frame[54:86]
	if icmp[0] != 136 || icmp[1] != 0 {
		t.Fatalf("icmpv6 type/code = %d/%d, want 136/0", icmp[0], icmp[1])
	}

	if icmp[4] != 0x20 || icmp[5] != 0 || icmp[6] != 0 || icmp[7] != 0 {
		t.Fatalf("icmpv6 flags = %x, want 20000000", icmp[4:8])
	}

	if !bytes.Equal(icmp[8:24], wantSrc[:]) {
		t.Fatalf("na target = %x, want %x", icmp[8:24], wantSrc[:])
	}

	if icmp[24] != 2 || icmp[25] != 1 || !bytes.Equal(icmp[26:32], mac) {
		t.Fatalf("target LLA option = %x, want type=2 len=1 mac=%x", icmp[24:32], mac)
	}

	gotSum := binary.BigEndian.Uint16(icmp[2:4])
	zeroed := append([]byte(nil), icmp...)
	zeroed[2] = 0
	zeroed[3] = 0
	wantSum := host.IPv6UpperChecksum(
		netip.MustParseAddr("2001:db8:30::ffff"),
		netip.MustParseAddr("ff02::1"),
		58,
		zeroed,
	)
	if gotSum != wantSum {
		t.Fatalf("icmpv6 checksum = 0x%04x, want 0x%04x", gotSum, wantSum)
	}
}

func TestBuildUnsolicitedNAFrameRejectsInvalidInputs(t *testing.T) {
	t.Parallel()

	mac := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x22}
	ipv6 := net.ParseIP("2001:db8:30::ffff")

	if _, err := host.BuildUnsolicitedNAFrame(net.HardwareAddr{0x01, 0x02}, ipv6); err == nil {
		t.Fatal("BuildUnsolicitedNAFrame accepted short MAC")
	}

	if _, err := host.BuildUnsolicitedNAFrame(mac, nil); err == nil {
		t.Fatal("BuildUnsolicitedNAFrame accepted nil IP")
	}

	if _, err := host.BuildUnsolicitedNAFrame(mac, net.ParseIP("203.0.113.1")); err == nil {
		t.Fatal("BuildUnsolicitedNAFrame accepted IPv4 address")
	}
}
