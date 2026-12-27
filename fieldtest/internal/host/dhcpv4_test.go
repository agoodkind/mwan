package host_test

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/runner"
)

func buildTestDHCPv4ClientPacket(
	xid uint32,
	mac []byte,
	msgType uint8,
	serverID netip.Addr,
) []byte {
	buf := make([]byte, 240)
	buf[0] = 1 // BOOTREQUEST
	buf[1] = 1 // Ethernet
	buf[2] = 6 // MAC length
	binary.BigEndian.PutUint32(buf[4:8], xid)
	binary.BigEndian.PutUint16(buf[10:12], 0x8000) // broadcast flag
	copy(buf[28:34], mac)
	copy(buf[236:240], []byte{99, 130, 83, 99})

	buf = append(buf, 53, 1, msgType)
	if serverID.IsValid() {
		raw := serverID.As4()
		buf = append(buf, 54, 4)
		buf = append(buf, raw[:]...)
	}

	buf = append(buf, 255)

	return buf
}

func parseReplyOptions(t *testing.T, reply []byte) map[uint8][]byte {
	t.Helper()

	if len(reply) < 240 {
		t.Fatalf("reply length = %d, want >= 240", len(reply))
	}

	opts := make(map[uint8][]byte)
	idx := 240

	for idx < len(reply) {
		code := reply[idx]
		idx++

		if code == 0 {
			continue
		}

		if code == 255 {
			break
		}

		if idx >= len(reply) {
			t.Fatalf("truncated option %d", code)
		}

		optLen := int(reply[idx])
		idx++

		if idx+optLen > len(reply) {
			t.Fatalf("option %d length %d out of bounds", code, optLen)
		}

		opts[code] = append([]byte(nil), reply[idx:idx+optLen]...)
		idx += optLen
	}

	return opts
}

func TestDHCPv4DiscoverOfferAndRequestAck(t *testing.T) {
	t.Parallel()

	spec := runner.DHCPv4ServerSpec{
		Namespace:     "isp",
		Link:          "nic1",
		ServerIP:      netip.MustParseAddr("203.0.113.1"),
		ClientIP:      netip.MustParseAddr("203.0.113.10"),
		PrefixLen:     24,
		RouterIP:      netip.MustParseAddr("203.0.113.1"),
		LeaseDuration: 5 * time.Minute,
		InitialDelay:  0,
	}
	clientMAC := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x02}

	cases := []struct {
		name          string
		reqType       uint8
		reqServerID   netip.Addr
		wantReplyType uint8
	}{
		{
			name:          "DHCPDISCOVER produces DHCPOFFER",
			reqType:       host.DHCPv4MsgDiscover,
			reqServerID:   netip.Addr{},
			wantReplyType: host.DHCPv4MsgOffer,
		},
		{
			name:          "DHCPREQUEST produces DHCPACK",
			reqType:       host.DHCPv4MsgRequest,
			reqServerID:   spec.ServerIP,
			wantReplyType: host.DHCPv4MsgAck,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				const wantXID uint32 = 0x1234abcd
				raw := buildTestDHCPv4ClientPacket(wantXID, clientMAC, tc.reqType, tc.reqServerID)

				req, err := host.ParseDHCPv4Request(raw)
				if err != nil {
					t.Fatalf("ParseDHCPv4Request failed: %v", err)
				}

				if req.XID != wantXID {
					t.Fatalf("XID = %#x, want %#x", req.XID, wantXID)
				}

				if req.MsgType != tc.reqType {
					t.Fatalf("MsgType = %d, want %d", req.MsgType, tc.reqType)
				}

				reply, shouldSend, err := host.BuildDHCPv4Reply(req, spec)
				if err != nil {
					t.Fatalf("BuildDHCPv4Reply failed: %v", err)
				}

				if !shouldSend {
					t.Fatal("BuildDHCPv4Reply returned shouldSend = false, want true")
				}

				if reply[0] != 2 {
					t.Fatalf("reply op = %d, want 2 (BOOTREPLY)", reply[0])
				}

				if gotXID := binary.BigEndian.Uint32(reply[4:8]); gotXID != wantXID {
					t.Fatalf("reply XID = %#x, want %#x", gotXID, wantXID)
				}

				if !bytes.Equal(reply[16:20], spec.ClientIP.AsSlice()) {
					t.Fatalf("yiaddr = %v, want %v", net.IP(reply[16:20]), spec.ClientIP)
				}

				if !bytes.Equal(reply[20:24], spec.ServerIP.AsSlice()) {
					t.Fatalf("siaddr = %v, want %v", net.IP(reply[20:24]), spec.ServerIP)
				}

				if !bytes.Equal(reply[28:34], clientMAC) {
					t.Fatalf("chaddr = %x, want %x", reply[28:34], clientMAC)
				}

				opts := parseReplyOptions(t, reply)
				if got := opts[53]; len(got) != 1 || got[0] != tc.wantReplyType {
					t.Fatalf("option 53 = %v, want [%d]", got, tc.wantReplyType)
				}

				if got := opts[54]; !bytes.Equal(got, spec.ServerIP.AsSlice()) {
					t.Fatalf("option 54 = %v, want %v", got, spec.ServerIP)
				}

				if got := opts[51]; len(got) != 4 || binary.BigEndian.Uint32(got) != 300 {
					t.Fatalf("option 51 = %v, want 300s", got)
				}

				if got := opts[1]; !bytes.Equal(got, []byte{255, 255, 255, 0}) {
					t.Fatalf("option 1 (subnet mask) = %v, want 255.255.255.0", got)
				}

				if got := opts[3]; !bytes.Equal(got, spec.RouterIP.AsSlice()) {
					t.Fatalf("option 3 (router) = %v, want %v", got, spec.RouterIP)
				}
			},
		)
	}
}

func TestDHCPv4IgnoresOtherServerID(t *testing.T) {
	t.Parallel()

	spec := runner.DHCPv4ServerSpec{
		Namespace:     "isp",
		Link:          "nic1",
		ServerIP:      netip.MustParseAddr("203.0.113.1"),
		ClientIP:      netip.MustParseAddr("203.0.113.10"),
		PrefixLen:     24,
		RouterIP:      netip.MustParseAddr("203.0.113.1"),
		LeaseDuration: 5 * time.Minute,
		InitialDelay:  0,
	}

	raw := buildTestDHCPv4ClientPacket(
		0xdeadbeef,
		[]byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x02},
		host.DHCPv4MsgRequest,
		netip.MustParseAddr("203.0.113.254"),
	)

	req, err := host.ParseDHCPv4Request(raw)
	if err != nil {
		t.Fatalf("ParseDHCPv4Request failed: %v", err)
	}

	reply, shouldSend, err := host.BuildDHCPv4Reply(req, spec)
	if err != nil {
		t.Fatalf("BuildDHCPv4Reply failed: %v", err)
	}

	if shouldSend || reply != nil {
		t.Fatalf("BuildDHCPv4Reply = (%d bytes, %v), want ignored", len(reply), shouldSend)
	}
}

func TestParseDHCPv4RequestRejectsInvalidPackets(t *testing.T) {
	t.Parallel()

	short := make([]byte, 100)
	if _, err := host.ParseDHCPv4Request(short); err == nil {
		t.Fatal("expected error for short packet")
	}

	badCookie := make([]byte, 244)
	badCookie[0] = 1
	badCookie[2] = 6
	if _, err := host.ParseDHCPv4Request(badCookie); err == nil {
		t.Fatal("expected error for bad magic cookie")
	}

	noMsgType := make([]byte, 241)
	noMsgType[0] = 1
	noMsgType[2] = 6
	copy(noMsgType[236:240], []byte{99, 130, 83, 99})
	noMsgType[240] = 255
	if _, err := host.ParseDHCPv4Request(noMsgType); err == nil {
		t.Fatal("expected error for missing option 53")
	}
}

func TestDHCPv4ReplyDest(t *testing.T) {
	t.Parallel()

	bcastReq := host.DHCPv4Request{Flags: 0x8000}
	if got := host.DHCPv4ReplyDest(bcastReq); !got.Equal(net.IPv4bcast) {
		t.Fatalf("broadcast dest = %v, want %v", got, net.IPv4bcast)
	}

	unicastReq := host.DHCPv4Request{
		CIAddr: [4]byte{203, 0, 113, 10},
		Flags:  0,
	}
	want := net.IPv4(203, 0, 113, 10)
	if got := host.DHCPv4ReplyDest(unicastReq); !got.Equal(want) {
		t.Fatalf("unicast dest = %v, want %v", got, want)
	}
}

func TestDHCPv4RenewMismatchReturnsNak(t *testing.T) {
	t.Parallel()

	spec := runner.DHCPv4ServerSpec{
		Namespace:     "isp",
		Link:          "nic1",
		ServerIP:      netip.MustParseAddr("203.0.113.1"),
		ClientIP:      netip.MustParseAddr("203.0.113.20"),
		PrefixLen:     24,
		RouterIP:      netip.MustParseAddr("203.0.113.1"),
		LeaseDuration: 12 * time.Second,
		InitialDelay:  0,
	}
	clientMAC := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x02}

	raw := buildTestDHCPv4ClientPacket(0x55667788, clientMAC, host.DHCPv4MsgRequest, netip.Addr{})
	copy(raw[12:16], netip.MustParseAddr("203.0.113.10").AsSlice())

	req, err := host.ParseDHCPv4Request(raw)
	if err != nil {
		t.Fatalf("ParseDHCPv4Request failed: %v", err)
	}

	reply, shouldSend, err := host.BuildDHCPv4Reply(req, spec)
	if err != nil {
		t.Fatalf("BuildDHCPv4Reply failed: %v", err)
	}

	if !shouldSend {
		t.Fatal("BuildDHCPv4Reply returned shouldSend = false, want true")
	}

	opts := parseReplyOptions(t, reply)
	if got := opts[53]; len(got) != 1 || got[0] != host.DHCPv4MsgNak {
		t.Fatalf("option 53 = %v, want [%d] (DHCPNAK)", got, host.DHCPv4MsgNak)
	}

	if got := opts[54]; !bytes.Equal(got, spec.ServerIP.AsSlice()) {
		t.Fatalf("option 54 = %v, want %v", got, spec.ServerIP)
	}

	if !bytes.Equal(reply[16:20], []byte{0, 0, 0, 0}) {
		t.Fatalf("NAK yiaddr = %v, want 0.0.0.0", net.IP(reply[16:20]))
	}
}
