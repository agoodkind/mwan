package host_test

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/runner"
)

func buildTestDHCPv6ClientPacket(
	msgType uint8,
	txID [3]byte,
	clientDUID []byte,
	serverDUID []byte,
	iaid uint32,
	prefixes []netip.Prefix,
) []byte {
	buf := []byte{msgType, txID[0], txID[1], txID[2]}
	buf = appendTestDHCPv6Opt(buf, 1, clientDUID)
	if len(serverDUID) > 0 {
		buf = appendTestDHCPv6Opt(buf, 2, serverDUID)
	}

	iapd := make([]byte, 0, 12)
	iapd = binary.BigEndian.AppendUint32(iapd, iaid)
	iapd = binary.BigEndian.AppendUint32(iapd, 0)
	iapd = binary.BigEndian.AppendUint32(iapd, 0)

	for _, pfx := range prefixes {
		sub := make([]byte, 0, 25)
		sub = binary.BigEndian.AppendUint32(sub, 16)
		sub = binary.BigEndian.AppendUint32(sub, 20)
		sub = append(sub, uint8(pfx.Bits()))
		raw := pfx.Masked().Addr().As16()
		sub = append(sub, raw[:]...)
		iapd = appendTestDHCPv6Opt(iapd, 26, sub)
	}

	buf = appendTestDHCPv6Opt(buf, 25, iapd)

	return buf
}

func appendTestDHCPv6Opt(dst []byte, code uint16, value []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, code)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(value)))
	dst = append(dst, value...)

	return dst
}

type parsedIAPrefix struct {
	prefix    netip.Prefix
	preferred uint32
	valid     uint32
}

func parseDHCPv6ReplyOptions(t *testing.T, reply []byte) (map[uint16][]byte, []parsedIAPrefix) {
	t.Helper()

	if len(reply) < 4 {
		t.Fatalf("reply length = %d, want >= 4", len(reply))
	}

	opts := make(map[uint16][]byte)
	idx := 4

	for idx < len(reply) {
		if idx+4 > len(reply) {
			t.Fatalf("truncated option header at %d", idx)
		}

		code := binary.BigEndian.Uint16(reply[idx : idx+2])
		optLen := int(binary.BigEndian.Uint16(reply[idx+2 : idx+4]))
		idx += 4

		if idx+optLen > len(reply) {
			t.Fatalf("option %d length %d out of bounds", code, optLen)
		}

		opts[code] = append([]byte(nil), reply[idx:idx+optLen]...)
		idx += optLen
	}

	var prefixes []parsedIAPrefix
	if iapd, ok := opts[25]; ok && len(iapd) >= 12 {
		subIdx := 12
		for subIdx < len(iapd) {
			subCode := binary.BigEndian.Uint16(iapd[subIdx : subIdx+2])
			subLen := int(binary.BigEndian.Uint16(iapd[subIdx+2 : subIdx+4]))
			subIdx += 4
			subVal := iapd[subIdx : subIdx+subLen]
			subIdx += subLen

			if subCode == 26 && len(subVal) >= 25 {
				pref := binary.BigEndian.Uint32(subVal[0:4])
				valid := binary.BigEndian.Uint32(subVal[4:8])
				plen := int(subVal[8])
				addr := netip.AddrFrom16([16]byte(subVal[9:25]))
				prefixes = append(
					prefixes,
					parsedIAPrefix{
						prefix:    netip.PrefixFrom(addr, plen).Masked(),
						preferred: pref,
						valid:     valid,
					},
				)
			}
		}
	}

	return opts, prefixes
}

func TestDHCPv6SolicitAdvertiseAndRequestReply(t *testing.T) {
	t.Parallel()

	clientDUID := []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x02}
	serverDUID := []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0xff}
	spec := runner.DHCPv6ServerSpec{
		Namespace:         "isp",
		Link:              "nic1",
		ServerDUID:        serverDUID,
		DelegatedPrefix:   netip.MustParsePrefix("2001:db8:10::/48"),
		T1:                6 * time.Second,
		T2:                10 * time.Second,
		PreferredLifetime: 16 * time.Second,
		ValidLifetime:     20 * time.Second,
	}

	cases := []struct {
		name          string
		msgType       uint8
		reqServerID   []byte
		wantReplyType uint8
		wantPrefOpt   bool
	}{
		{
			name:          "SOLICIT produces ADVERTISE with preference 255",
			msgType:       host.DHCPv6MsgSolicit,
			reqServerID:   nil,
			wantReplyType: host.DHCPv6MsgAdvertise,
			wantPrefOpt:   true,
		},
		{
			name:          "REQUEST produces REPLY",
			msgType:       host.DHCPv6MsgRequest,
			reqServerID:   serverDUID,
			wantReplyType: host.DHCPv6MsgReply,
			wantPrefOpt:   false,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				txID := [3]byte{0xaa, 0xbb, 0xcc}
				raw := buildTestDHCPv6ClientPacket(
					tc.msgType,
					txID,
					clientDUID,
					tc.reqServerID,
					1,
					nil,
				)

				req, err := host.ParseDHCPv6Request(raw)
				if err != nil {
					t.Fatalf("ParseDHCPv6Request failed: %v", err)
				}

				reply, shouldSend, err := host.BuildDHCPv6Reply(req, spec)
				if err != nil {
					t.Fatalf("BuildDHCPv6Reply failed: %v", err)
				}

				if !shouldSend {
					t.Fatal("BuildDHCPv6Reply returned shouldSend = false, want true")
				}

				if reply[0] != tc.wantReplyType {
					t.Fatalf("reply type = %d, want %d", reply[0], tc.wantReplyType)
				}

				if [3]byte(reply[1:4]) != txID {
					t.Fatalf("reply txID = %x, want %x", reply[1:4], txID)
				}

				opts, prefixes := parseDHCPv6ReplyOptions(t, reply)
				if !bytes.Equal(opts[1], clientDUID) {
					t.Fatalf("client DUID = %x, want %x", opts[1], clientDUID)
				}

				if !bytes.Equal(opts[2], serverDUID) {
					t.Fatalf("server DUID = %x, want %x", opts[2], serverDUID)
				}

				if tc.wantPrefOpt && (len(opts[7]) != 1 || opts[7][0] != 255) {
					t.Fatalf("preference option = %v, want [255]", opts[7])
				}

				if len(prefixes) != 1 || prefixes[0].prefix != spec.DelegatedPrefix ||
					prefixes[0].preferred != 16 || prefixes[0].valid != 20 {
					t.Fatalf(
						"prefixes = %+v, want single %s (16/20)",
						prefixes,
						spec.DelegatedPrefix,
					)
				}
			},
		)
	}
}

func TestDHCPv6RenewRotatesPrefixAndWithdrawsOldPrefix(t *testing.T) {
	t.Parallel()

	clientDUID := []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x02}
	serverDUID := []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0xff}
	oldPrefix := netip.MustParsePrefix("2001:db8:10::/48")
	newPrefix := netip.MustParsePrefix("2001:db8:11::/48")
	spec := runner.DHCPv6ServerSpec{
		Namespace:         "isp",
		Link:              "nic1",
		ServerDUID:        serverDUID,
		DelegatedPrefix:   newPrefix,
		T1:                6 * time.Second,
		T2:                10 * time.Second,
		PreferredLifetime: 16 * time.Second,
		ValidLifetime:     20 * time.Second,
	}

	raw := buildTestDHCPv6ClientPacket(
		host.DHCPv6MsgRenew,
		[3]byte{0x01, 0x02, 0x03},
		clientDUID,
		serverDUID,
		1,
		[]netip.Prefix{oldPrefix},
	)

	req, err := host.ParseDHCPv6Request(raw)
	if err != nil {
		t.Fatalf("ParseDHCPv6Request failed: %v", err)
	}

	reply, shouldSend, err := host.BuildDHCPv6Reply(req, spec)
	if err != nil {
		t.Fatalf("BuildDHCPv6Reply failed: %v", err)
	}

	if !shouldSend || reply[0] != host.DHCPv6MsgReply {
		t.Fatalf("reply = (shouldSend=%t, type=%d), want REPLY", shouldSend, reply[0])
	}

	_, prefixes := parseDHCPv6ReplyOptions(t, reply)
	if len(prefixes) != 2 {
		t.Fatalf("prefixes = %+v, want 2 (new active + old lifetime 0)", prefixes)
	}

	if prefixes[0].prefix != newPrefix || prefixes[0].preferred != 16 || prefixes[0].valid != 20 {
		t.Fatalf("new prefix entry = %+v, want %s (16/20)", prefixes[0], newPrefix)
	}

	if prefixes[1].prefix != oldPrefix || prefixes[1].preferred != 0 || prefixes[1].valid != 0 {
		t.Fatalf("withdrawn prefix entry = %+v, want %s (0/0)", prefixes[1], oldPrefix)
	}
}

func TestDHCPv6IgnoresOtherServerID(t *testing.T) {
	t.Parallel()

	clientDUID := []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x02}
	serverDUID := []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0xff}
	otherDUID := []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0xee}
	spec := runner.DHCPv6ServerSpec{
		Namespace:         "isp",
		Link:              "nic1",
		ServerDUID:        serverDUID,
		DelegatedPrefix:   netip.MustParsePrefix("2001:db8:10::/48"),
		T1:                6 * time.Second,
		T2:                10 * time.Second,
		PreferredLifetime: 16 * time.Second,
		ValidLifetime:     20 * time.Second,
	}

	raw := buildTestDHCPv6ClientPacket(
		host.DHCPv6MsgRenew,
		[3]byte{0x11, 0x22, 0x33},
		clientDUID,
		otherDUID,
		1,
		nil,
	)

	req, err := host.ParseDHCPv6Request(raw)
	if err != nil {
		t.Fatalf("ParseDHCPv6Request failed: %v", err)
	}

	reply, shouldSend, err := host.BuildDHCPv6Reply(req, spec)
	if err != nil {
		t.Fatalf("BuildDHCPv6Reply failed: %v", err)
	}

	if shouldSend || reply != nil {
		t.Fatalf("BuildDHCPv6Reply = (%d bytes, %v), want ignored", len(reply), shouldSend)
	}
}
