//go:build cgo && netns

package ovs

// Integration tests against real ovsdb-server and ovs-vswitchd (OVS 3.5.0)
// verifying that NXT_CT_FLUSH encoded via libopenvswitch is accepted with an
// OpenFlow Barrier Reply, removes stale conntrack entries for changed NAT
// addresses while preserving other ISPs and zones, and verifying how OVS
// handles delete_learned flows when modified in place with FC_MODIFY_STRICT.

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovstest"
)

func dumpOVSConntrack(t *testing.T) string {
	t.Helper()

	out, err := exec.CommandContext(
		t.Context(),
		"ovs-appctl",
		"dpctl/dump-conntrack",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("ovs-appctl dpctl/dump-conntrack: %v: %s", err, out)
	}

	return string(out)
}

func buildIPv4UDPPacketHex(srcIP, dstIP string, srcPort, dstPort uint16) string {
	src := netip.MustParseAddr(srcIP).As4()
	dst := netip.MustParseAddr(dstIP).As4()

	pkt := make([]byte, 14+20+8+4)
	// Ethernet header: dst MAC, src MAC, EtherType 0x0800.
	copy(pkt[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
	copy(pkt[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	// IPv4 header.
	ipHdr := pkt[14:34]
	ipHdr[0] = 0x45
	binary.BigEndian.PutUint16(ipHdr[2:4], uint16(20+8+4))
	ipHdr[8] = 64
	ipHdr[9] = 17 // UDP
	copy(ipHdr[12:16], src[:])
	copy(ipHdr[16:20], dst[:])
	binary.BigEndian.PutUint16(ipHdr[10:12], ipv4Checksum(ipHdr))

	// UDP header.
	udpHdr := pkt[34:42]
	binary.BigEndian.PutUint16(udpHdr[0:2], srcPort)
	binary.BigEndian.PutUint16(udpHdr[2:4], dstPort)
	binary.BigEndian.PutUint16(udpHdr[4:6], 8+4)
	// UDP checksum 0 is valid for IPv4.

	return hex.EncodeToString(pkt)
}

func buildIPv4TCPSYNPacketHex(srcIP, dstIP string, srcPort, dstPort uint16) string {
	src := netip.MustParseAddr(srcIP).As4()
	dst := netip.MustParseAddr(dstIP).As4()

	pkt := make([]byte, 14+20+20)
	copy(pkt[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
	copy(pkt[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	ipHdr := pkt[14:34]
	ipHdr[0] = 0x45
	binary.BigEndian.PutUint16(ipHdr[2:4], uint16(20+20))
	ipHdr[8] = 64
	ipHdr[9] = 6 // TCP
	copy(ipHdr[12:16], src[:])
	copy(ipHdr[16:20], dst[:])
	binary.BigEndian.PutUint16(ipHdr[10:12], ipv4Checksum(ipHdr))

	tcpHdr := pkt[34:54]
	binary.BigEndian.PutUint16(tcpHdr[0:2], srcPort)
	binary.BigEndian.PutUint16(tcpHdr[2:4], dstPort)
	binary.BigEndian.PutUint32(tcpHdr[4:8], 1)
	tcpHdr[12] = 0x50 // data offset 5 (20 bytes)
	tcpHdr[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(tcpHdr[14:16], 65535)
	binary.BigEndian.PutUint16(tcpHdr[16:18], tcpChecksum(src, dst, tcpHdr))

	return hex.EncodeToString(pkt)
}

func ipv4Checksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}

	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	return ^uint16(sum)
}

func tcpChecksum(src, dst [4]byte, tcp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += 6
	sum += uint32(len(tcp))
	for i := 0; i < len(tcp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcp[i : i+2]))
	}

	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	return ^uint16(sum)
}

func TestCTFlushOnNATAddressChange(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			settings := reconciliationBridge(t, ovs, "br-ctflush")
			zone10 := uint16(10)
			zone20 := uint16(20)

			makeFlows := func(ispAAddr, ispBAddr string) []ovsconfig.Flow {
				return []ovsconfig.Flow{
					{
						Name:     "isp-a-snat",
						Table:    0,
						Priority: 100,
						Match: &ovsconfig.Match{
							Protocol: ovsconfig.ProtocolIP,
							IPv4Dst:  "192.0.2.10",
						},
						Actions: []ovsconfig.Action{
							{
								ID: 1,
								CT: &ovsconfig.CTAction{
									Commit: true,
									Zone:   &zone10,
									NAT: &ovsconfig.CTNAT{
										Direction: natDirectionSrc,
										Address:   ispAAddr,
									},
								},
							},
							{ID: 2, Output: "LOCAL"},
						},
					},
					{
						Name:     "isp-b-snat",
						Table:    0,
						Priority: 100,
						Match: &ovsconfig.Match{
							Protocol: ovsconfig.ProtocolIP,
							IPv4Dst:  "192.0.2.20",
						},
						Actions: []ovsconfig.Action{
							{
								ID: 1,
								CT: &ovsconfig.CTAction{
									Commit: true,
									Zone:   &zone20,
									NAT: &ovsconfig.CTNAT{
										Direction: natDirectionSrc,
										Address:   ispBAddr,
									},
								},
							},
							{ID: 2, Output: "LOCAL"},
						},
					},
				}
			}

			settings.OpenFlow.Flows = makeFlows("198.51.100.1", "203.0.113.1")
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("initial Setup: %v", err)
			}

			// Add a foreign flow in zone 30 owned by another controller.
			runReconciliationOFCTL(
				t,
				settings,
				"add-flow",
				"cookie=0x1234,table=0,priority=100,ip,nw_dst=192.0.2.30,"+
					"actions=ct(commit,zone=30,nat(src=198.51.100.99)),LOCAL",
			)

			// Seed UDP + TCP conntrack entries in zone 10, UDP in zone 20, UDP in zone 30.
			udpA := buildIPv4UDPPacketHex("10.0.0.10", "192.0.2.10", 40001, 5353)
			tcpA := buildIPv4TCPSYNPacketHex("10.0.0.11", "192.0.2.10", 40002, 443)
			udpB := buildIPv4UDPPacketHex("10.0.0.20", "192.0.2.20", 40003, 5353)
			udpForeign := buildIPv4UDPPacketHex("10.0.0.30", "192.0.2.30", 40004, 5353)

			for _, pkt := range []string{udpA, tcpA, udpB, udpForeign} {
				runReconciliationOFCTL(
					t,
					settings,
					"packet-out",
					"in_port=LOCAL,packet="+pkt+",actions=resubmit(,0)",
				)
			}

			before := dumpOVSConntrack(t)
			for _, want := range []string{
				"198.51.100.1",
				"203.0.113.1",
				"198.51.100.99",
			} {
				if !strings.Contains(before, want) {
					t.Fatalf("expected conntrack entry %s before change; dump:\n%s", want, before)
				}
			}

			// 1. Unchanged lease renewal must not flush anything.
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("unchanged Setup: %v", err)
			}

			afterUnchanged := dumpOVSConntrack(t)
			if !strings.Contains(afterUnchanged, "198.51.100.1") {
				t.Fatalf("unchanged Setup flushed zone 10 entry:\n%s", afterUnchanged)
			}

			// 2. Change ISP-A address from 198.51.100.1 to 198.51.100.2.
			settings.OpenFlow.Flows = makeFlows("198.51.100.2", "203.0.113.1")
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("Setup after NAT address change: %v", err)
			}

			afterChange := dumpOVSConntrack(t)
			if strings.Contains(afterChange, "198.51.100.1") {
				t.Fatalf("stale zone 10 entry 198.51.100.1 survived flush:\n%s", afterChange)
			}

			if !strings.Contains(afterChange, "203.0.113.1") {
				t.Fatalf("ISP-B zone 20 entry was unexpectedly flushed:\n%s", afterChange)
			}

			if !strings.Contains(afterChange, "198.51.100.99") {
				t.Fatalf("foreign zone 30 entry was unexpectedly flushed:\n%s", afterChange)
			}

			// 3. Steady UDP flow continues with the new NAT address 198.51.100.2.
			runReconciliationOFCTL(
				t,
				settings,
				"packet-out",
				"in_port=LOCAL,packet="+udpA+",actions=resubmit(,0)",
			)

			afterNewPacket := dumpOVSConntrack(t)
			if !strings.Contains(afterNewPacket, "198.51.100.2") {
				t.Fatalf(
					"new UDP packet did not create conntrack entry for 198.51.100.2:\n%s",
					afterNewPacket,
				)
			}

			// 4. Pending flush retry still runs when rules already match.
			retryCtx := withSetupState(
				t.Context(),
				&setupContextState{
					pendingCTFlush: []ctNATBinding{
						{
							zone:    20,
							isSNAT:  true,
							addrMin: netip.MustParseAddr("198.51.100.1"),
							addrMax: netip.MustParseAddr("198.51.100.1"),
						},
					},
				},
			)
			if err := Setup(retryCtx, settings, nil); err != nil {
				t.Fatalf("Setup retry with pendingCTFlush when rules match: %v", err)
			}
		},
	)
}

func TestLearnDeleteLearnedBehaviorOnModify(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			settings := reconciliationBridge(t, ovs, "br-learnmod")
			learnPriority := uint16(100)

			makeLearnFlow := func(loadValue string) ovsconfig.Flow {
				return ovsconfig.Flow{
					Name:     "learn-mac",
					Table:    0,
					Priority: 200,
					Match:    &ovsconfig.Match{EthType: new(uint16(0x88b6))},
					Actions: []ovsconfig.Action{
						{
							ID: 1,
							Learn: &ovsconfig.LearnAction{
								Table:         10,
								Priority:      &learnPriority,
								DeleteLearned: true,
								Match: []ovsconfig.LearnMatch{
									{Field: ovsconfig.LearnFieldEthSrc},
								},
								Load: []ovsconfig.LearnLoad{
									{Field: ovsconfig.LearnFieldReg0, Value: loadValue},
								},
							},
						},
					},
				}
			}

			settings.OpenFlow.Flows = []ovsconfig.Flow{makeLearnFlow("1")}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("initial Setup: %v", err)
			}

			learnFrame := "0200000000020200000000aa88b6" + strings.Repeat("00", 46)
			runReconciliationOFCTL(
				t,
				settings,
				"packet-out",
				"in_port=LOCAL,packet="+learnFrame+",actions=resubmit(,0)",
			)

			const learnedMAC = "02:00:00:00:00:aa"
			before := runReconciliationOFCTL(t, settings, "dump-flows", "table=10")
			if !strings.Contains(before, learnedMAC) {
				t.Fatalf("learned rule not installed in table 10: %s", before)
			}

			// Modify the parent learn rule in place (uses FC_MODIFY_STRICT under Part 15).
			settings.OpenFlow.Flows = []ovsconfig.Flow{makeLearnFlow("2")}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("Setup after modifying learn flow: %v", err)
			}

			after := runReconciliationOFCTL(t, settings, "dump-flows", "table=10")
			t.Logf("table 10 after FC_MODIFY_STRICT on delete_learned parent:\n%s", after)
			if strings.Contains(after, learnedMAC) {
				t.Fatalf(
					"stale delete_learned rule remained after parent flow modified:\n%s",
					after,
				)
			}
		},
	)
}
