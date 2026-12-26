package cardmetrics_test

// Unit tests for OpenFlow 1.5 multipart binary decoding verify port LIVE
// state extraction, per-bucket group stats with empty-group detection, and
// per-table flow and OXS packet/byte counter decoding including table 6.
//
// Example:
//
//	Input:  binary ofp_port, ofp_group_stats, and ofp_flow_stats records
//	Output: decoded OpenFlowPortState, GroupMetric, and TableFlowMetric values

import (
	"encoding/binary"
	"testing"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func TestDecodeOpenFlowPortDesc(t *testing.T) {
	t.Parallel()

	p0 := openflow15.NewPort(1)
	p0.Name = make([]byte, 16)
	copy(p0.Name, "p0")
	p0.State = openflow15.PS_LIVE

	p1 := openflow15.NewPort(2)
	p1.Name = make([]byte, 16)
	copy(p1.Name, "p1")
	p1.State = openflow15.PS_LINK_DOWN

	b0, err := p0.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal p0: %v", err)
	}

	b1, err := p1.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal p1: %v", err)
	}

	dest := make(map[string]cardmetrics.OpenFlowPortState)
	if err := cardmetrics.DecodeOpenFlowPortDesc(append(b0, b1...), dest); err != nil {
		t.Fatalf("DecodeOpenFlowPortDesc failed: %v", err)
	}

	if !dest["p0"].Live || dest["p0"].PortNo != 1 {
		t.Fatalf("expected p0 LIVE on port 1, got %+v", dest["p0"])
	}

	if dest["p1"].Live || dest["p1"].PortNo != 2 {
		t.Fatalf("expected p1 not LIVE on port 2, got %+v", dest["p1"])
	}
}

func TestDecodeOpenFlowGroupStats(t *testing.T) {
	t.Parallel()

	g1 := openflow15.NewGroupStats()
	g1.GroupId = 10
	g1.PacketCount = 300
	g1.ByteCount = 19200
	g1.Stats = []openflow15.BucketCounter{
		{PacketCount: 200, ByteCount: 12800},
		{PacketCount: 100, ByteCount: 6400},
	}

	g2 := openflow15.NewGroupStats()
	g2.GroupId = 2

	raw1, err := g1.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal g1: %v", err)
	}

	raw2, err := g2.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal g2: %v", err)
	}

	groups, err := cardmetrics.DecodeOpenFlowGroupStats(append(raw1, raw2...))
	if err != nil {
		t.Fatalf("DecodeOpenFlowGroupStats failed: %v", err)
	}

	if len(groups) != 2 {
		t.Fatalf("expected 2 groups, got %d", len(groups))
	}

	if groups[0].GroupID != 2 || !groups[0].Empty {
		t.Fatalf("expected sorted empty group 2 first, got %+v", groups[0])
	}

	if groups[1].GroupID != 10 || groups[1].Empty || len(groups[1].BucketCounts) != 2 ||
		groups[1].BucketCounts[0].PacketCount != 200 {
		t.Fatalf("unexpected non-empty group 10: %+v", groups[1])
	}
}

func TestDecodeOpenFlowFlowDescCountsMWANLearnedAcrossAllTables(t *testing.T) {
	t.Parallel()

	var body []byte
	// Table 0: static configured mwan rule (non-prefix cookie, zero timeouts) -> not learned.
	body = append(
		body,
		encodeFlowDescRecord(0, 0, 0, ovsconfig.FlowCookiePrefix|0x1234, 100, 6400)...,
	)
	// Table 6: foreign rule with timeouts -> must NOT be counted as mwan learned.
	body = append(body, encodeFlowDescRecord(6, 30, 60, 0x7b, 20, 1280)...)
	// Table 12: mwan learned rule with exact FlowCookiePrefix -> counted.
	body = append(body, encodeFlowDescRecord(12, 0, 0, ovsconfig.FlowCookiePrefix, 50, 3200)...)
	// Table 42: mwan learned rule with FlowCookiePrefix tag and idle timeout -> counted.
	body = append(
		body,
		encodeFlowDescRecord(42, 30, 0, ovsconfig.FlowCookiePrefix|0xabcd, 25, 1600)...,
	)
	// Table 200: mwan learned rule with FlowCookiePrefix tag and hard timeout -> counted.
	body = append(
		body,
		encodeFlowDescRecord(200, 0, 60, ovsconfig.FlowCookiePrefix|0xbeef, 15, 960)...,
	)

	tables, learned, totalPkts, totalBytes, err := cardmetrics.DecodeOpenFlowFlowDesc(body)
	if err != nil {
		t.Fatalf("DecodeOpenFlowFlowDesc failed: %v", err)
	}

	if learned != 3 || totalPkts != 210 || totalBytes != 13440 {
		t.Fatalf("unexpected totals: learned=%d pkts=%d bytes=%d", learned, totalPkts, totalBytes)
	}

	if len(tables) != 5 || tables[0].TableID != 0 || tables[2].TableID != 12 ||
		tables[3].TableID != 42 || tables[4].TableID != 200 {
		t.Fatalf("unexpected table breakdown: %+v", tables)
	}
}

func encodeFlowDescRecord(
	tableID uint8,
	idleTimeout uint16,
	hardTimeout uint16,
	cookie uint64,
	packets uint64,
	bytes uint64,
) []byte {
	// 24-byte ofp_flow_desc header + 8-byte empty match + 32-byte stats block (4 hdr + 2*12 OXS + 4 pad) = 64.
	buf := make([]byte, 64)
	binary.BigEndian.PutUint16(buf[0:2], 64)
	buf[4] = tableID
	binary.BigEndian.PutUint16(buf[8:10], idleTimeout)
	binary.BigEndian.PutUint16(buf[10:12], hardTimeout)
	binary.BigEndian.PutUint64(buf[16:24], cookie)
	// Empty OXM match at offset 24: type=1, len=4, padded to 8 bytes.
	binary.BigEndian.PutUint16(buf[24:26], 1)
	binary.BigEndian.PutUint16(buf[26:28], 4)
	// ofp_stats header at offset 32: reserved=0, len=28 (4 hdr + 12 pkt + 12 byte).
	binary.BigEndian.PutUint16(buf[34:36], 28)
	// OXS packet count at offset 36.
	binary.BigEndian.PutUint16(buf[36:38], openflow15.XSC_OPENFLOW_BASIC)
	buf[38] = openflow15.XST_OFB_PACKET_COUNT << 1
	buf[39] = 8
	binary.BigEndian.PutUint64(buf[40:48], packets)
	// OXS byte count at offset 48.
	binary.BigEndian.PutUint16(buf[48:50], openflow15.XSC_OPENFLOW_BASIC)
	buf[50] = openflow15.XST_OFB_BYTE_COUNT << 1
	buf[51] = 8
	binary.BigEndian.PutUint64(buf[52:60], bytes)

	return buf
}
