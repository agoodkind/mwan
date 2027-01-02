package openflow_test

// Unit tests verify OpenFlow 1.5 OFPMP_AGGREGATE_STATS OXS decoding for
// flow_count, packet_count, and byte_count fields.
//
// Example:
//
//	Input:  ofp_stats header plus FLOW_COUNT(42), PACKET_COUNT(900), BYTE_COUNT(64000)
//	Output: flows=42, packets=900, bytes=64000

import (
	"encoding/binary"
	"testing"

	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/daemon/internal/backends/openflow"
)

func TestDecodePortDesc(t *testing.T) {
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
	if err := openflow.DecodePortDesc(append(b0, b1...), dest); err != nil {
		t.Fatalf("DecodePortDesc failed: %v", err)
	}

	if !dest["p0"].Live || dest["p0"].PortNo != 1 {
		t.Fatalf("expected p0 LIVE on port 1, got %+v", dest["p0"])
	}

	if dest["p1"].Live || dest["p1"].PortNo != 2 {
		t.Fatalf("expected p1 not LIVE on port 2, got %+v", dest["p1"])
	}
}

func TestDecodeGroupStats(t *testing.T) {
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

	groups, err := openflow.DecodeGroupStats(append(raw1, raw2...))
	if err != nil {
		t.Fatalf("DecodeGroupStats failed: %v", err)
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

func TestDecodeAggregateStats(t *testing.T) {
	t.Parallel()

	// ofp_stats header (4 bytes) + FLOW_COUNT (4+4) + PACKET_COUNT (4+8) + BYTE_COUNT (4+8) = 36 bytes
	body := make([]byte, 36)
	binary.BigEndian.PutUint16(body[2:4], uint16(len(body)))

	offset := 4
	binary.BigEndian.PutUint16(body[offset:offset+2], openflow15.XSC_OPENFLOW_BASIC)
	body[offset+2] = openflow15.XST_OFB_FLOW_COUNT << 1
	body[offset+3] = 4
	binary.BigEndian.PutUint32(body[offset+4:offset+8], 42)
	offset += 8

	binary.BigEndian.PutUint16(body[offset:offset+2], openflow15.XSC_OPENFLOW_BASIC)
	body[offset+2] = openflow15.XST_OFB_PACKET_COUNT << 1
	body[offset+3] = 8
	binary.BigEndian.PutUint64(body[offset+4:offset+12], 900)
	offset += 12

	binary.BigEndian.PutUint16(body[offset:offset+2], openflow15.XSC_OPENFLOW_BASIC)
	body[offset+2] = openflow15.XST_OFB_BYTE_COUNT << 1
	body[offset+3] = 8
	binary.BigEndian.PutUint64(body[offset+4:offset+12], 64000)

	flows, packets, bytes, err := openflow.DecodeAggregateStats(body)
	if err != nil {
		t.Fatalf("DecodeAggregateStats failed: %v", err)
	}

	if flows != 42 || packets != 900 || bytes != 64000 {
		t.Fatalf("got (%d, %d, %d), want (42, 900, 64000)", flows, packets, bytes)
	}
}
