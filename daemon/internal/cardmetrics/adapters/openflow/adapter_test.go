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

	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/openflow"
)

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
