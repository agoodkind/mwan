package cardmetrics_test

// Check port and group state and active rule counts. For example,
// a truncated table reply must not produce a partial count.

import (
	"testing"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/daemon/internal/cardmetrics"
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

func TestDecodeTableStats(t *testing.T) {
	t.Parallel()
	entry := openflow15.NewTableStats()
	entry.TableId = 42
	entry.ActiveCount = 130304
	entry.MatchedCount = 999999
	raw, err := entry.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	tables, err := cardmetrics.DecodeTableStats(raw)
	if err != nil || len(tables) != 1 || tables[0].TableID != 42 || tables[0].FlowCount != 130304 {
		t.Fatalf("tables %v, error %v", tables, err)
	}

	if _, err := cardmetrics.DecodeTableStats(raw[:len(raw)-1]); err == nil {
		t.Fatal("accepted a truncated table reply")
	}
}
