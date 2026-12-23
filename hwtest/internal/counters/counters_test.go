package counters

import "testing"

func TestDetectSamplerGapAndEmptyDPDK(t *testing.T) {
	parsed := ParseDPDKXstats([]byte("{}\n"), "dpdk_xstats.json")
	entry, ok := parsed["dpdk_xstats"]
	if !ok {
		t.Fatal("expected dpdk_xstats entry")
	}

	if entry.State != "not_measured" || entry.Value != nil {
		t.Fatalf("empty DPDK file must be not_measured with nil value, got %+v", entry)
	}

	hasGap, bad := DetectSamplerGap([]int{1, 2, 5, 5}, 1)
	if !hasGap || len(bad) != 2 {
		t.Fatalf("expected gap and repeat detection, got hasGap=%v bad=%v", hasGap, bad)
	}
}

func TestDiffCounterRejectsReset(t *testing.T) {
	if delta, err := DiffCounter(100, 150, "p0_rx"); err != nil || delta != 50 {
		t.Fatalf("DiffCounter = (%d, %v), want (50, nil)", delta, err)
	}

	if _, err := DiffCounter(500, 100, "p0_rx"); err == nil {
		t.Fatal("expected counter reset to fail")
	}
}

func TestParseQdiscAndBurst(t *testing.T) {
	stats, err := ParseQdiscSummary("fq burst=1514 dropped=3")
	if err != nil {
		t.Fatalf("ParseQdiscSummary failed: %v", err)
	}

	if stats.Kind != "fq" || stats.Burst != "1514" || stats.Drops != 3 {
		t.Fatalf("unexpected qdisc stats: %+v", stats)
	}
}
