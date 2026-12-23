package traffic

import "testing"

func TestCheckIperf3Version(t *testing.T) {
	if err := CheckIperf3Version("iperf 3.21 (cJSON 1.7.15)"); err != nil {
		t.Fatalf("expected pinned version 3.21 to pass: %v", err)
	}

	if err := CheckIperf3Version("iperf 3.16 (cJSON 1.7.15)"); err == nil {
		t.Fatal("expected older iperf3 version to fail")
	}
}

func TestProbeRejectsWrongSourceAddress(t *testing.T) {
	sent := []ProbePacket{
		{Sequence: 1, Source: "203.0.113.10", Payload: "p1", TimeNS: 100},
		{Sequence: 2, Source: "203.0.113.10", Payload: "p2", TimeNS: 200},
		{Sequence: 3, Source: "203.0.113.10", Payload: "p3", TimeNS: 300},
	}
	recv := []ProbePacket{
		{Sequence: 1, Source: "198.51.100.1", Payload: "p1", TimeNS: 110},
		{Sequence: 1, Source: "198.51.100.1", Payload: "p1", TimeNS: 115},
		{Sequence: 2, Source: "198.51.100.9", Payload: "p2", TimeNS: 210},
		{Sequence: 3, Source: "198.51.100.1", Payload: "bad", TimeNS: 310},
	}

	report := EvaluateProbe(sent, recv, "198.51.100.1")
	if report.ValidReplies != 1 || report.Duplicates != 1 || report.WrongSource != 1 ||
		report.WrongPayload != 1 {
		t.Fatalf("unexpected probe report: %+v", report)
	}

	if len(report.Gaps) != 1 || report.Gaps[0].FirstMissing != 2 ||
		report.Gaps[0].LastMissing != 3 {
		t.Fatalf("unexpected gaps: %+v", report.Gaps)
	}
}

func TestSeriesKeepsZeroRateSeconds(t *testing.T) {
	series := BuildPerSecondSeries(map[int]int64{0: 10, 2: 5}, 4)
	if len(series) != 4 {
		t.Fatalf("len(series) = %d, want 4", len(series))
	}

	if series[1].Packets != 0 || series[3].Packets != 0 {
		t.Fatalf("expected zero-rate seconds preserved, got %+v", series)
	}
}

func TestProbeSplitsErrorsByCode(t *testing.T) {
	report := EvaluateProbe(
		nil,
		[]ProbePacket{{Sequence: 99, Source: "198.51.100.1", Payload: "x"}},
		"198.51.100.1",
	)
	if report.ErrorsByCode["unexpected_sequence"] != 1 {
		t.Fatalf("expected unexpected_sequence=1, got %+v", report.ErrorsByCode)
	}
}
