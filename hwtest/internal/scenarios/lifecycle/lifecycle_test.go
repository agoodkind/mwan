package lifecycle

import (
	"testing"
	"time"

	"goodkind.io/mwan/hwtest/internal/result"
)

func TestOutageRequiresMatchingFamily(t *testing.T) {
	if got := CheckMatchingFamily("ipv6", "ipv4"); got.Status != result.StatusFail {
		t.Fatalf("expected StatusFail for mismatched family, got %+v", got)
	}

	if got := CheckMatchingFamily("ipv6", "ipv6"); got.Status != result.StatusPass {
		t.Fatalf("expected StatusPass for matching family, got %+v", got)
	}
}

func TestBFDPreconditionRequiresUp(t *testing.T) {
	if got := CheckBFDPrecondition(""); got.Status != result.StatusNotMeasured {
		t.Fatalf("expected StatusNotMeasured for empty BFD state, got %+v", got)
	}

	if got := CheckBFDPrecondition("Init"); got.Status != result.StatusFail {
		t.Fatalf("expected StatusFail for Init BFD state, got %+v", got)
	}

	if got := CheckBFDPrecondition("Up"); got.Status != result.StatusPass {
		t.Fatalf("expected StatusPass for Up BFD state, got %+v", got)
	}
}

func TestBIRDRoutesRejectsBackupAndWithdrawal(t *testing.T) {
	if got := CheckBIRDRoutes(1, 1, 0, true); got.Status != result.StatusFail {
		t.Fatalf("expected StatusFail with backup route, got %+v", got)
	}

	if got := CheckBIRDRoutes(2, 2, 1, false); got.Status != result.StatusFail {
		t.Fatalf("expected StatusFail with withdrawal event, got %+v", got)
	}

	if got := CheckBIRDRoutes(2, 2, 0, false); got.Status != result.StatusPass {
		t.Fatalf("expected StatusPass with intact routes, got %+v", got)
	}
}

func TestTransitionLogsTimestamps(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	if got := CheckTransitionRecorded(TransitionRecord{
		BeforeUTC:           now,
		AfterUTC:            now.Add(time.Second),
		ConnectionStartsSec: 0,
		ISPsUsed:            []string{"isp-a"},
		BytesPerConnection:  map[string]int64{"c1": 100},
	}); got.Status != result.StatusFail {
		t.Fatalf("expected StatusFail for zero connection starts, got %+v", got)
	}

	if got := CheckTransitionRecorded(TransitionRecord{
		BeforeUTC:           now,
		AfterUTC:            now.Add(time.Second),
		ConnectionStartsSec: 12,
		ISPsUsed:            []string{"isp-a"},
		BytesPerConnection:  map[string]int64{"c1": 100},
	}); got.Status != result.StatusPass {
		t.Fatalf("expected StatusPass for valid transition record, got %+v", got)
	}
}

func TestConnectionDeliveryRecorded(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	if got := CheckTransitionRecorded(TransitionRecord{
		BeforeUTC:           now,
		AfterUTC:            now.Add(time.Second),
		ConnectionStartsSec: 5,
	}); got.Status != result.StatusFail {
		t.Fatalf("expected StatusFail when ISPs and bytes are missing, got %+v", got)
	}
}
