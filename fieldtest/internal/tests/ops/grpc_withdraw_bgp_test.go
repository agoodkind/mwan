package ops

// Unit tests for grpc-manual-bgp-withdraw-announce
// verify scenario metadata and route-removal
// expectation.
//
// Example:
//
//	GRPCManualBGPWithdrawAnnounce configures
//	ExpectRouteRemovalWithin > 0 and ActionCleanup.

import "testing"

func TestGRPCManualBGPWithdrawAnnounceSpec(t *testing.T) {
	t.Parallel()

	testCase := GRPCManualBGPWithdrawAnnounce()
	if testCase.ID != grpcManualBGPID {
		t.Fatalf("ID = %q, want %q", testCase.ID, grpcManualBGPID)
	}

	if testCase.ExpectRouteRemovalWithin <= 0 {
		t.Fatalf("ExpectRouteRemovalWithin = %s, want > 0", testCase.ExpectRouteRemovalWithin)
	}

	if testCase.Action == nil || testCase.ActionCleanup == nil {
		t.Fatalf(
			"Action=%t ActionCleanup=%t, want both non-nil",
			testCase.Action != nil,
			testCase.ActionCleanup != nil,
		)
	}
}
