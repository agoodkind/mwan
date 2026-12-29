package ovs

import (
	"errors"
	"testing"
)

func TestOVSGroupIndirectSpec(t *testing.T) {
	t.Parallel()

	tc := GroupIndirect()
	if tc.ID != ovsGroupIndirectID {
		t.Fatalf("ID = %q, want %q", tc.ID, ovsGroupIndirectID)
	}

	if len(tc.Streams) != 8 || !tc.ActionBeforeTraffic ||
		tc.Offload == nil || !tc.Offload.RequireOffloadedFlows {
		t.Fatalf(
			"streams=%d actionBefore=%t offload=%+v, want 8/true/RequireOffloadedFlows",
			len(tc.Streams),
			tc.ActionBeforeTraffic,
			tc.Offload,
		)
	}
}

func TestVerifyGroupIndirectInstalled(t *testing.T) {
	t.Parallel()

	goodGW := &fakeGroupAllGateway{
		groupsOutput: "OFPST_GROUP_DESC reply (OF1.5):\n" +
			" " + groupIndirectGroup1Token + ",bucket=bucket_id:1,actions=resubmit(,31)\n" +
			" " + groupIndirectGroup2Token + ",bucket=bucket_id:1,actions=resubmit(,32)\n" +
			" " + groupIndirectGroup3Token + ",bucket=bucket_id:1,actions=resubmit(,41)\n" +
			" " + groupIndirectGroup4Token + ",bucket=bucket_id:1,actions=resubmit(,42)\n",
	}
	if err := verifyGroupIndirectInstalled(t.Context(), goodGW); err != nil {
		t.Fatalf("verifyGroupIndirectInstalled() unexpected error: %v", err)
	}

	missingGW := &fakeGroupAllGateway{
		groupsOutput: " " + groupIndirectGroup1Token + ",bucket=bucket_id:1,actions=resubmit(,31)\n",
	}
	if err := verifyGroupIndirectInstalled(t.Context(), missingGW); !errors.Is(
		err,
		errGroupIndirectMissing,
	) {
		t.Fatalf("missing group error = %v, want %v", err, errGroupIndirectMissing)
	}

	multiBucketGW := &fakeGroupAllGateway{
		groupsOutput: " " + groupIndirectGroup1Token +
			",bucket=bucket_id:1,actions=resubmit(,31),bucket=bucket_id:2,actions=resubmit(,32)\n" +
			" " + groupIndirectGroup2Token + ",bucket=bucket_id:1,actions=resubmit(,32)\n" +
			" " + groupIndirectGroup3Token + ",bucket=bucket_id:1,actions=resubmit(,41)\n" +
			" " + groupIndirectGroup4Token + ",bucket=bucket_id:1,actions=resubmit(,42)\n",
	}
	if err := verifyGroupIndirectInstalled(t.Context(), multiBucketGW); !errors.Is(
		err,
		errGroupIndirectBucketCount,
	) {
		t.Fatalf("multi-bucket error = %v, want %v", err, errGroupIndirectBucketCount)
	}
}
