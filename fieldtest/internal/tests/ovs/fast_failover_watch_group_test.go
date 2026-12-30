package ovs

import (
	"slices"
	"strings"
	"testing"
)

func TestFastFailoverWatchGroupSpec(t *testing.T) {
	t.Parallel()

	tc := FastFailoverWatchGroup()
	if tc.ID != ovsFastFailoverWatchGroupID {
		t.Fatalf("ID = %q, want %q", tc.ID, ovsFastFailoverWatchGroupID)
	}

	if !slices.Equal(tc.MTUs, []int{mtuStandard, mtuJumbo}) {
		t.Fatalf("MTUs = %v, want [1500 1600]", tc.MTUs)
	}

	if tc.Action == nil || tc.Offload == nil || !tc.Offload.RequireOffloadedFlows {
		t.Fatalf(
			"Action=%t Offload=%+v, want non-nil Action and RequireOffloadedFlows",
			tc.Action != nil,
			tc.Offload,
		)
	}

	cfg := string(tc.Gateway.NetworkJSON)

	for _, token := range []string{
		`"type": "fast-failover"`,
		`"watch-port": "en3f0pf0sf12"`,
		`"watch-port": "en3f0pf0sf13"`,
		`"watch-group": 1`,
		`"watch-group": 3`,
	} {
		if !strings.Contains(cfg, token) {
			t.Fatalf("embedded network.json missing %q", token)
		}
	}

	if strings.Contains(cfg, `"type": "select"`) {
		t.Fatal("embedded network.json unexpectedly contains a select group")
	}
}

func TestValidateFastFailoverWatchGroups(t *testing.T) {
	t.Parallel()

	good := strings.Join(
		[]string{
			"OFPST_GROUP_DESC reply (OF1.5) (xid=0x2):",
			" group_id=1836515329,type=ff,bucket=bucket_id:1,watch_port:9,actions=resubmit(,31)",
			" group_id=1836515330,type=ff,bucket=bucket_id:1,watch_group:1836515329,actions=resubmit(,31),bucket=bucket_id:2,watch_group:1836515331,actions=resubmit(,32)",
			" group_id=1836515331,type=ff,bucket=bucket_id:1,watch_port:10,actions=resubmit(,42)",
			" group_id=1836515332,type=ff,bucket=bucket_id:1,watch_group:1836515329,actions=resubmit(,41),bucket=bucket_id:2,watch_group:1836515331,actions=resubmit(,42)",
		},
		"\n",
	)
	if err := ValidateFastFailoverWatchGroups(good); err != nil {
		t.Fatalf("ValidateFastFailoverWatchGroups(good) = %v, want nil", err)
	}

	missing := strings.Replace(good, "watch_group:1836515331", "", 1)
	if err := ValidateFastFailoverWatchGroups(missing); err == nil {
		t.Fatal("ValidateFastFailoverWatchGroups(missing) = nil, want error")
	}

	variants, err := buildInvalidFFWatchVariants(ovsFastFailoverWatchGroupNetworkJSON)
	if err != nil {
		t.Fatalf("buildInvalidFFWatchVariants: %v", err)
	}

	if len(variants) != 3 {
		t.Fatalf("len(variants) = %d, want 3", len(variants))
	}
}
