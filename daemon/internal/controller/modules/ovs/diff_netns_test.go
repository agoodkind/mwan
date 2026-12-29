//go:build cgo && netns

package ovs

// Integration tests against real ovsdb-server and ovs-vswitchd verifying that
// incremental OpenFlow flow diffs preserve counters and delete_learned entries
// across unrelated flow updates, and that select groups accept watch-port and
// watch-group properties.

import (
	"fmt"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovstest"
)

func TestIncrementalFlowDiffPreservesCountersAndLearnedFlows(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			settings := reconciliationBridge(t, ovs, "br-incdiff")

			keepFlow := ovsconfig.Flow{
				Name:     "keep-counter",
				Table:    0,
				Priority: 100,
				Match:    &ovsconfig.Match{EthType: new(uint16(0x88b5))},
				Actions:  []ovsconfig.Action{{ID: 1, Output: "LOCAL"}},
			}
			learnPriority := uint16(100)
			learnFlow := ovsconfig.Flow{
				Name:     "learn-mac",
				Table:    0,
				Priority: 200,
				Match:    &ovsconfig.Match{EthType: new(uint16(0x88b6))},
				Actions: []ovsconfig.Action{
					{
						ID: 1,
						Learn: &ovsconfig.LearnAction{
							Table:         10,
							Priority:      &learnPriority,
							DeleteLearned: true,
							Match: []ovsconfig.LearnMatch{
								{Field: ovsconfig.LearnFieldEthSrc},
							},
							Load: []ovsconfig.LearnLoad{
								{Field: ovsconfig.LearnFieldReg0, Value: "1"},
							},
						},
					},
				},
			}
			transientFlow := ovsconfig.Flow{
				Name:     "transient",
				Table:    0,
				Priority: 50,
				Match:    &ovsconfig.Match{EthType: new(uint16(0x88b7))},
				Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
			}

			settings.OpenFlow.Flows = []ovsconfig.Flow{keepFlow, learnFlow, transientFlow}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("initial Setup: %v", err)
			}

			keepFrame := "02000000000202000000000188b5" + strings.Repeat("00", 46)
			runReconciliationOFCTL(
				t,
				settings,
				"packet-out",
				"in_port=LOCAL,packet="+keepFrame+",actions=resubmit(,0)",
			)
			before := reconciliationCounter(t, settings, keepFlow.Cookie())
			if before == 0 {
				t.Fatal("packet did not increment keep-counter flow")
			}

			learnFrame := "0200000000020200000000aa88b6" + strings.Repeat("00", 46)
			runReconciliationOFCTL(
				t,
				settings,
				"packet-out",
				"in_port=LOCAL,packet="+learnFrame+",actions=resubmit(,0)",
			)

			const learnedMAC = "02:00:00:00:00:aa"
			if table10 := runReconciliationOFCTL(
				t,
				settings,
				"dump-flows",
				"table=10",
			); !strings.Contains(table10, learnedMAC) {
				t.Fatalf("learned rule not installed in table 10: %s", table10)
			}

			// 1. Add an unrelated rule.
			extraFlow := ovsconfig.Flow{
				Name:     "extra",
				Table:    0,
				Priority: 60,
				Match:    &ovsconfig.Match{EthType: new(uint16(0x88b8))},
				Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
			}
			settings.OpenFlow.Flows = []ovsconfig.Flow{
				keepFlow,
				learnFlow,
				transientFlow,
				extraFlow,
			}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("Setup after adding unrelated flow: %v", err)
			}

			if after := reconciliationCounter(t, settings, keepFlow.Cookie()); after != before {
				t.Fatalf("keep-counter reset on unrelated flow add: got %d, want %d", after, before)
			}

			if table10 := runReconciliationOFCTL(
				t,
				settings,
				"dump-flows",
				"table=10",
			); !strings.Contains(table10, learnedMAC) {
				t.Fatalf("learned rule disappeared on unrelated flow add: %s", table10)
			}

			// 2. Modify an unrelated rule in place.
			transientFlow.Actions = []ovsconfig.Action{{ID: 1, Output: "LOCAL"}}
			settings.OpenFlow.Flows = []ovsconfig.Flow{
				keepFlow,
				learnFlow,
				transientFlow,
				extraFlow,
			}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("Setup after modifying unrelated flow: %v", err)
			}

			if after := reconciliationCounter(t, settings, keepFlow.Cookie()); after != before {
				t.Fatalf(
					"keep-counter reset on unrelated flow modify: got %d, want %d",
					after,
					before,
				)
			}

			if table10 := runReconciliationOFCTL(
				t,
				settings,
				"dump-flows",
				"table=10",
			); !strings.Contains(table10, learnedMAC) {
				t.Fatalf("learned rule disappeared on unrelated flow modify: %s", table10)
			}

			// 3. Remove the unrelated rules.
			settings.OpenFlow.Flows = []ovsconfig.Flow{keepFlow, learnFlow}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("Setup after removing unrelated flows: %v", err)
			}

			if after := reconciliationCounter(t, settings, keepFlow.Cookie()); after != before {
				t.Fatalf(
					"keep-counter reset on unrelated flow delete: got %d, want %d",
					after,
					before,
				)
			}

			if table10 := runReconciliationOFCTL(
				t,
				settings,
				"dump-flows",
				"table=10",
			); !strings.Contains(table10, learnedMAC) {
				t.Fatalf("learned rule disappeared on unrelated flow delete: %s", table10)
			}

			// 4. Removing the learn flow deletes its delete_learned entry while keeping keep-counter.
			settings.OpenFlow.Flows = []ovsconfig.Flow{keepFlow}
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("Setup after removing learn flow: %v", err)
			}

			if after := reconciliationCounter(t, settings, keepFlow.Cookie()); after != before {
				t.Fatalf("keep-counter reset on learn flow delete: got %d, want %d", after, before)
			}

			if table10 := runReconciliationOFCTL(
				t,
				settings,
				"dump-flows",
				"table=10",
			); strings.Contains(table10, learnedMAC) {
				t.Fatalf("delete_learned rule remained after removing learn flow: %s", table10)
			}
		},
	)
}

func TestSelectGroupWithWatchPortAndWatchGroup(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			settings := reconciliationBridge(t, ovs, "br-selwatch")
			settings.Ports = []ovsconfig.Port{
				{Name: "p-a", Type: "internal"},
			}

			weight1 := uint16(200)
			weight2 := uint16(100)
			watchedGroup := uint32(1)
			settings.OpenFlow.Groups = []ovsconfig.Group{
				{
					ID:   1,
					Type: ovsconfig.GroupIndirect,
					Buckets: []ovsconfig.Bucket{
						{
							ID:      1,
							Actions: []ovsconfig.Action{{ID: 1, Output: "LOCAL"}},
						},
					},
				},
				{
					ID:              2,
					Type:            ovsconfig.GroupSelect,
					SelectionMethod: "hash",
					Buckets: []ovsconfig.Bucket{
						{
							ID:        1,
							Weight:    &weight1,
							WatchPort: "p-a",
							Actions:   []ovsconfig.Action{{ID: 1, Output: "p-a"}},
						},
						{
							ID:         2,
							Weight:     &weight2,
							WatchGroup: &watchedGroup,
							Actions:    []ovsconfig.Action{{ID: 1, Group: &watchedGroup}},
						},
					},
				},
			}

			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("Setup select group with watch properties: %v", err)
			}

			groups := runReconciliationOFCTL(t, settings, "dump-groups")
			if !strings.Contains(groups, "type=select") ||
				!strings.Contains(groups, "watch_port:") ||
				!strings.Contains(groups, "watch_group:") {
				t.Fatalf("unexpected OVS group dump: %s", groups)
			}

			// Re-running Setup must be idempotent.
			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("idempotent Setup: %v", err)
			}
		},
	)
}

func TestRenamedFlowUpdatesCookieAndPreservesSwitch(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			settings := reconciliationBridge(t, ovs, "br-rename")
			settings.Ports = []ovsconfig.Port{
				{Name: "p-a", Type: "internal"},
			}
			oldRule := ovsconfig.Flow{
				Name:     "isp-host-out",
				Table:    0,
				Priority: 100,
				Match:    &ovsconfig.Match{InPort: "p-a"},
				Actions:  []ovsconfig.Action{{ID: 1, Output: "LOCAL"}},
			}
			settings.OpenFlow.Flows = []ovsconfig.Flow{oldRule}

			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("initial Setup: %v", err)
			}

			newRule := ovsconfig.Flow{
				Name:     "isp-a-host-out",
				Table:    0,
				Priority: 100,
				Match:    &ovsconfig.Match{InPort: "p-a"},
				Actions: []ovsconfig.Action{
					{ID: 1, PushVLAN: &ovsconfig.PushVLAN{VLANID: 101}},
					{ID: 2, Output: "LOCAL"},
				},
			}
			settings.OpenFlow.Flows = []ovsconfig.Flow{newRule}

			if err := Setup(t.Context(), settings, nil); err != nil {
				t.Fatalf("renamed rule Setup: %v", err)
			}

			dumped := runReconciliationOFCTL(t, settings, "dump-flows")
			wantCookie := fmt.Sprintf("cookie=%#x", newRule.Cookie())
			if !strings.Contains(dumped, wantCookie) {
				t.Fatalf("dump-flows missing new cookie %s:\n%s", wantCookie, dumped)
			}

			preserved, err := ReadPreservedSwitch(t.Context(), settings)
			if err != nil {
				t.Fatalf("ReadPreservedSwitch: %v", err)
			}

			if !preserved {
				t.Fatalf("ReadPreservedSwitch = false after rule rename; dump-flows:\n%s", dumped)
			}
		},
	)
}
