//go:build cgo

package ovs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/backends/openflow"
)

func TestConnectionTranslationTables(t *testing.T) {
	mapping := config.NPTv6Translation{
		InternalPrefix: netip.MustParsePrefix("fd01:203:405::/48"),
		ExternalPrefix: netip.MustParsePrefix("2001:db8:1::/48"),
	}
	cfg := ovsconfig.OpenFlowConfig{
		Mappings: map[string]config.NPTv6Translation{"isp": mapping},
		Flows: []ovsconfig.Flow{
			{
				Name:       "forward",
				Connection: "isp",
				Table:      253,
				Actions: []ovsconfig.Action{
					{
						ID: 1,
						Resubmit: &ovsconfig.Resubmit{
							Table: new(uint8(252)),
						},
					},
				},
			},
		},
	}
	foreign, err := marshalText(instructionExpression, "resubmit(,250)", nil)
	if err != nil {
		t.Fatal(err)
	}

	installed := openflow.NewInstalledEntries(
		map[flowIdentity]flowContents{
			openflow.NewFlowIdentity(251, 0, ""): openflow.NewFlowContents(0, string(foreign)),
			openflow.NewFlowIdentity(249, 0, ""): openflow.NewFlowContents(mwanFlowCookie, ""),
		},
		nil,
	)
	flows, _, _, err := compileOpenFlow(t.Context(), &cfg, nil, nil, &installed)
	if err != nil {
		t.Fatal(err)
	}

	if len(flows) < 2 {
		t.Fatalf("expected translation helpers, got %d flows", len(flows))
	}

	var usedPrior bool

	for _, flow := range flows[1:] {
		if flow.TableId >= 250 {
			t.Fatalf("helper installed in occupied or referenced table %d", flow.TableId)
		}

		if flow.TableId == 249 {
			usedPrior = true
		}
	}

	if !usedPrior {
		t.Fatal("previously owned table was not reused")
	}

	cfg.Flows[0].Condition = &ovsconfig.Condition{
		Family:            ovsconfig.ConditionFamilyAny,
		HealthyConnection: "isp",
	}
	flows, _, _, err = compileOpenFlow(t.Context(), &cfg, nil, nil, &installed)
	if err != nil {
		t.Fatal(err)
	}

	for _, flow := range flows {
		if flow.TableId >= 250 {
			t.Fatalf("inactive flow did not reserve table %d", flow.TableId)
		}
	}

	cfg.Flows[0].Condition = nil
	cfg.Flows[0].Connection = ""
	flows, _, _, err = compileOpenFlow(t.Context(), &cfg, nil, nil, &installed)
	if err != nil || len(flows) != 1 {
		t.Fatalf("unused mapping installed helpers: %d, %v", len(flows), err)
	}
}

func TestConnectionBucketRequiresExplicitResubmitTable(t *testing.T) {
	mapping := config.NPTv6Translation{
		InternalPrefix: netip.MustParsePrefix("fd00::/48"),
		ExternalSource: config.PrefixDelegated,
	}
	cfg := ovsconfig.OpenFlowConfig{
		Mappings: map[string]config.NPTv6Translation{"isp": mapping},
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{
						ID:         1,
						Connection: "isp",
						Actions:    []ovsconfig.Action{{ID: 1, Group: new(uint32(2))}},
					},
				},
			},
			{
				ID:   2,
				Type: ovsconfig.GroupIndirect,
				Buckets: []ovsconfig.Bucket{
					{
						ID: 1,
						Actions: []ovsconfig.Action{
							{
								ID: 1,
								Resubmit: &ovsconfig.Resubmit{
									InPort: "1",
								},
							},
						},
					},
				},
			},
		},
	}
	_, _, _, err := compileOpenFlow(t.Context(), &cfg, nil, nil, &installedEntries{})
	if !errors.Is(err, errCurrentTable) {
		t.Fatalf("expected explicit table error, got %v", err)
	}

	cfg.Groups[1].Buckets[0].Actions[0].Resubmit.Table = new(uint8(123))
	if _, _, _, err := compileOpenFlow(
		t.Context(),
		&cfg,
		nil,
		nil,
		&installedEntries{},
	); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineConnectionBucketSkipsNPTHelpers(t *testing.T) {
	offlineMapping := config.NPTv6Translation{
		InternalPrefix: netip.MustParsePrefix("fd01:203:405::/48"),
		ExternalPrefix: netip.MustParsePrefix("2001:db8:1::/48"),
	}
	onlineMapping := config.NPTv6Translation{
		InternalPrefix: netip.MustParsePrefix("fd01:203:405::/48"),
		ExternalSource: config.PrefixDelegated,
	}
	ports := map[string]uint32{"wan0": 3, "wan1": 5}
	health := map[string]wanstate.MemberHealth{
		"isp-offline": {Verdict: wanstate.HealthUnhealthy},
		"isp-online":  {Verdict: wanstate.HealthHealthy},
	}

	onlyOfflineTranslated := ovsconfig.OpenFlowConfig{
		Mappings: map[string]config.NPTv6Translation{
			"isp-offline": offlineMapping,
		},
		Flows: []ovsconfig.Flow{
			{
				Name:    "dispatch",
				Actions: []ovsconfig.Action{{ID: 1, Group: new(uint32(1))}},
			},
		},
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{
						ID:         1,
						Connection: "isp-offline",
						Condition: &ovsconfig.Condition{
							Family:            ovsconfig.ConditionFamilyAny,
							HealthyConnection: "isp-offline",
						},
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan0"}},
					},
					{
						ID:      2,
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan1"}},
					},
				},
			},
		},
	}

	flows, groups, _, err := compileOpenFlow(
		t.Context(),
		&onlyOfflineTranslated,
		ports,
		health,
		&installedEntries{},
	)
	if err != nil {
		t.Fatalf("compileOpenFlow: %v", err)
	}

	if len(flows) != 1 {
		t.Fatalf("flows count = %d, want 1 without NPT helpers for offline bucket", len(flows))
	}

	if len(groups) != 1 || len(groups[0].Buckets) != 1 || groups[0].Buckets[0].BucketId != 2 {
		t.Fatalf("active buckets = %+v, want only bucket 2", groups[0].Buckets)
	}

	sharedMapping := ovsconfig.OpenFlowConfig{
		Mappings: map[string]config.NPTv6Translation{
			"isp-online": onlineMapping,
		},
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{
						ID:         1,
						Connection: "isp-online",
						Condition: &ovsconfig.Condition{
							Family:            ovsconfig.ConditionFamilyAny,
							HealthyConnection: "isp-offline",
						},
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan0"}},
					},
					{
						ID:         2,
						Connection: "isp-online",
						Condition: &ovsconfig.Condition{
							Family:            ovsconfig.ConditionFamilyAny,
							HealthyConnection: "isp-online",
						},
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan1"}},
					},
				},
			},
		},
	}

	flows, groups, _, err = compileOpenFlow(
		t.Context(),
		&sharedMapping,
		ports,
		health,
		&installedEntries{},
	)
	if err != nil {
		t.Fatalf("compileOpenFlow shared mapping: %v", err)
	}

	// Delegated mapping without an active lease emits 2 helper rules (entry reject + clear)
	// plus 1 wrapper flow for the single online bucket (3 total).
	if len(flows) != 3 {
		t.Fatalf("flows count = %d, want 3 with one wrapper flow for online bucket", len(flows))
	}

	if len(groups[0].Buckets) != 1 ||
		groups[0].BucketArrayLen != groups[0].Buckets[0].Len() {
		t.Fatalf(
			"rewritten group BucketArrayLen = %d, bucket Len = %d",
			groups[0].BucketArrayLen,
			groups[0].Buckets[0].Len(),
		)
	}
}

func TestRewrittenConnectionGroupEnforcesMaxFlowSize(t *testing.T) {
	const (
		fittingPlainBuckets     = 8183
		overflowingPlainBuckets = 8185
	)

	buildConfig := func(plainCount int) ovsconfig.OpenFlowConfig {
		buckets := make([]ovsconfig.Bucket, 0, plainCount+1)
		for index := range plainCount {
			buckets = append(buckets, ovsconfig.Bucket{ID: uint32(index + 1)})
		}

		buckets = append(
			buckets,
			ovsconfig.Bucket{
				ID:         uint32(plainCount + 1),
				Connection: "isp",
			},
		)

		return ovsconfig.OpenFlowConfig{
			Mappings: map[string]config.NPTv6Translation{
				"isp": {
					InternalPrefix: netip.MustParsePrefix("fd00::/48"),
					ExternalSource: config.PrefixDelegated,
				},
			},
			Groups: []ovsconfig.Group{
				{
					ID:      1,
					Type:    ovsconfig.GroupSelect,
					Buckets: buckets,
				},
			},
		}
	}

	fitting := buildConfig(fittingPlainBuckets)
	if _, _, _, err := compileOpenFlow(
		t.Context(),
		&fitting,
		nil,
		nil,
		&installedEntries{},
	); err != nil {
		t.Fatalf("compileOpenFlow rejected fitting rewritten group: %v", err)
	}

	overflowing := buildConfig(overflowingPlainBuckets)
	if _, err := compileGroups(t.Context(), overflowing.Groups, nil); err != nil {
		t.Fatalf("compileGroups rejected pre-rewrite group within maxFlowSize: %v", err)
	}

	if _, _, _, err := compileOpenFlow(
		t.Context(),
		&overflowing,
		nil,
		nil,
		&installedEntries{},
	); !errors.Is(err, errFlowSize) {
		t.Fatalf("compileOpenFlow rewritten group error = %v, want errFlowSize", err)
	}
}

func TestConditionsFollowHealthWithoutChangingConfiguredRules(t *testing.T) {
	condition := &ovsconfig.Condition{
		Family:            ovsconfig.ConditionFamilyAny,
		HealthyConnection: "wan-a",
	}
	config := ovsconfig.Config{
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Flows: []ovsconfig.Flow{
				{Name: "always", Priority: 1},
				{Name: "conditional", Priority: 2, Condition: condition},
				{
					Name:     "outage",
					Priority: 3,
					Condition: &ovsconfig.Condition{
						Family:              ovsconfig.ConditionFamilyAny,
						UnhealthyConnection: "wan-a",
					},
				},
			},
			Groups: []ovsconfig.Group{
				{
					ID:   1,
					Type: ovsconfig.GroupSelect,
					Buckets: []ovsconfig.Bucket{
						{
							ID:        0,
							Actions:   []ovsconfig.Action{{ID: 1, Output: "wan-a"}},
							Condition: condition,
						},
						{ID: 1, Actions: []ovsconfig.Action{{ID: 1, Output: "wan-b"}}},
						{
							ID:      2,
							Actions: []ovsconfig.Action{{ID: 1, Output: "wan-b"}},
							Condition: &ovsconfig.Condition{
								Family:              ovsconfig.ConditionFamilyAny,
								UnhealthyConnection: "wan-a",
							},
						},
					},
				},
			},
		},
	}

	for _, verdict := range []wanstate.Health{
		wanstate.HealthUnknown,
		wanstate.HealthHealthy,
		wanstate.HealthUnhealthy,
		wanstate.HealthHealthy,
	} {
		flows, groups, _, err := compileOpenFlow(
			t.Context(),
			config.OpenFlow,
			map[string]uint32{"wan-a": 3, "wan-b": 5},
			map[string]wanstate.MemberHealth{
				"wan-a": {Verdict: verdict},
			},
			&installedEntries{},
		)
		if err != nil {
			t.Fatal(err)
		}

		wantFlows := []uint16{1}
		wantBuckets := []uint32{1}
		if verdict == wanstate.HealthHealthy {
			wantFlows = append(wantFlows, 2)
			wantBuckets = []uint32{0, 1}
		} else if verdict == wanstate.HealthUnhealthy {
			wantFlows = append(wantFlows, 3)
			wantBuckets = []uint32{1, 2}
		}

		var priorities []uint16

		for _, flow := range flows {
			priorities = append(priorities, flow.Priority)
		}

		var buckets []uint32

		for _, bucket := range groups[0].Buckets {
			buckets = append(buckets, bucket.BucketId)
		}

		if !slices.Equal(priorities, wantFlows) || !slices.Equal(buckets, wantBuckets) {
			t.Fatalf(
				"health %s compiled flow priorities %v and bucket IDs %v, want %v and %v",
				verdict,
				priorities,
				buckets,
				wantFlows,
				wantBuckets,
			)
		}

		if len(config.OpenFlow.Flows) != 3 || len(config.OpenFlow.Groups[0].Buckets) != 3 ||
			config.OpenFlow.Flows[1].Condition != condition || config.OpenFlow.Groups[0].Buckets[0].Condition != condition {
			t.Fatal("health resolution changed its source configuration")
		}
	}
}

func TestCompileOpenFlowRejectsInvalidInactiveEntries(t *testing.T) {
	condition := &ovsconfig.Condition{
		Family:            ovsconfig.ConditionFamilyAny,
		HealthyConnection: "uplink",
	}
	ports := map[string]uint32{"wan": 9}

	for _, test := range []struct {
		name   string
		config ovsconfig.OpenFlowConfig
		want   error
	}{
		{
			name: "invalid instruction",
			config: ovsconfig.OpenFlowConfig{
				Flows: []ovsconfig.Flow{
					{
						Name:      "invalid",
						Condition: condition,
						Actions:   []ovsconfig.Action{{ID: 1}},
					},
				},
			},
			want: errExpression,
		},
		{
			name: "unavailable bucket port",
			config: ovsconfig.OpenFlowConfig{
				Groups: []ovsconfig.Group{
					{
						ID:   1,
						Type: ovsconfig.GroupSelect,
						Buckets: []ovsconfig.Bucket{
							{
								ID:        1,
								Actions:   []ovsconfig.Action{{ID: 1, Output: "missing"}},
								Condition: condition,
							},
						},
					},
				},
			},
			want: errExpression,
		},
		{
			name: "duplicate match",
			config: ovsconfig.OpenFlowConfig{
				Flows: []ovsconfig.Flow{
					{
						Name:     "first",
						Match:    &ovsconfig.Match{InPort: "wan"},
						Priority: 20,
					},
					{
						Name:      "second",
						Match:     &ovsconfig.Match{InPort: "wan"},
						Priority:  20,
						Condition: condition,
					},
				},
			},
			want: errDuplicateFlow,
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				_, _, _, err := compileOpenFlow(
					t.Context(),
					&test.config,
					ports,
					nil,
					&installedEntries{},
				)
				if !errors.Is(err, test.want) {
					t.Fatalf("compileOpenFlow returned %v, want %v", err, test.want)
				}
			},
		)
	}
}

func TestUnknownHealthPreservesOnlyInstalledMembers(t *testing.T) {
	unknown := &ovsconfig.Condition{
		Family:              ovsconfig.ConditionFamilyAny,
		UnhealthyConnection: "unknown",
	}
	up := &ovsconfig.Condition{
		Family:            ovsconfig.ConditionFamilyAny,
		HealthyConnection: "up",
	}
	down := &ovsconfig.Condition{
		Family:            ovsconfig.ConditionFamilyAny,
		HealthyConnection: "down",
	}
	config := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{Name: "retained", Priority: 1, Condition: unknown},
			{Name: "absent", Priority: 2, Condition: unknown},
			{Name: "foreign", Priority: 3, Condition: unknown},
			{Name: "activate", Priority: 4, Condition: up},
			{Name: "remove", Priority: 5, Condition: down},
		},
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{ID: 1, Condition: unknown},
					{ID: 2, Condition: unknown},
					{ID: 4, Condition: up},
					{ID: 5, Condition: down},
				},
			},
			{
				ID:      2,
				Type:    ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{{ID: 2, Condition: unknown}},
			},
		},
	}
	installed := openflow.NewInstalledEntries(
		map[flowIdentity]flowContents{
			openflow.NewFlowIdentity(0, 1, ""): openflow.NewFlowContents(
				config.Flows[0].Cookie(),
				"previous instructions",
			),
			openflow.NewFlowIdentity(0, 3, ""): openflow.NewFlowContents(42, ""),
			openflow.NewFlowIdentity(0, 5, ""): openflow.NewFlowContents(
				config.Flows[4].Cookie(),
				"",
			),
		},
		map[uint32]installedGroup{
			groupNamespace | 1: openflow.NewInstalledGroup(
				"",
				map[uint32]bool{1: true, 5: true},
				nil,
				nil,
			),
			groupNamespace | 2: openflow.NewInstalledGroup("", map[uint32]bool{2: true}, nil, nil),
		},
	)
	health := map[string]wanstate.MemberHealth{
		"up":   {Verdict: wanstate.HealthHealthy},
		"down": {Verdict: wanstate.HealthUnhealthy},
	}
	flows, groups, _, err := compileOpenFlow(t.Context(), &config, nil, health, &installed)
	if err != nil {
		t.Fatal(err)
	}

	var priorities []uint16

	for _, flow := range flows {
		priorities = append(priorities, flow.Priority)
	}

	if !slices.Equal(priorities, []uint16{1, 4}) {
		t.Fatalf("active priorities = %v, want [1 4]", priorities)
	}

	wanted := [][]uint32{{1, 4}, {2}}

	for index, group := range groups {
		var ids []uint32

		for _, bucket := range group.Buckets {
			ids = append(ids, bucket.BucketId)
		}

		if !slices.Equal(ids, wanted[index]) {
			t.Errorf("group %d buckets = %v, want %v", group.GroupId, ids, wanted[index])
		}
	}
}

func TestUnknownHealthUsesRuleCookieAcrossRuleEdits(t *testing.T) {
	unknown := &ovsconfig.Condition{
		Family:            ovsconfig.ConditionFamilyAny,
		HealthyConnection: "unknown",
	}
	otherInstalled := ovsconfig.Flow{Name: "previous-rule", Priority: 1}
	config := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{Name: "moved-priority", Priority: 10, Condition: unknown},
			{Name: "same-match-different-cookie", Priority: 1, Condition: unknown},
		},
	}
	installed := openflow.NewInstalledEntries(
		map[flowIdentity]flowContents{
			// moved-priority was installed at priority 20 before reload.
			openflow.NewFlowIdentity(0, 20, ""): openflow.NewFlowContents(
				config.Flows[0].Cookie(),
				"",
			),
			// Priority 1 holds a different MWAN rule cookie, not same-match-different-cookie.
			openflow.NewFlowIdentity(0, 1, ""): openflow.NewFlowContents(
				otherInstalled.Cookie(),
				"",
			),
		},
		nil,
	)

	flows, _, _, err := compileOpenFlow(t.Context(), &config, nil, nil, &installed)
	if err != nil {
		t.Fatal(err)
	}

	var priorities []uint16

	for _, flow := range flows {
		priorities = append(priorities, flow.Priority)
	}

	if !slices.Equal(priorities, []uint16{10}) {
		t.Fatalf("active priorities = %v, want [10]", priorities)
	}
}

func TestGroupRejectsInvalidBuckets(t *testing.T) {
	cases := []struct {
		name   string
		change func(*ovsconfig.Group)
		want   error
	}{
		{"invalid ID", func(group *ovsconfig.Group) { group.ID = 0 }, errGroupID},
		{
			"missing port",
			func(group *ovsconfig.Group) { group.Buckets[0].Actions[0].Output = "absent" },
			errExpression,
		},
		{"missing type", func(group *ovsconfig.Group) { group.Type = "" }, errGroupType},
		{
			"reserved bucket ID",
			func(group *ovsconfig.Group) { group.Buckets[0].ID = maxBucketID + 1 },
			errBucketID,
		},
		{
			"weight on non-select group",
			func(group *ovsconfig.Group) {
				group.Type = ovsconfig.GroupAll
				group.SelectionMethod = ""
			},
			errNonSelectWeight,
		},
		{
			"fast-failover without watch",
			makeFastFailover,
			errFastFailoverWatch,
		},
		{
			"watch-port on all group",
			func(group *ovsconfig.Group) {
				group.Type = ovsconfig.GroupAll
				group.SelectionMethod = ""
				group.Buckets[0].Weight = nil
				group.Buckets[1].Weight = nil
				group.Buckets[0].WatchPort = "wan0"
			},
			errNonFastFailoverWatch,
		},
		{
			"watch-group on indirect group",
			func(group *ovsconfig.Group) {
				group.Type = ovsconfig.GroupIndirect
				group.SelectionMethod = ""
				group.Buckets = group.Buckets[:1]
				group.Buckets[0].Weight = nil
				watched := uint32(9)
				group.Buckets[0].WatchGroup = &watched
			},
			errNonFastFailoverWatch,
		},
		{
			"unknown watch-port",
			func(group *ovsconfig.Group) {
				makeFastFailover(group)
				group.Buckets[0].WatchPort = "absent"
				group.Buckets[1].WatchPort = "wan1"
			},
			errUnknownWatchPort,
		},
		{
			"watch-group references own group",
			func(group *ovsconfig.Group) {
				makeFastFailover(group)

				self := group.ID
				group.Buckets[0].WatchGroup = &self
				group.Buckets[1].WatchPort = "wan1"
			},
			errWatchGroupSelf,
		},
		{
			"invalid watch-group ID",
			func(group *ovsconfig.Group) {
				makeFastFailover(group)

				zero := uint32(0)
				group.Buckets[0].WatchGroup = &zero
				group.Buckets[1].WatchPort = "wan1"
			},
			errGroupID,
		},
	}
	for _, test := range cases {
		t.Run(
			test.name,
			func(t *testing.T) {
				group := testWeightedGroup()
				test.change(&group)
				_, err := compileGroups(
					t.Context(),
					[]ovsconfig.Group{group},
					map[string]uint32{"wan0": 1, "wan1": 2},
				)
				if !errors.Is(err, test.want) {
					t.Fatalf("compileGroups error = %v, want %v", err, test.want)
				}
			},
		)
	}
}

func TestGroupSerializesWeightedOutputs(t *testing.T) {
	groups, err := compileGroups(
		t.Context(),
		[]ovsconfig.Group{testWeightedGroup()},
		map[string]uint32{"wan0": 5, "wan1": 9},
	)
	if err != nil {
		t.Fatal(err)
	}

	data, err := groups[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	const groupHeaderSize = 24
	if data[10] != openflow15.GT_SELECT ||
		binary.BigEndian.Uint32(data[12:16]) != groupNamespace|7 {
		t.Fatalf("unexpected group header: %x", data[:groupHeaderSize])
	}

	offset := groupHeaderSize

	for index, weight := range []uint16{3, 1} {
		bucket := openflow15.NewBucket(0)
		if err := bucket.UnmarshalBinary(data[offset:]); err != nil {
			t.Fatal(err)
		}

		property, ok := bucket.Properties[0].(*openflow15.GroupBucketPropWeight)
		if !ok || property.Weight != weight {
			t.Fatalf("bucket %d has incorrect weight: %+v", index, property)
		}

		output, ok := bucket.Actions[0].(*openflow15.ActionOutput)
		if !ok || output.Port != []uint32{5, 9}[index] {
			t.Fatalf("bucket %d has incorrect output: %+v", index, output)
		}

		offset += int(bucket.Length)
	}

	method := openflow15.NewNTRSelectionMethod(openflow15.NTR_HASH, 0)
	if err := method.UnmarshalBinary(data[offset:]); err != nil {
		t.Fatal(err)
	}

	if string(bytes.TrimRight(method.SelectionMethod[:], "\x00")) != string(
		openflow15.NTR_DP_HASH,
	) {
		t.Fatalf("selection method = %q", method.SelectionMethod)
	}
}

func testWeightedGroup() ovsconfig.Group {
	first, second := uint16(3), uint16(1)

	return ovsconfig.Group{
		ID:                 7,
		Type:               "select",
		SelectionMethod:    "dp_hash",
		SelectionParameter: 0,
		Buckets: []ovsconfig.Bucket{
			{
				ID:         1,
				Weight:     &first,
				WatchPort:  "",
				WatchGroup: nil,
				Actions:    []ovsconfig.Action{{ID: 1, Output: "wan0"}},
			},
			{
				ID:         2,
				Weight:     &second,
				WatchPort:  "",
				WatchGroup: nil,
				Actions:    []ovsconfig.Action{{ID: 1, Output: "wan1"}},
			},
		},
	}
}

func makeFastFailover(group *ovsconfig.Group) {
	group.Type = ovsconfig.GroupFastFailover
	group.SelectionMethod = ""

	for index := range group.Buckets {
		group.Buckets[index].Weight = nil
	}
}

func TestGroupSerializesFastFailoverWatches(t *testing.T) {
	watchedGroup := uint32(3)
	group := ovsconfig.Group{
		ID:                 7,
		Type:               ovsconfig.GroupFastFailover,
		SelectionMethod:    "",
		SelectionParameter: 0,
		Buckets: []ovsconfig.Bucket{
			{
				ID:         1,
				Weight:     nil,
				WatchPort:  "wan0",
				WatchGroup: nil,
				Actions:    []ovsconfig.Action{{ID: 1, Output: "wan0"}},
			},
			{
				ID:         2,
				Weight:     nil,
				WatchPort:  "LOCAL",
				WatchGroup: nil,
				Actions:    []ovsconfig.Action{{ID: 1, Output: "wan1"}},
			},
			{
				ID:         3,
				Weight:     nil,
				WatchPort:  "",
				WatchGroup: &watchedGroup,
				Actions:    []ovsconfig.Action{{ID: 1, Output: "wan1"}},
			},
		},
	}

	groups, err := compileGroups(
		t.Context(),
		[]ovsconfig.Group{group},
		map[string]uint32{"wan0": 5, "wan1": 9},
	)
	if err != nil {
		t.Fatal(err)
	}

	data, err := groups[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	const groupHeaderSize = 24
	if data[10] != openflow15.GT_FF ||
		binary.BigEndian.Uint32(data[12:16]) != groupNamespace|7 {
		t.Fatalf("unexpected group header: %x", data[:groupHeaderSize])
	}

	offset := groupHeaderSize

	expectedPorts := []uint32{5, openflow15.P_LOCAL}
	for index, wantPort := range expectedPorts {
		bucket := openflow15.NewBucket(0)
		if err := bucket.UnmarshalBinary(data[offset:]); err != nil {
			t.Fatal(err)
		}

		property, ok := bucket.Properties[0].(*openflow15.GroupBucketPropWatch)
		if !ok || property.Header.Type != openflow15.GBPT_WATCH_PORT ||
			property.Watch != wantPort {
			t.Fatalf("bucket %d watch_port = %+v, want %d", index, property, wantPort)
		}

		offset += int(bucket.Length)
	}

	third := openflow15.NewBucket(0)
	if err := third.UnmarshalBinary(data[offset:]); err != nil {
		t.Fatal(err)
	}

	groupProp, ok := third.Properties[0].(*openflow15.GroupBucketPropWatch)
	if !ok || groupProp.Header.Type != openflow15.GBPT_WATCH_GROUP ||
		groupProp.Watch != groupNamespace|watchedGroup {
		t.Fatalf("bucket 2 watch_group = %+v, want %#x", groupProp, groupNamespace|watchedGroup)
	}
}

func TestGroupDoesNotAddSelectionPolicy(t *testing.T) {
	group := testWeightedGroup()
	group.Type = "all"

	group.SelectionMethod = ""
	for index := range group.Buckets {
		group.Buckets[index].Weight = nil
	}

	compiled, err := compileGroup(t.Context(), group, map[string]uint32{"wan0": 5, "wan1": 9})
	if err != nil {
		t.Fatal(err)
	}

	if compiled.Type != openflow15.GT_ALL || len(compiled.Properties) != 0 {
		t.Fatalf("compiler changed configured group policy: %+v", compiled)
	}

	for _, bucket := range compiled.Buckets {
		if len(bucket.Properties) != 0 {
			t.Fatalf("compiler added bucket properties: %+v", bucket)
		}
	}
}
