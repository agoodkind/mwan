//go:build linux && cgo

package ovs

// NPTv6 helper tables must avoid tables that configured or foreign rules use
// or reference. This fixture reserves tables 250 through 253 and checks that the
// compiler can reuse table 249, which mwan already owns. It also checks that
// a nested resubmit on a connection bucket specifies its target table.

import (
	"errors"
	"net/netip"
	"testing"

	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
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
				Actions:    []ovsconfig.Action{{Name: "resubmit", Argument: ",252"}},
			},
		},
	}
	foreign, err := marshalText(instructionExpression, "resubmit(,250)", nil)
	if err != nil {
		t.Fatal(err)
	}

	installed := installedEntries{
		flows: map[flowIdentity]flowContents{
			{table: 251}: {instructions: string(foreign)},
			{table: 249}: {cookie: mwanFlowCookie},
		},
	}
	flows, _, err := compileOpenFlow(t.Context(), &cfg, nil, nil, installed)
	if err != nil {
		t.Fatal(err)
	}

	if len(flows) < 3 {
		t.Fatalf("expected translation helpers, got %d flows", len(flows))
	}

	var usedPrior bool

	for _, flow := range flows[2:] {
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

	cfg.Flows[0].Condition = &ovsconfig.Condition{HealthyConnection: "isp"}
	flows, _, err = compileOpenFlow(t.Context(), &cfg, nil, nil, installed)
	if err != nil {
		t.Fatal(err)
	}

	for _, flow := range flows[1:] {
		if flow.TableId >= 250 {
			t.Fatalf("inactive flow did not reserve table %d", flow.TableId)
		}
	}

	cfg.Flows[0].Condition = nil
	cfg.Flows[0].Connection = ""
	flows, _, err = compileOpenFlow(t.Context(), &cfg, nil, nil, installed)
	if err != nil || len(flows) != 2 {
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
						Actions:    []ovsconfig.Action{{Name: "group", Argument: "2"}},
					},
				},
			},
			{
				ID:   2,
				Type: ovsconfig.GroupIndirect,
				Buckets: []ovsconfig.Bucket{
					{ID: 1, Actions: []ovsconfig.Action{{Name: "resubmit", Argument: "1"}}},
				},
			},
		},
	}
	_, _, err := compileOpenFlow(t.Context(), &cfg, nil, nil, installedEntries{})
	if !errors.Is(err, errCurrentTable) {
		t.Fatalf("expected explicit table error, got %v", err)
	}

	cfg.Groups[1].Buckets[0].Actions[0].Argument = "1,123"
	if _, _, err := compileOpenFlow(t.Context(), &cfg, nil, nil, installedEntries{}); err != nil {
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
				Actions: []ovsconfig.Action{{Name: "group", Argument: "1"}},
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
						Condition:  &ovsconfig.Condition{HealthyConnection: "isp-offline"},
						Actions:    []ovsconfig.Action{{Name: "output", Argument: "wan0"}},
					},
					{
						ID:      2,
						Actions: []ovsconfig.Action{{Name: "output", Argument: "wan1"}},
					},
				},
			},
		},
	}

	flows, groups, err := compileOpenFlow(
		t.Context(),
		&onlyOfflineTranslated,
		ports,
		health,
		installedEntries{},
	)
	if err != nil {
		t.Fatalf("compileOpenFlow: %v", err)
	}

	if len(flows) != 2 {
		t.Fatalf("flows count = %d, want 2 without NPT helpers for offline bucket", len(flows))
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
						Condition:  &ovsconfig.Condition{HealthyConnection: "isp-offline"},
						Actions:    []ovsconfig.Action{{Name: "output", Argument: "wan0"}},
					},
					{
						ID:         2,
						Connection: "isp-online",
						Condition:  &ovsconfig.Condition{HealthyConnection: "isp-online"},
						Actions:    []ovsconfig.Action{{Name: "output", Argument: "wan1"}},
					},
				},
			},
		},
	}

	flows, groups, err = compileOpenFlow(
		t.Context(),
		&sharedMapping,
		ports,
		health,
		installedEntries{},
	)
	if err != nil {
		t.Fatalf("compileOpenFlow shared mapping: %v", err)
	}

	// Delegated mapping without an active lease emits 2 helper rules (entry reject + clear)
	// plus 1 wrapper flow for the single online bucket (plus 1 removeOwned flow = 4 total).
	if len(flows) != 4 {
		t.Fatalf("flows count = %d, want 4 with one wrapper flow for online bucket", len(flows))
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
	if _, _, err := compileOpenFlow(
		t.Context(),
		&fitting,
		nil,
		nil,
		installedEntries{},
	); err != nil {
		t.Fatalf("compileOpenFlow rejected fitting rewritten group: %v", err)
	}

	overflowing := buildConfig(overflowingPlainBuckets)
	if _, err := compileGroups(t.Context(), overflowing.Groups, nil); err != nil {
		t.Fatalf("compileGroups rejected pre-rewrite group within maxFlowSize: %v", err)
	}

	if _, _, err := compileOpenFlow(
		t.Context(),
		&overflowing,
		nil,
		nil,
		installedEntries{},
	); !errors.Is(err, errFlowSize) {
		t.Fatalf("compileOpenFlow rewritten group error = %v, want errFlowSize", err)
	}
}
