package steering

// These tests verify kernel inet mwan_steer filter policies for BGP
// communities, DSCP values, and ingress interfaces.
//
// Example: a policy targeting "isp1" with community "65000:1" expands into
// source-prefix mark rules before the default weighted balancer and removes
// those rules when the route is withdrawn.

import (
	"log/slog"
	"net/netip"
	"testing"

	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/netstate"
)

func dscpPtr(value uint8) *uint8 {
	return &value
}

func TestFilterPolicyCommunityAndLargeCommunity(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.FilterPolicies = []FilterPolicy{
		{
			Name:         "pin_std",
			ConnectionID: "isp1",
			Community:    "65000:1",
		},
		{
			Name:           "pin_large",
			ConnectionID:   "webpass",
			LargeCommunity: "65000:1:100",
		},
	}

	health := netstate.HealthStates{
		"isp1":         netstate.HealthStateHealthy,
		"webpass":      netstate.HealthStateHealthy,
		"monkeybrains": netstate.HealthStateHealthy,
	}

	module, applier := newTestModule(t, cfg, health)
	module.Env.LiveState.SetLearnedRoutes([]bgpsession.LearnedRoute{
		{
			Family:      bgpsession.LearnedRouteFamilyIPv4,
			Prefix:      netip.MustParsePrefix("10.21.0.0/24"),
			Communities: []bgpsession.Community{{ASN: 65000, Value: 1}},
		},
		{
			Family:      bgpsession.LearnedRouteFamilyIPv6,
			Prefix:      netip.MustParsePrefix("fd00:21::/48"),
			Communities: []bgpsession.Community{{ASN: 65000, Value: 1}},
		},
		{
			Family: bgpsession.LearnedRouteFamilyIPv6,
			Prefix: netip.MustParsePrefix("fd00:22::/48"),
			LargeCommunities: []bgpsession.LargeCommunity{
				{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 100},
			},
		},
	})

	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	// Filter rules must appear first in prerouting, before the default balancer rules.
	if len(applier.last) < 5 {
		t.Fatalf("rule count = %d, want at least 5", len(applier.last))
	}

	wantFilters := []struct {
		source string
		mark   uint32
	}{
		{source: "10.21.0.0/24", mark: 1},
		{source: "fd00:21::/48", mark: 1},
		{source: "fd00:22::/48", mark: 2},
	}
	for idx, want := range wantFilters {
		got := applier.last[idx]
		if got.IifName != "enmwanbr0" {
			t.Fatalf("filter rule[%d] iif = %q, want enmwanbr0", idx, got.IifName)
		}

		if got.Source.String() != want.source {
			t.Fatalf("filter rule[%d] source = %q, want %q", idx, got.Source, want.source)
		}

		if got.Assign.Mark != want.mark || len(got.Assign.Slots) != 0 {
			t.Fatalf("filter rule[%d] assign = %+v, want mark %d", idx, got.Assign, want.mark)
		}

		if got.MatchMark != 0 {
			t.Fatalf("filter rule[%d] match mark = %d, want 0", idx, got.MatchMark)
		}
	}

	// Rule 3 must be the first default weighted balancer rule.
	if len(applier.last[3].Assign.Slots) != 2 {
		t.Fatalf(
			"rule[3] assign = %+v, want weighted balancer after filter rules",
			applier.last[3].Assign,
		)
	}

	// Withdrawing routes must remove the generated filter mark rules.
	module.Env.LiveState.SetLearnedRoutes(nil)
	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatalf("Reconcile after withdrawal: %v", err)
	}

	for idx, rule := range applier.last {
		if rule.DropIface != "" || rule.ReturnTraffic != 0 {
			continue
		}

		if rule.Source == netip.MustParsePrefix("10.21.0.0/24") ||
			rule.Source == netip.MustParsePrefix("fd00:21::/48") ||
			rule.Source == netip.MustParsePrefix("fd00:22::/48") {
			t.Fatalf("withdrawn route rule[%d] still present: %s", idx, rule)
		}
	}
}

func TestFilterPolicyUnhealthyMemberFallsThrough(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.FilterPolicies = []FilterPolicy{
		{
			Name:         "pin_isp1",
			ConnectionID: "isp1",
			Community:    "65000:1",
		},
		{
			Name:         "dscp_isp1",
			ConnectionID: "isp1",
			DSCP:         dscpPtr(10),
		},
	}

	health := netstate.HealthStates{
		"isp1":         netstate.HealthStateUnhealthy,
		"webpass":      netstate.HealthStateHealthy,
		"monkeybrains": netstate.HealthStateHealthy,
	}

	module, applier := newTestModule(t, cfg, health)
	module.Env.LiveState.SetLearnedRoutes([]bgpsession.LearnedRoute{
		{
			Family:      bgpsession.LearnedRouteFamilyIPv4,
			Prefix:      netip.MustParsePrefix("10.21.0.0/24"),
			Communities: []bgpsession.Community{{ASN: 65000, Value: 1}},
		},
	})

	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	for idx, rule := range applier.last {
		if rule.DropIface != "" || rule.ReturnTraffic != 0 {
			continue
		}

		if rule.Assign.Mark == 1 || rule.DSCP != nil ||
			rule.Source == netip.MustParsePrefix("10.21.0.0/24") {
			t.Fatalf("unhealthy target generated filter rule[%d]: %s", idx, rule)
		}
	}
}

func TestFilterPolicyReconfigureSIGHUP(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	health := netstate.HealthStates{
		"isp1":         netstate.HealthStateHealthy,
		"webpass":      netstate.HealthStateHealthy,
		"monkeybrains": netstate.HealthStateHealthy,
	}

	module, applier := newTestModule(t, cfg, health)
	module.stopMonitors = func() {}
	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}

	initialFirst := applier.last[0]
	if initialFirst.DSCP != nil {
		t.Fatalf("initial rule[0] unexpectedly has DSCP: %s", initialFirst)
	}

	updated := testConfig()
	updated.FilterPolicies = []FilterPolicy{
		{
			Name:         "dscp_reload",
			ConnectionID: "webpass",
			DSCP:         dscpPtr(18),
		},
	}

	if err := module.Reconfigure(t.Context(), updated); err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}

	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatalf("post-reload Reconcile: %v", err)
	}

	if applier.last[0].DSCP == nil || *applier.last[0].DSCP != 18 ||
		applier.last[0].Assign.Mark != 2 {
		t.Fatalf("post-reload rule[0] = %s, want dscp 18 mark 2", applier.last[0])
	}
}
