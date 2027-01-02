package ovs

// Unit tests for P1 packet-trap, MTU, all-ISPs
// withdrawal, nibble parity, NPTv6 exception,
// and placeholder scenarios (MWAN-809, MWAN-810,
// MWAN-815 through MWAN-819).

import (
	"errors"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestLiveMTUAndLinkMTUActions(t *testing.T) {
	t.Parallel()

	errOversized := errors.New("mtu out of range")
	gw := &fakeReloadGateway{
		checkErr: errOversized,
		dumps:    []string{speedNetworkFlowsDump},
	}

	if err := liveMTUChangeRejectRollbackAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("live MTU change action failed: %v", err)
	}

	if gw.reloadCount != 2 || gw.healthyCount != 1 {
		t.Fatalf("reload=%d healthy=%d, want 2 and 1", gw.reloadCount, gw.healthyCount)
	}

	gwLinkMTU := &fakeReloadGateway{}
	if err := placeholderLinkMTUAction(t.Context(), nil, gwLinkMTU); err != nil {
		t.Fatalf("placeholder link-mtu action failed: %v", err)
	}

	if gwLinkMTU.reloadCount != 2 || gwLinkMTU.healthyCount != 1 {
		t.Fatalf(
			"reload=%d healthy=%d, want 2 and 1",
			gwLinkMTU.reloadCount,
			gwLinkMTU.healthyCount,
		)
	}
}

func TestAllISPsDownWithdrawalAndRuleActions(t *testing.T) {
	t.Parallel()

	host := &fakeReloadHost{
		watchEvents: []runner.RouteEvent{{Removed: true, Err: nil}},
	}
	gw := &fakeReloadGateway{
		statuses: []runner.ProviderStatus{
			{Name: ispANamespace, IPv4Healthy: true, IPv6Healthy: true},
			{Name: ispBNamespace, IPv4Healthy: true, IPv6Healthy: true},
		},
	}

	action := newAllISPsDownWithdrawalAction(time.Second)
	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("all-ISPs down action failed: %v", err)
	}

	if len(host.loopbackOps) != 8 || len(host.waitedRoutes) != 2 {
		t.Fatalf(
			"loopbackOps=%d waitedRoutes=%d, want 8 and 2",
			len(host.loopbackOps),
			len(host.waitedRoutes),
		)
	}

	gwRules := &fakeReloadGateway{dumps: []string{speedNetworkFlowsDump}}
	if err := verifyNibbleNPTv6RulesAction(t.Context(), nil, gwRules); err != nil {
		t.Fatalf("nibble NPTv6 action failed: %v", err)
	}

	gwRoute := &fakeReloadGateway{
		dumps: []string{"table=24,ipv6,ipv6_dst=fd00:10:0:1::/64 actions=output:p1\n"},
	}
	if err := verifyPlaceholderRouteAddrAction(t.Context(), nil, gwRoute); err != nil {
		t.Fatalf("placeholder route-addr action failed: %v", err)
	}
}
