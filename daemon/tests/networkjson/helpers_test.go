//go:build cgo

package networkjson_test

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/networkjson"
)

const (
	bgpDirectFixture = "../../yang/instances/network-bgp-direct.json"
	bgpTunnelHold    = `"hold": 30,`
	bgpTunnelMetric  = `"route-metric": 300,`
)

type planEdit struct {
	old         string
	replacement string
}

func bgpDocument(t *testing.T, path string, edits ...planEdit) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	document := string(data)

	for _, edit := range edits {
		if count := strings.Count(document, edit.old); count != 1 {
			t.Fatalf("edit target %q occurs %d times, want 1", edit.old, count)
		}

		document = strings.Replace(document, edit.old, edit.replacement, 1)
	}

	return []byte(document)
}

func onlyBGPSession(t *testing.T, loaded *networkjson.Config, connection string) config.BGPSession {
	t.Helper()

	sessions := loaded.WAN[connection].BGPSessions
	if len(sessions) != 1 {
		t.Fatalf("connection %s has %d sessions, want 1", connection, len(sessions))
	}

	return sessions[0]
}

func projectedPolicyRules(
	t *testing.T,
	loaded *networkjson.Config,
) map[string]interfaceintent.PolicyRule {
	t.Helper()

	rules, err := loaded.PolicyRules()
	if err != nil {
		t.Fatalf("PolicyRules: %v", err)
	}

	projected := make(map[string]interfaceintent.PolicyRule, len(rules))
	for key, rule := range rules {
		if key.ConnectionID != rule.ConnectionID || string(key.Family) != rule.Family ||
			key.Kind != rule.Kind {
			t.Fatalf("key %s disagrees with rule %+v", key, rule)
		}

		projected[key.String()] = rule
	}

	return projected
}

func projectedFirewall(t *testing.T, loaded *networkjson.Config) networkjson.FirewallPlan {
	t.Helper()

	plan, err := loaded.FirewallPlan()
	if err != nil {
		t.Fatalf("FirewallPlan: %v", err)
	}

	return plan
}

func requireSameProjections(t *testing.T, want *networkjson.Config, got *networkjson.Config) {
	t.Helper()

	if wantRules, gotRules := projectedPolicyRules(t, want), projectedPolicyRules(
		t,
		got,
	); !reflect.DeepEqual(wantRules, gotRules) {
		t.Fatalf("PolicyRules differ:\nwant %+v\ngot  %+v", wantRules, gotRules)
	}

	if wantPlan, gotPlan := projectedFirewall(t, want), projectedFirewall(
		t,
		got,
	); !reflect.DeepEqual(wantPlan, gotPlan) {
		t.Fatalf("FirewallPlan differs:\nwant %+v\ngot  %+v", wantPlan, gotPlan)
	}
}
