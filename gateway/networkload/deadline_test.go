package networkload_test

// Bridge startup and OpenFlow updates have separate time budgets. Both loading
// paths reject an OpenFlow configuration that omits its update budget.

import (
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/networkjson"
	"goodkind.io/mwan/gateway/networkload"
)

func TestOpenFlowUpdateDeadline(t *testing.T) {
	base := readFile(t, "testdata/ovs-openflow.json")
	settings, err := networkload.LoadOVS("testdata/ovs-openflow.json", "../yangpub/schema")
	if err != nil {
		t.Fatal(err)
	}

	if settings.TimeoutMillis != 10000 || settings.OpenFlow.UpdateTimeoutMillis != 2500 {
		t.Fatalf(
			"loaded startup and update deadlines: %d/%d",
			settings.TimeoutMillis,
			settings.OpenFlow.UpdateTimeoutMillis,
		)
	}

	for _, replacement := range []string{"", `"update-timeout-millis": 0,`} {
		document := replaceOnce(t, base, `"update-timeout-millis": 2500,`, replacement)
		if _, err := networkjson.Decode(document); err == nil ||
			!strings.Contains(err.Error(), "update-timeout-millis") {
			t.Fatalf("portable loader returned %v", err)
		}

		expected := "update-timeout-millis"
		if replacement != "" {
			expected = "Unsatisfied range"
		}

		if _, err := networkload.LoadOVS(
			writeDocument(t, document),
			"../yangpub/schema",
		); err == nil ||
			!strings.Contains(err.Error(), expected) {
			t.Fatalf("schema loader returned %v", err)
		}
	}
}
