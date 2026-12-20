package wanstate

import (
	"testing"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/netif"
)

func TestSetConnectionsReplacesConfiguredIdentity(t *testing.T) {
	t.Parallel()

	store := New()
	store.SetConnections([]interfaceintent.Connection{
		{ID: "isp", Name: "wan0", Owner: interfaceintent.OwnerExternal},
		{ID: "removed", Name: "wan1"},
	})
	store.SetApplyResult("isp", ApplyResult{Operation: "configure", Result: "ready"})

	store.SetConnections([]interfaceintent.Connection{
		{ID: "isp", Name: "wan2", Owner: interfaceintent.OwnerMWAN},
		{ID: "added", Name: "wan3"},
	})
	store.RecordObservation(netif.Event{
		ConnectionID: "removed",
		Kind:         netif.EvObservationStale,
	})

	connections := store.Snapshot().Connections
	if _, found := connections["removed"]; found || len(connections) != 2 {
		t.Fatalf("published connections after replacement = %+v", connections)
	}

	renamed := connections["isp"]
	if renamed.ConfiguredName != "wan2" || renamed.Owner != interfaceintent.OwnerMWAN ||
		renamed.LastApply.Result != "ready" {
		t.Fatalf("retained connection after replacement = %+v", renamed)
	}

	added := connections["added"]
	if added.ConfiguredName != "wan3" || added.Observation != "unknown" {
		t.Fatalf("added connection after replacement = %+v", added)
	}
}
