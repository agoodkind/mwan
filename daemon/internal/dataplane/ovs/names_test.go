package ovs

import (
	"slices"
	"testing"
)

func TestOVSModuleNamesReconcilesAfterResolver(t *testing.T) {
	t.Parallel()

	base := []string{
		"links",
		"autoconfiguration",
		"addresses",
		"resolver",
		"firewall",
		"bgp_sessions",
	}
	got := New(nil).ModuleNames(base)
	want := []string{
		"links",
		"autoconfiguration",
		"addresses",
		"resolver",
		"ovs",
		"firewall",
		"bgp_sessions",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ovs ModuleNames = %v, want %v", got, want)
	}
}
