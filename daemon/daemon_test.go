package main

import (
	"slices"
	"testing"
)

func TestDaemonManifestIncludesHealthService(t *testing.T) {
	t.Parallel()

	manifest := daemonManifest()
	names := make([]string, 0, len(manifest.Services))

	for _, svc := range manifest.Services {
		names = append(names, svc.Name())
	}

	want := []string{
		"watch",
		"health",
		"restconf",
		"bgp",
		"card-metrics",
		"api",
		"controller",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("daemonManifest services = %v, want %v", names, want)
	}
}
