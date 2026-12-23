package version

import "testing"

func TestCurrentReturnsStampedMetadata(t *testing.T) {
	origVersion := Version
	origCommit := Commit
	origDirty := Dirty
	origBuildTime := BuildTime
	t.Cleanup(func() {
		Version = origVersion
		Commit = origCommit
		Dirty = origDirty
		BuildTime = origBuildTime
	})

	Version = "1.2.3"
	Commit = "abc1234"
	Dirty = "true"
	BuildTime = "2026-12-23T00:00:00Z"

	got := Current()
	if got.Version != "1.2.3" || got.Commit != "abc1234" {
		t.Fatalf("Current() = %+v, want Version=1.2.3 Commit=abc1234", got)
	}

	if got.Dirty != "true" || got.BuildTime != "2026-12-23T00:00:00Z" {
		t.Fatalf("Current() = %+v, want Dirty=true BuildTime=2026-12-23T00:00:00Z", got)
	}
}
