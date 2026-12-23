package version

import "testing"

func TestCurrentReturnsStampedMetadata(t *testing.T) {
	t.Helper()

	origVersion, origCommit := Version, Commit
	origDirty, origBuildTime := Dirty, BuildTime
	t.Cleanup(func() {
		Version, Commit = origVersion, origCommit
		Dirty, BuildTime = origDirty, origBuildTime
	})

	Version = "1.2.3"
	Commit = "abc1234"
	Dirty = "true"
	BuildTime = "2026-12-23T00:00:00Z"

	got := Current()
	want := Metadata{
		Version:   "1.2.3",
		Commit:    "abc1234",
		Dirty:     "true",
		BuildTime: "2026-12-23T00:00:00Z",
	}
	if got != want {
		t.Fatalf("Current() = %+v, want %+v", got, want)
	}
}
