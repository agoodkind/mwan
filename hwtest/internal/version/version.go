// Package version exposes build metadata stamped into mwan-hwtest at link
// time by go-build.mk ldflags.
//
// Example:
//
//	The controller records Commit in each test result JSON file so cached
//	steps cannot be reused across different harness builds.
package version

// Build metadata variables are overridden at link time via -ldflags -X
// using VPKG in hwtest/Makefile. Unstamped local builds keep these values.
var (
	Version   = "dev"
	Commit    = "unknown"
	Dirty     = "false"
	BuildTime = "unknown"
)

// Metadata is a snapshot of the build identity fields embedded in the
// mwan-hwtest binary.
type Metadata struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Dirty     string `json:"dirty"`
	BuildTime string `json:"build_time"`
}

// Current returns a Metadata snapshot containing the link-time build
// identity for this mwan-hwtest binary.
//
// It performs no I/O and has no side effects.
//
// Example:
//
//	An unstamped build returns Version "dev", Commit "unknown", and
//	Dirty "false".
func Current() Metadata {
	return Metadata{
		Version:   Version,
		Commit:    Commit,
		Dirty:     Dirty,
		BuildTime: BuildTime,
	}
}
