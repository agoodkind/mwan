// Package version exposes build metadata stamped
// into mwan-fieldtest at link time by go-build.mk.
//
// Example:
//
//	Each run result records Commit so the operator
//	knows which harness build produced the output.
package version

// Build metadata variables are overridden at link
// time via -ldflags -X using VPKG in
// fieldtest/Makefile. Unstamped local builds keep
// these defaults.
var (
	Version   = "dev"
	Commit    = "unknown"
	Dirty     = "false"
	BuildTime = "unknown"
)

// Metadata is a snapshot of the build identity
// fields embedded in the mwan-fieldtest binary.
type Metadata struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Dirty     string `json:"dirty"`
	BuildTime string `json:"build_time"`
}

// Current returns a Metadata snapshot containing
// the link-time build identity for this binary.
//
// Callstack: cli > version
//
// Called by:
//
//	main (cmd/mwan-fieldtest/main.go)
//
// What it does:
//  1. Reads link-time stamped variables and
//     returns them as a Metadata value.
//
// Example:
//
//	An unstamped local build reports Version
//	"dev", Commit "unknown", and Dirty "false".
func Current() Metadata {
	return Metadata{
		Version:   Version,
		Commit:    Commit,
		Dirty:     Dirty,
		BuildTime: BuildTime,
	}
}
