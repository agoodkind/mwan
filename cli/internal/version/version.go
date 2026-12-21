// Package version exposes build metadata stamped into mwan-cli at link
// time by go-build.mk ldflags. The CLI version subcommand reads this
// package locally without contacting mwan-daemon.
package version

// Build metadata variables are overridden at link time via -ldflags -X
// using VPKG in cli/Makefile. Unstamped local builds retain these defaults.
var (
	Version   = "dev"
	Commit    = "unknown"
	Dirty     = "false"
	BuildTime = "unknown"
)

// Metadata holds a snapshot of the build-time identity fields emitted by
// the mwan-cli version subcommand in text and JSON formats.
type Metadata struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Dirty     string `json:"dirty"`
	BuildTime string `json:"build_time"`
}

// Current reads the link-time stamped variables and returns a Metadata
// snapshot for the local mwan-cli binary.
//
// It does not perform I/O or produce side effects. Unstamped local builds
// return default placeholder strings.
//
// Example:
//
//	An unstamped build reports Version "dev", Commit "unknown", and Dirty "false".
func Current() Metadata {
	return Metadata{
		Version:   Version,
		Commit:    Commit,
		Dirty:     Dirty,
		BuildTime: BuildTime,
	}
}
