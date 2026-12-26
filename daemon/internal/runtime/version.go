package runtime

// Build and library version reporting for mwan-daemon version.
//
// Example:
//
//	Running mwan-daemon version prints "version=dev ... libsysrepo=..." in text
//	mode or a JSON object with version, build, and libsysrepo fields with --json.

import (
	"fmt"
	"io"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/yangpub"
	"goodkind.io/mwan/daemon/version"
)

const sysrepoVersionUnavailable = "unavailable"

// VersionReport holds compiled build and linked libsysrepo version strings.
type VersionReport struct {
	Version    string `json:"version"`
	Build      string `json:"build"`
	Libsysrepo string `json:"libsysrepo"`
}

// WriteText writes the version summary line to w.
//
// Example:
//
//	Writing VersionReport{Version: "1.0.0", Build: "commit=abc", Libsysrepo: "7.0.0"}
//	emits "version=1.0.0 commit=abc libsysrepo=7.0.0\n".
func (report VersionReport) WriteText(output io.Writer) error {
	if _, err := fmt.Fprintf(
		output,
		"version=%s %s libsysrepo=%s\n",
		report.Version,
		report.Build,
		report.Libsysrepo,
	); err != nil {
		slog.Warn("version: write text output failed", "err", err)

		return fmt.Errorf("write version summary: %w", err)
	}

	return nil
}

// TableHeaders returns CSV and TSV column names for VersionReport.
//
// Example:
//
//	["version", "build", "libsysrepo"]
func (VersionReport) TableHeaders() []string {
	return []string{"version", "build", "libsysrepo"}
}

// TableRows returns one tabular row containing the compiled version fields.
//
// Example:
//
//	[["1.0.0", "commit=abc", "7.0.0"]]
func (report VersionReport) TableRows() [][]string {
	return [][]string{{report.Version, report.Build, report.Libsysrepo}}
}

func collectVersionReport() VersionReport {
	return VersionReport{
		Version:    version.BuildVersion(),
		Build:      version.BuildVersionString(),
		Libsysrepo: linkedSysrepoVersion(),
	}
}

func linkedSysrepoVersion() string {
	sysrepoVersion, err := yangpub.SysrepoVersion()
	if err != nil {
		return sysrepoVersionUnavailable
	}

	return sysrepoVersion
}
