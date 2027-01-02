package checks

// Release checks inspect persisted ownership journals for one WAN connection
// and return a structured ReleaseCheckReport.
//
// Example:
//
//	Running mwan-daemon --json check-release provider-1 mwan emits one JSON
//	document containing ok, connection_id, previous_owner, receipts, and error.

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strconv"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/networkjson"
	fsbackend "goodkind.io/mwan/daemon/internal/backends/fs"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	"goodkind.io/mwan/daemon/networkload"
)

// ReleaseCheckReport holds the structured result of check-release.
type ReleaseCheckReport struct {
	OK            bool                            `json:"ok"`
	ConnectionID  string                          `json:"connection_id"`
	PreviousOwner string                          `json:"previous_owner"`
	Receipts      *nlbackend.OwnedReleaseReceipts `json:"receipts,omitempty"`
	Error         string                          `json:"error,omitempty"`
}

// WriteText writes the ownership receipt summary and release verdict in plain
// text mode.
//
// Example:
//
//	When all ordinary ownership receipts are cleared, WriteText writes the
//	receipt JSON line followed by the ordinary ownership release confirmation.
func (report ReleaseCheckReport) WriteText(output io.Writer) error {
	if report.Receipts != nil {
		if err := json.NewEncoder(output).Encode(report.Receipts); err != nil {
			slog.Warn("check-release: encode receipts failed", "err", err)

			return fmt.Errorf("encode release receipts: %w", err)
		}
	}

	if report.Error != "" {
		if _, err := fmt.Fprintln(output, report.Error); err != nil {
			slog.Warn("check-release: write error line failed", "err", err)

			return fmt.Errorf("write release error: %w", err)
		}

		return nil
	}

	if _, err := fmt.Fprintf(
		output,
		"connection %s ordinary ownership receipts are released; "+
			"daemon configuration and client cessation require separate verification\n",
		report.ConnectionID,
	); err != nil {
		slog.Warn("check-release: write summary failed", "err", err)

		return fmt.Errorf("write release summary: %w", err)
	}

	return nil
}

// TableHeaders returns CSV and TSV column names for ReleaseCheckReport.
//
// Example:
//
//	["ok", "connection_id", "previous_owner", "error"]
func (ReleaseCheckReport) TableHeaders() []string {
	return []string{"ok", "connection_id", "previous_owner", "error"}
}

// TableRows returns one tabular summary row for ReleaseCheckReport.
//
// Example:
//
//	[["true", "provider-1", "mwan", ""]]
func (report ReleaseCheckReport) TableRows() [][]string {
	return [][]string{
		{
			strconv.FormatBool(report.OK),
			report.ConnectionID,
			report.PreviousOwner,
			report.Error,
		},
	}
}

func runCheckRelease(
	path string,
	connectionID connectionid.ID,
	previous interfaceintent.Owner,
) (ReleaseCheckReport, int) {
	report := ReleaseCheckReport{
		OK:            false,
		ConnectionID:  string(connectionID),
		PreviousOwner: string(previous),
		Receipts:      nil,
		Error:         "",
	}

	cfg, err := config.LoadPath(path)
	if err != nil {
		report.Error = fmt.Sprintf("release configuration rejected: %v", err)

		return report, exitCheckFailed
	}

	return checkConnectionRelease(report, cfg, connectionID)
}

func checkConnectionRelease(
	report ReleaseCheckReport,
	cfg *config.Config,
	connectionID connectionid.ID,
) (ReleaseCheckReport, int) {
	loaded, err := networkload.Load(networkjson.DefaultPath, networkjson.DefaultSchemaDir)
	if err != nil {
		report.Error = fmt.Sprintf("release verification failed: %v", err)

		return report, exitCheckFailed
	}

	selected := findReleaseConnection(loaded.Connections, connectionID)
	if selected == nil {
		report.Error = fmt.Sprintf(
			"release verification failed: connection %s is absent or rejected",
			connectionID,
		)

		return report, exitCheckFailed
	}

	if selected.Owner != interfaceintent.OwnerExternal {
		report.Error = fmt.Sprintf(
			"release verification failed: connection %s owner is %s, required external",
			connectionID,
			selected.Owner,
		)

		return report, exitCheckFailed
	}

	return inspectConnectionRelease(report, cfg, connectionID)
}

func findReleaseConnection(
	connections []interfaceintent.Connection,
	connectionID connectionid.ID,
) *interfaceintent.Connection {
	for index := range connections {
		connection := &connections[index]
		if connection.ID == connectionID {
			return connection
		}
	}

	return nil
}

func inspectConnectionRelease(
	report ReleaseCheckReport,
	cfg *config.Config,
	connectionID connectionid.ID,
) (ReleaseCheckReport, int) {
	modules := cfg.Daemon.Modules
	if modules.Links == nil || modules.Addresses == nil || modules.Autoconfiguration == nil {
		report.Error = "release verification failed: links, addresses, and autoconfiguration journal settings are required"

		return report, exitCheckFailed
	}

	receipts, err := nlbackend.InspectOwnedRelease(
		connectionID,
		modules.Links.StateFile,
		modules.Addresses.StateFile,
		modules.Autoconfiguration.StateFile,
		fsbackend.NewOS().ReadFile,
	)
	if err != nil {
		report.Error = fmt.Sprintf("release verification failed: %v", err)

		return report, exitCheckFailed
	}

	report.Receipts = &receipts
	if !receipts.Released() {
		report.Error = fmt.Sprintf(
			"release verification failed: connection %s has pending or previous-boot receipts",
			connectionID,
		)

		return report, exitCheckFailed
	}

	report.OK = true

	return report, exitCheckOK
}
