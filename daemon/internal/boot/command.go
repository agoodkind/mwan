// Package boot implements early-boot udev link naming from WANCONFIG.
package boot

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/core/networkjson"
	"goodkind.io/mwan/core/output"
	"goodkind.io/mwan/daemon/internal/linkboot"
)

// NewCommand builds the link-setup subcommand
// that renders early-boot udev .link files.
//
// Callstack: start > cli > [link-setup] > boot
//
// Called by:
//
//	newRootCommandWithManifest (command_tree.go)
//
// Calls:
//   - Run (setup.go, in RunE)
//
// What it does:
//  1. Binds --network and --schema-dir flags.
//  2. Runs early-boot YANG validation and writes
//     udev .link files.
//
// Example:
//
//	Early boot runs mwan-daemon link-setup so
//	10-mwan-*.link files exist before udev trigger.
func NewCommand(presenterFor func(*cobra.Command) (output.Presenter, error)) *cobra.Command {
	command := &cobra.Command{
		Use:     "link-setup",
		Short:   "Render early-boot udev .link files from WANCONFIG.",
		Example: "  mwan-daemon link-setup --network /etc/mwan/network.json --schema-dir /usr/local/share/wanconfig/yang",
		Args:    cobra.NoArgs,
	}
	command.Long = strings.Join(
		[]string{
			"Validate the WANCONFIG JSON document and write udev .link files.",
			"Reads WANCONFIG from " + networkjson.DefaultPath +
				" and validates it with the YANG models in " + networkjson.DefaultSchemaDir + ".",
			"Writes rendered .link files to " + linkboot.DefaultUnitDir + ".",
		},
		" ",
	)
	var options Options
	command.Flags().StringVar(
		&options.NetworkPath,
		"network",
		networkjson.DefaultPath,
		"Read the WANCONFIG document at this path.",
	)
	command.Flags().StringVar(
		&options.SchemaDir,
		"schema-dir",
		networkjson.DefaultSchemaDir,
		"Validate WANCONFIG with YANG models from this directory.",
	)
	command.RunE = func(current *cobra.Command, _ []string) error {
		presenter, err := presenterFor(current)
		if err != nil {
			slog.Warn("link-setup: resolve presenter failed", "err", err)

			return fmt.Errorf("link-setup presenter: %w", err)
		}

		report, runErr := Run(current.Context(), options)
		if presentErr := presenter.Present(report); presentErr != nil {
			slog.Warn("link-setup: present report failed", "err", presentErr)

			return fmt.Errorf("present link-setup report: %w", presentErr)
		}

		return runErr
	}

	return command
}
