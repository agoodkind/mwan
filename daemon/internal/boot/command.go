// Package boot implements early-boot link naming and systemd-networkd unit
// rendering from WANCONFIG.
package boot

import (
	"strings"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/daemon/internal/networkd"
	"goodkind.io/mwan/daemon/networkjson"
)

// NewCommand builds the link-setup subcommand
// that renders early-boot link and network files.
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
//     udev .link and networkd unit files.
//
// Example:
//
//	Early boot runs mwan-daemon link-setup so
//	20-enatt0.network exists before networkd.
func NewCommand() *cobra.Command {
	command := &cobra.Command{
		Use:     "link-setup",
		Short:   "Render early-boot udev .link and systemd-networkd files from WANCONFIG.",
		Example: "  mwan-daemon link-setup --network /etc/mwan/network.json --schema-dir /usr/local/share/wanconfig/yang",
		Args:    cobra.NoArgs,
	}
	command.Long = strings.Join(
		[]string{
			"Validate the WANCONFIG JSON document and write udev .link and systemd-networkd unit files.",
			"Reads WANCONFIG from " + networkjson.DefaultPath +
				" and validates it with the YANG models in " + networkjson.DefaultSchemaDir + ".",
			"Writes rendered unit files to " + networkd.DefaultUnitDir + ".",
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
		return Run(current.Context(), options)
	}

	return command
}
