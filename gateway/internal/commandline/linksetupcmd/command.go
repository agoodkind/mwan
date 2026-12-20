// Package linksetupcmd builds the one-shot early-boot link setup command.
//
// During boot, systemd runs mwan link-setup before udev triggers device rules
// and before systemd-networkd starts. The command validates the WANCONFIG JSON
// document and writes udev .link, .netdev, and .network files into
// /etc/systemd/network so udev names physical links on first boot.
//
// Example:
//
//	mwan link-setup --network /etc/mwan/network.json
package linksetupcmd

import (
	"context"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/gateway/internal/commandline/commandopts"
	"goodkind.io/mwan/gateway/internal/commandline/commandui"
	"goodkind.io/mwan/gateway/internal/networkd"
	"goodkind.io/mwan/gateway/networkjson"
)

// New creates the link-setup command.
//
// The command parses the WANCONFIG document path and YANG schema directory,
// then calls run to render networkd and udev unit files.
//
// Example:
//
//	root.AddCommand(linksetupcmd.New(runLinkSetup))
func New(run func(context.Context, commandopts.LinkSetup, io.Writer) error) *cobra.Command {
	command := commandui.Leaf(
		"link-setup",
		"Render early-boot udev .link and systemd-networkd files from WANCONFIG.",
		"  mwan link-setup --network /etc/mwan/network.json --schema-dir /usr/local/share/wanconfig/yang",
		cobra.NoArgs,
	)
	command.Long = strings.Join(
		[]string{
			"Validate the WANCONFIG JSON document and write udev .link and systemd-networkd unit files.",
			"Reads WANCONFIG from " + networkjson.DefaultPath +
				" and validates it with the YANG models in " + networkjson.DefaultSchemaDir + ".",
			"Writes rendered unit files to " + networkd.DefaultUnitDir + ".",
		},
		" ",
	)
	var options commandopts.LinkSetup
	commandui.NetworkFlags(command, &options.NetworkPath, &options.SchemaDir)
	command.RunE = func(current *cobra.Command, _ []string) error {
		return run(current.Context(), options, current.OutOrStdout())
	}

	return command
}
