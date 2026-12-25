package checks

import (
	"encoding/json"
	"fmt"
	"io"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func runCheckRelease(
	output io.Writer,
	path string,
	connectionID connectionid.ID,
) int {
	cfg, err := config.LoadPath(path)
	if err != nil {
		fmt.Fprintf(output, "release configuration rejected: %v\n", err)

		return exitCheckFailed
	}

	return checkConnectionRelease(output, cfg, connectionID)
}

func checkConnectionRelease(
	output io.Writer,
	cfg *config.Config,
	connectionID connectionid.ID,
) int {
	loaded, err := networkload.Load(networkjson.DefaultPath, networkjson.DefaultSchemaDir)
	if err != nil {
		fmt.Fprintf(output, "release verification failed: %v\n", err)

		return exitCheckFailed
	}

	selected := findReleaseConnection(loaded.Connections, connectionID)
	if selected == nil {
		fmt.Fprintf(
			output,
			"release verification failed: connection %s is absent or rejected\n",
			connectionID,
		)

		return exitCheckFailed
	}

	if selected.Owner != interfaceintent.OwnerExternal {
		fmt.Fprintf(
			output,
			"release verification failed: connection %s owner is %s, required external\n",
			connectionID,
			selected.Owner,
		)

		return exitCheckFailed
	}

	return inspectConnectionRelease(output, cfg, connectionID)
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
	output io.Writer,
	cfg *config.Config,
	connectionID connectionid.ID,
) int {
	modules := cfg.Daemon.Modules
	if modules.Links == nil || modules.Addresses == nil || modules.Autoconfiguration == nil {
		fmt.Fprintln(
			output,
			"release verification failed: links, addresses, and autoconfiguration journal settings are required",
		)

		return exitCheckFailed
	}

	receipts, err := netif.InspectOwnedRelease(
		connectionID,
		modules.Links.StateFile,
		modules.Addresses.StateFile,
		modules.Autoconfiguration.StateFile,
	)
	if err != nil {
		fmt.Fprintf(output, "release verification failed: %v\n", err)

		return exitCheckFailed
	}

	if err := json.NewEncoder(output).Encode(receipts); err != nil {
		return exitCheckFailed
	}

	if !receipts.Released() {
		fmt.Fprintf(
			output,
			"release verification failed: connection %s has pending or previous-boot receipts\n",
			connectionID,
		)

		return exitCheckFailed
	}

	fmt.Fprintf(
		output,
		"connection %s ordinary ownership receipts are released; "+
			"daemon configuration and client cessation require separate verification\n",
		connectionID,
	)

	return exitCheckOK
}
