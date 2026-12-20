package checks

import (
	"fmt"
	"io"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/networkd"
	"goodkind.io/mwan/daemon/networkload"
)

func checkNetworkd(path string, schemaDir string, unitDir string, output io.Writer) int {
	loaded, err := networkload.Load(path, schemaDir)
	if err != nil {
		fmt.Fprintf(output, "network configuration rejected: %v\n", err)

		return exitCheckFailed
	}

	if len(loaded.Rejected) != 0 {
		for _, rejected := range loaded.Rejected {
			fmt.Fprintf(
				output,
				"provider entry rejected: interface %s: %v\n",
				rejected.Interface,
				rejected.Err,
			)
		}

		return exitCheckFailed
	}

	tables := make(map[connectionid.ID]int, len(loaded.WAN))
	for id, provider := range loaded.WAN {
		tables[connectionid.ID(id)] = provider.TableID
	}

	if err := networkd.VerifyDir(
		unitDir,
		loaded.Connections,
		tables,
		boot.NPTPreservation(loaded),
	); err != nil {
		fmt.Fprintf(output, "networkd unit verification failed: %v\n", err)

		return exitCheckFailed
	}

	fmt.Fprintf(output, "networkd units match configured intent: %s\n", unitDir)

	return exitCheckOK
}
