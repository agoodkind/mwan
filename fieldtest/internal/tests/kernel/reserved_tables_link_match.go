package kernel

// Reserved tables and link match scenario
// (MWAN-862) verifies steering-group/reserved-tables,
// link/match/driver, link/bridge-master, and static
// resolver entries on the Linux kernel dataplane.
//
// Example:
//
//	Running kernel-reserved-tables-and-link-match
//	checks reserved-table conflict rejection and
//	verifies forwarding with link match and DNS.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/reserved_tables_link_match_network.json
var reservedTablesLinkMatchNetworkJSON []byte

//go:embed configs/reserved_tables_conflict_network.json
var reservedTablesConflictNetworkJSON []byte

const (
	reservedTablesLinkMatchID       = "kernel-reserved-tables-and-link-match"
	reservedTablesLinkMatchBasePort = 6500
	portResTblProbeV4               = 53401
	portResTblISPV4                 = 54401
	portResTblProbeV6               = 53402
	portResTblISPV6                 = 54402
	portResTblProbeV6In             = 53403
	portResTblISPV6In               = 54403
)

var errReservedTableConflictAccepted = errors.New(
	"network.json with table-id colliding with reserved-tables was accepted",
)

// ReservedTablesAndLinkMatch returns the
// kernel-reserved-tables-and-link-match scenario
// definition (MWAN-862).
//
// Callstack: cli > tests > [kernel-reserved-tbl]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - singleISPPorts (shared.go)
//   - dualStackStreams (shared.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Installs a kernel config with reserved-tables
//     [150, 151], link/match/driver,
//     link/bridge-master, and static resolver DNS.
//  2. Submits a conflicting table-id 100 config to
//     CheckNetwork and verifies rejection.
//  3. Runs dual-stack streams and uncapped
//     throughput phases at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-reserved-tables-and-link-match and checks
//	reserved-tables enforcement and link matching.
func ReservedTablesAndLinkMatch() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          reservedTablesLinkMatchID,
		summary:     "Verify reserved-tables rejection, link/match/driver, link/bridge-master, and static resolver",
		networkJSON: reservedTablesLinkMatchNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       singleISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "reserved-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(ispAV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(ispAV6Target),
			portProbeV4:   portResTblProbeV4,
			portISPV4:     portResTblISPV4,
			portProbeV6:   portResTblProbeV6,
			portISPV6:     portResTblISPV6,
			portProbeV6In: portResTblProbeV6In,
			portISPV6In:   portResTblISPV6In,
		}),
		throughput: dualStackThroughput(
			ispNamespace,
			linkISPNIC,
			ispAV4Target,
			ispAV6Target,
			reservedTablesLinkMatchBasePort,
		),
		action:              reservedTablesConflictAction,
		actionBeforeTraffic: true,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}

func reservedTablesConflictAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if _, err := gatewayClient.CheckNetwork(ctx, reservedTablesLinkMatchNetworkJSON); err != nil {
		slog.Error("valid reserved-tables config check failed", "err", err)

		return fmt.Errorf("valid reserved-tables config check: %w", err)
	}

	if _, err := gatewayClient.CheckNetwork(ctx, reservedTablesConflictNetworkJSON); err == nil {
		slog.Error("reserved-tables conflict accepted", "err", errReservedTableConflictAccepted)

		return errReservedTableConflictAccepted
	}

	return nil
}
