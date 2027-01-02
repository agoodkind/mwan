package kernel

// Two-gateway BGP backup failover scenario
// (MWAN-859) verifies primary (local-pref 200) to
// backup (local-pref 100) gateway failover and
// failback on the Linux kernel dataplane.
//
// Example:
//
//	Running kernel-two-gw-bgp-backup-failover
//	transitions BIRD from local-pref 200 to
//	local-pref 100 and restores local-pref 200.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/two_gw_primary_bird.conf
var twoGWPrimaryBIRDConf []byte

//go:embed configs/two_gw_backup_bird.conf
var twoGWBackupBIRDConf []byte

const (
	twoGWBGPBackupID       = "kernel-two-gw-bgp-backup-failover"
	twoGWBGPBackupBasePort = 6440
	portTwoGWBackupProbeV4 = 53101
	portTwoGWBackupISPV4   = 54101
	portTwoGWBackupProbeV6 = 53102
	portTwoGWBackupISPV6   = 54102
	portTwoGWBackupProbe6I = 53103
	portTwoGWBackupISP6I   = 54103
	portTwoGWFinalProbeV4  = 53111
	portTwoGWFinalISPV4    = 54111
	portTwoGWFinalProbeV6  = 53112
	portTwoGWFinalISPV6    = 54112
	portTwoGWFinalProbe6I  = 53113
	portTwoGWFinalISP6I    = 54113
)

// TwoGWBGPBackupFailover returns the
// kernel-two-gw-bgp-backup-failover scenario
// definition (MWAN-859).
//
// Callstack: cli > tests > [kernel-two-gw-bgp]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - multiISPPorts (shared.go)
//   - dualStackStreams (shared.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Starts BIRD with primary local-pref 200
//     routes and verifies dual-stack forwarding.
//  2. Switches BIRD to backup local-pref 100 while
//     failing isp-a, verifies traffic shifts to
//     isp-b, then restores primary local-pref 200.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-two-gw-bgp-backup-failover and checks
//	local-pref 200 to 100 failover and failback.
func TwoGWBGPBackupFailover() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          twoGWBGPBackupID,
		summary:     "Verify primary (local-pref 200) to backup (local-pref 100) gateway failover and failback",
		networkJSON: multiISPNetworkJSON,
		configTOML:  nil,
		birdConf:    twoGWPrimaryBIRDConf,
		ports:       multiISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "primary-restored-",
			sendNS:        probeNamespace,
			recvNS:        ispANamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(sharedV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(sharedV6Target),
			portProbeV4:   portTwoGWFinalProbeV4,
			portISPV4:     portTwoGWFinalISPV4,
			portProbeV6:   portTwoGWFinalProbeV6,
			portISPV6:     portTwoGWFinalISPV6,
			portProbeV6In: portTwoGWFinalProbe6I,
			portISPV6In:   portTwoGWFinalISP6I,
		}),
		throughput: dualStackThroughput(
			ispANamespace,
			linkISPA,
			sharedV4Target,
			sharedV6Target,
			twoGWBGPBackupBasePort,
		),
		action:              twoGWBGPBackupAction,
		actionBeforeTraffic: true,
		actionCleanup:       restoreTwoGWBGPBackupCleanup,
		watchAfterAction:    false,
	})
}

func twoGWBGPBackupAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := host.ReconfigureBIRD(ctx, probeNamespace, twoGWBackupBIRDConf); err != nil {
		slog.Error("reconfigure BIRD to backup local-pref 100 failed", "err", err)

		return fmt.Errorf("reconfigure BIRD to backup local-pref 100: %w", err)
	}

	if err := setISPAHealth(ctx, host, false); err != nil {
		return err
	}

	if err := waitProviderFamilyHealth(ctx, gatewayClient, false, false); err != nil {
		return err
	}

	if err := sleepWithContext(ctx, reconcileSettle); err != nil {
		return err
	}

	backupStreams := dualStackStreams(dualStackStreamSpec{
		namePrefix:    "backup-lp100-",
		sendNS:        probeNamespace,
		recvNS:        ispBNamespace,
		probeV4:       netip.MustParseAddr(probeV4Addr),
		translatedV4:  netip.MustParseAddr(ispBV4NATAddr),
		ispV4:         netip.MustParseAddr(sharedV4Target),
		innerV6:       netip.MustParseAddr(probeV6Addr),
		innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
		outerV6Prefix: netip.MustParseAddr(ispBV6Prefix48),
		ispV6:         netip.MustParseAddr(sharedV6Target),
		portProbeV4:   portTwoGWBackupProbeV4,
		portISPV4:     portTwoGWBackupISPV4,
		portProbeV6:   portTwoGWBackupProbeV6,
		portISPV6:     portTwoGWBackupISPV6,
		portProbeV6In: portTwoGWBackupProbe6I,
		portISPV6In:   portTwoGWBackupISP6I,
	})
	if err := verifyPhaseStreams(ctx, host, backupStreams); err != nil {
		slog.Error("backup local-pref 100 streams failed", "err", err)

		return fmt.Errorf("backup local-pref 100 streams: %w", err)
	}

	if err := setISPAHealth(ctx, host, true); err != nil {
		return err
	}

	if err := waitProviderFamilyHealth(ctx, gatewayClient, true, true); err != nil {
		return err
	}

	if err := host.ReconfigureBIRD(ctx, probeNamespace, twoGWPrimaryBIRDConf); err != nil {
		slog.Error("restore BIRD to primary local-pref 200 failed", "err", err)

		return fmt.Errorf("restore BIRD to primary local-pref 200: %w", err)
	}

	return sleepWithContext(ctx, reconcileSettle)
}

func restoreTwoGWBGPBackupCleanup(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	if err := setISPAHealth(ctx, host, true); err != nil {
		return err
	}

	if err := host.ReconfigureBIRD(ctx, probeNamespace, twoGWPrimaryBIRDConf); err != nil {
		slog.Error("cleanup restore BIRD primary config failed", "err", err)

		return fmt.Errorf("cleanup restore BIRD primary config: %w", err)
	}

	return nil
}
