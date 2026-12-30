package ovs

// Fast-failover watch-group scenario (MWAN-796) verifies that mwan-daemon
// installs OpenFlow 1.5 fast-failover groups with ordered watch-group buckets,
// that OVS autonomously fails dual-stack traffic from primary isp-a to backup
// isp-b when the watched primary group goes down while mwan-daemon is stopped,
// and that traffic fails back to primary isp-a when the watched group recovers.
//
// Example:
//
//	Running ovs-fast-failover-watch-group stops mwan-daemon, confirms 100%
//	of IPv4 and IPv6 flows use primary isp-a while group 1 is live, sets
//	en3f0pf0sf12 down to verify 100% failover to backup isp-b via group 3,
//	restores en3f0pf0sf12 to verify 100% failback to isp-a, and confirms
//	>= 90% OVS-DOCA hardware offload at MTU 1500 and MTU 1600.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ovs_fast_failover_watch_group_network.json
var ovsFastFailoverWatchGroupNetworkJSON []byte

const (
	ovsFastFailoverWatchGroupID = "ovs-fast-failover-watch-group"

	ffWatchGroup2Token   = "group_id=1836515330,type=ff"
	ffWatchGroup4Token   = "group_id=1836515332,type=ff"
	ffWatchPhasePrimary  = 0
	ffWatchPhaseFailover = 1
	ffWatchPhaseFailback = 2
)

var (
	errFFWatchGroupMismatch = errors.New(
		"OVS fast-failover groups missing expected watch_port or watch_group properties",
	)
	errFFWatchVariantBuild = errors.New(
		"failed to build invalid fast-failover watch-group config variant",
	)
	errFFWatchCheckAccepted = errors.New(
		"mwan-daemon check-network accepted invalid fast-failover watch-group config",
	)
)

// FastFailoverWatchGroup returns the
// ovs-fast-failover-watch-group P0 scenario
// definition (MWAN-796).
//
// Callstack: cli > tests > [ovs-fast-failover-watch-group]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp.go)
//   - defaultOffloadCheck (streams.go)
//   - newFastFailoverWatchGroupAction (fast_failover_watch_group.go)
//
// What it does:
//  1. Installs fast-failover sub-groups 1 and 3
//     watching en3f0pf0sf12 and en3f0pf0sf13,
//     and ordered fast-failover groups 2 (IPv4)
//     and 4 (IPv6) watching groups 1 and 3.
//  2. Stops mwan-daemon, confirms 100% primary
//     isp-a steering, sets en3f0pf0sf12 down to
//     verify 100% backup isp-b failover,
//     restores en3f0pf0sf12 to verify 100%
//     primary isp-a failback, and restarts
//     mwan-daemon.
//  3. Confirms check-network rejects invalid
//     fast-failover group variants and verifies
//     >= 90% hardware offload with zero BGP
//     route withdrawal at MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ovs-fast-failover-watch-group" and runs at
//	MTU 1500 and MTU 1600.
func FastFailoverWatchGroup() runner.Test {
	return runner.Test{
		ID: ovsFastFailoverWatchGroupID,
		Summary: "Verify fast-failover group failover and failback using " +
			"watch-group liveness while mwan-daemon is stopped",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ovsFastFailoverWatchGroupNetworkJSON,
			ConfigTOML:  ovsSelectWatchPortGroupConfigTOML,
		},
		Ports:        multiISPPorts(),
		BIRDConfig:   unidirUDPFreezeBIRDConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  nil,
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newFastFailoverWatchGroupAction(),
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func newFastFailoverWatchGroupAction() func(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	var pass uint16

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		srcOffset := pass * selectWatchPassSrcStride
		dstOffset := pass * selectWatchPassDstStride
		pass++

		return verifyFFWatchGroupPass(ctx, host, gatewayClient, srcOffset, dstOffset)
	}
}

func verifyFFWatchGroupPass(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	srcOffset uint16,
	dstOffset uint16,
) error {
	if err := checkFFWatchGroups(ctx, gatewayClient); err != nil {
		return err
	}

	if err := runWatchWhileStopped(
		ctx,
		gatewayClient,
		func(phaseCtx context.Context) error {
			return runFFWatchPhases(phaseCtx, host, gatewayClient, srcOffset, dstOffset)
		},
	); err != nil {
		return err
	}

	if err := checkInvalidFFWatchRejected(ctx, gatewayClient); err != nil {
		return err
	}

	slog.Info("verified fast-failover watch-group failover and failback end to end")

	return nil
}

func runFFWatchPhases(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	srcOffset uint16,
	dstOffset uint16,
) error {
	if err := runSelectWatchBatchPair(
		ctx,
		host,
		srcOffset,
		dstOffset,
		ffWatchPhasePrimary,
		ispANamespace,
		"primary-isp-a",
	); err != nil {
		return err
	}

	if err := gatewayClient.SetOVSPortState(
		ctx,
		ovsBridgeNameMWAN,
		selectWatchPortISPA,
		false,
	); err != nil {
		slog.Error("set primary watch port down failed", "port", selectWatchPortISPA, "err", err)

		return fmt.Errorf("set %s down: %w", selectWatchPortISPA, err)
	}

	if err := runSelectWatchBatchPair(
		ctx,
		host,
		srcOffset,
		dstOffset,
		ffWatchPhaseFailover,
		ispBNamespace,
		"failover-isp-b",
	); err != nil {
		return err
	}

	if err := gatewayClient.SetOVSPortState(
		ctx,
		ovsBridgeNameMWAN,
		selectWatchPortISPA,
		true,
	); err != nil {
		slog.Error("restore primary watch port up failed", "port", selectWatchPortISPA, "err", err)

		return fmt.Errorf("set %s up: %w", selectWatchPortISPA, err)
	}

	return runSelectWatchBatchPair(
		ctx,
		host,
		srcOffset,
		dstOffset,
		ffWatchPhaseFailback,
		ispANamespace,
		"failback-isp-a",
	)
}

func checkFFWatchGroups(ctx context.Context, gatewayClient runner.Gateway) error {
	raw, err := gatewayClient.DumpGroups(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error("dump OpenFlow groups on br-mwan failed", "err", err)

		return fmt.Errorf("dump OpenFlow groups on %s: %w", ovsBridgeNameMWAN, err)
	}

	return ValidateFastFailoverWatchGroups(raw)
}

// ValidateFastFailoverWatchGroups verifies that
// br-mwan installs fast-failover sub-groups 1
// and 3 watching ports 9 and 10 and ordered
// fast-failover groups 2 and 4 referencing
// watch_group 1 then watch_group 3.
//
// Callstack: cli > runner > tests > [ovs-fast-failover-watch-group]
//
// Called by:
//
//	checkFFWatchGroups (fast_failover_watch_group.go)
//
// Example:
//
//	A dump containing fast-failover groups 2 and
//	4 with watch_group:1836515329 on bucket 1 and
//	watch_group:1836515331 on bucket 2 returns
//	nil.
func ValidateFastFailoverWatchGroups(raw string) error {
	lines := strings.Split(raw, "\n")

	checks := []struct {
		name   string
		header string
		tokens []string
	}{
		{
			name:   "group 1",
			header: selectWatchGroup1Token,
			tokens: []string{selectWatchPort9Token},
		},
		{
			name:   "group 2",
			header: ffWatchGroup2Token,
			tokens: []string{
				selectMethodBucket1Token,
				selectMethodBucket2Token,
				selectWatchGroup1RefToken,
				selectWatchGroup3RefToken,
			},
		},
		{
			name:   "group 3",
			header: selectWatchGroup3Token,
			tokens: []string{selectWatchPort10Token},
		},
		{
			name:   "group 4",
			header: ffWatchGroup4Token,
			tokens: []string{
				selectMethodBucket1Token,
				selectMethodBucket2Token,
				selectWatchGroup1RefToken,
				selectWatchGroup3RefToken,
			},
		},
	}

	for _, check := range checks {
		line := findGroupLine(lines, check.header)
		if line == "" || !containsAllTokens(line, check.tokens) {
			slog.Error(
				"fast-failover watch group missing expected properties",
				"group",
				check.name,
				"line",
				line,
				"err",
				errFFWatchGroupMismatch,
			)

			return fmt.Errorf("%w: %s line=%q", errFFWatchGroupMismatch, check.name, line)
		}
	}

	return nil
}

func buildInvalidFFWatchVariants(base []byte) ([]invalidIndirectVariant, error) {
	const (
		watchGroup1Line = `"watch-group": 1,`
		selfWatchLine   = `"watch-group": 2,`
		weightWatchLine = "\"weight\": 1,\n                \"watch-group\": 1,"
	)

	text := string(base)
	if !strings.Contains(text, watchGroup1Line) {
		return nil, errFFWatchVariantBuild
	}

	missingWatch := strings.Replace(text, watchGroup1Line, "", 1)
	selfWatch := strings.Replace(text, watchGroup1Line, selfWatchLine, 1)
	weightOnFF := strings.Replace(text, watchGroup1Line, weightWatchLine, 1)

	return []invalidIndirectVariant{
		{name: "ff-missing-watch", payload: []byte(missingWatch)},
		{name: "ff-self-watch-group", payload: []byte(selfWatch)},
		{name: "ff-bucket-weight", payload: []byte(weightOnFF)},
	}, nil
}

func checkInvalidFFWatchRejected(
	ctx context.Context,
	gatewayClient runner.Gateway,
) error {
	variants, err := buildInvalidFFWatchVariants(ovsFastFailoverWatchGroupNetworkJSON)
	if err != nil {
		slog.Error("build invalid fast-failover watch variants failed", "err", err)

		return err
	}

	return verifyInvalidWatchVariantsRejected(
		ctx,
		gatewayClient,
		variants,
		errFFWatchCheckAccepted,
		"fast-failover watch-group",
	)
}
