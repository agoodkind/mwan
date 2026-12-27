package ovs

// BGP prefix withdrawal scenario (MWAN-773) verifies that mwan-daemon removes
// expanded OVS OpenFlow rules when a downstream router withdraws dynamic iBGP
// prefixes while keeping surviving prefixes forwarding with hardware offload.
//
// Example:
//
//	Running bgp-prefix-withdrawal announces 10.10.0.0/24, 10.10.2.0/24,
//	fd00:10:0:1::/64, and fd00:10:0:2::/64 over iBGP, withdraws 10.10.2.0/24
//	and fd00:10:0:2::/64 via birdc configure, verifies their OpenFlow rules
//	are removed from br-mwan, and confirms 10.10.0.2 and fd00:10:0:1::2
//	traffic continues with zero packet loss and >= 90% OVS-DOCA offload.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/bgp_prefix_withdrawal_bird.conf
var bgpPrefixWithdrawalBIRDConf []byte

const (
	bgpPrefixWithdrawalID = "bgp-prefix-withdrawal"
	ovsBridgeName         = "br-mwan"

	bgpFlowWaitTimeout  = 30 * time.Second
	bgpFlowPollInterval = time.Second
	bgpFlowMaxPolls     = 30

	portWithdrawProbeV4   = 46501
	portWithdrawISPV4     = 47501
	portWithdrawProbeV6   = 46502
	portWithdrawISPV6     = 47502
	portWithdrawProbeV6In = 46503
	portWithdrawISPV6In   = 47503
)

var errOpenFlowConditionTimeout = errors.New("OVS OpenFlow table did not reach expected state")

type bgpFlowTiming struct {
	pollInterval   time.Duration
	maxAttempts    int
	waitTimeout    time.Duration
	phase1Duration time.Duration
	after          func(ctx context.Context, dur time.Duration) error
}

func defaultBGPFlowTiming() bgpFlowTiming {
	return bgpFlowTiming{
		pollInterval:   bgpFlowPollInterval,
		maxAttempts:    bgpFlowMaxPolls,
		waitTimeout:    bgpFlowWaitTimeout,
		phase1Duration: multiISPPhaseDuration,
		after:          sleepWithContext,
	}
}

// BGPPrefixWithdrawal returns the
// bgp-prefix-withdrawal scenario definition
// (MWAN-773).
//
// Callstack: cli > tests > [bgp-prefix-withdrawal]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - bgpReturnRoutingPorts (return_routing.go)
//   - newBGPPrefixWithdrawalAction (prefix_withdrawal.go)
//
// What it does:
//  1. Announces surviving prefixes 10.10.0.0/24
//     and fd00:10:0:1::/64 alongside withdrawable
//     prefixes 10.10.2.0/24 and fd00:10:0:2::/64.
//  2. Verifies all four OpenFlow return rules are
//     installed on br-mwan, withdraws the second
//     pair via birdc configure, and polls br-mwan
//     until only the surviving rules remain.
//  3. Runs dual-stack UDP streams for 10.10.0.2
//     and fd00:10:0:1::2 and verifies zero loss,
//     >= 90% OVS-DOCA offload, and zero BGP
//     default route withdrawal at MTU 1500 and
//     1600.
//
// Example:
//
//	The returned Test has ID
//	"bgp-prefix-withdrawal" and verifies OVS flow
//	cleanup after live iBGP withdrawal.
func BGPPrefixWithdrawal() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id:          bgpPrefixWithdrawalID,
		summary:     "Withdraw dynamic iBGP prefixes and verify OVS removes withdrawn flows while keeping >= 90% offload",
		networkJSON: bgpReturnRoutingNetworkJSON,
		configTOML:  bgpReturnRoutingConfigTOML,
		birdConf:    bgpPrefixWithdrawalBIRDConf,
		ports:       bgpReturnRoutingPorts(),
		streams: dualStackSpec{
			namePrefix:    "surviving-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.10.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10:0:1::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portWithdrawProbeV4,
			portISPV4:     portWithdrawISPV4,
			portProbeV6:   portWithdrawProbeV6,
			portISPV6:     portWithdrawISPV6,
			portProbeV6In: portWithdrawProbeV6In,
			portISPV6In:   portWithdrawISPV6In,
		},
		action: newBGPPrefixWithdrawalAction(defaultBGPFlowTiming()),
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

func newBGPPrefixWithdrawalAction(
	timing bgpFlowTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	var invocation atomic.Uint64

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if invocation.Add(1) > 1 {
			if err := host.ReconfigureBIRD(
				ctx,
				probeNamespace,
				bgpPrefixWithdrawalBIRDConf,
			); err != nil {
				slog.Error("restore BIRD before next MTU pass failed", "err", err)

				return fmt.Errorf("restore BIRD before next MTU pass: %w", err)
			}
		}

		if err := waitOpenFlowCondition(
			ctx,
			gatewayClient,
			"withdrawable and surviving iBGP return flows installed",
			timing,
			hasAllWithdrawalPhase1Flows,
		); err != nil {
			return err
		}

		if err := host.ReconfigureBIRD(ctx, probeNamespace, bgpReturnRoutingBIRDConf); err != nil {
			slog.Error("withdraw dynamic iBGP prefixes failed", "err", err)

			return fmt.Errorf("withdraw dynamic iBGP prefixes: %w", err)
		}

		restoreNeeded := true
		defer func() {
			if restoreNeeded {
				_ = host.ReconfigureBIRD(
					context.WithoutCancel(ctx),
					probeNamespace,
					bgpPrefixWithdrawalBIRDConf,
				)
			}
		}()

		if err := waitOpenFlowCondition(
			ctx,
			gatewayClient,
			"withdrawn iBGP flows removed while surviving flows remain",
			timing,
			hasOnlySurvivingWithdrawalFlows,
		); err != nil {
			return err
		}

		restoreNeeded = false

		return nil
	}
}

func hasAllWithdrawalPhase1Flows(dump string) bool {
	return hasOpenFlowRule(dump, "table=23,", "nw_dst=10.10.0.0/24") &&
		hasOpenFlowRule(dump, "table=23,", "nw_dst=10.10.2.0/24") &&
		hasOpenFlowRule(dump, "table=24,", "ipv6_dst=fd00:10:0:1::/64") &&
		hasOpenFlowRule(dump, "table=24,", "ipv6_dst=fd00:10:0:2::/64")
}

func hasOnlySurvivingWithdrawalFlows(dump string) bool {
	return hasOpenFlowRule(dump, "table=23,", "nw_dst=10.10.0.0/24") &&
		!hasOpenFlowRule(dump, "table=23,", "nw_dst=10.10.2.0/24") &&
		hasOpenFlowRule(dump, "table=24,", "ipv6_dst=fd00:10:0:1::/64") &&
		!hasOpenFlowRule(dump, "table=24,", "ipv6_dst=fd00:10:0:2::/64")
}

func hasOpenFlowRule(dump string, requiredTokens ...string) bool {
	for line := range strings.SplitSeq(dump, "\n") {
		matched := true

		for _, token := range requiredTokens {
			if !strings.Contains(line, token) {
				matched = false

				break
			}
		}

		if matched {
			return true
		}
	}

	return false
}

func waitOpenFlowCondition(
	ctx context.Context,
	gatewayClient runner.Gateway,
	description string,
	timing bgpFlowTiming,
	predicate func(dump string) bool,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, timing.waitTimeout)
	defer cancel()

	var lastErr error

	for attempt := range timing.maxAttempts {
		dump, err := gatewayClient.DumpFlows(waitCtx, ovsBridgeName)
		if err == nil && predicate(dump) {
			return nil
		}

		if err != nil {
			lastErr = err
		}

		if attempt+1 == timing.maxAttempts {
			break
		}

		if err := timing.after(waitCtx, timing.pollInterval); err != nil {
			slog.Error(
				"wait for OpenFlow condition canceled",
				"bridge",
				ovsBridgeName,
				"condition",
				description,
				"err",
				err,
			)

			return fmt.Errorf("%w (%s): %w", errOpenFlowConditionTimeout, description, err)
		}
	}

	slog.Error(
		"OpenFlow condition did not converge",
		"bridge",
		ovsBridgeName,
		"condition",
		description,
		"last_err",
		lastErr,
		"err",
		errOpenFlowConditionTimeout,
	)

	if lastErr != nil {
		return fmt.Errorf("%w (%s): %w", errOpenFlowConditionTimeout, description, lastErr)
	}

	return fmt.Errorf("%w (%s)", errOpenFlowConditionTimeout, description)
}
