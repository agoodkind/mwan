package runner_test

// A gateway reload can interrupt a default route.
// For example, changing the port MTU can trigger
// a withdrawal before the first packet. Losing
// the route during connection cleanup must still
// fail the test.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestRunPreparesMTUBeforeRouteChecks(t *testing.T) {
	t.Parallel()
	synctest.Test(
		t,
		func(t *testing.T) {
			var events []string
			host := &actionTestHost{
				routeEvents:   make(chan runner.RouteEvent, 1),
				watchOrderLog: &events,
			}
			network := []byte(`{"mtu": 1600}`)
			sum := sha256.Sum256(network)
			gateway := &actionTestGateway{
				networkHash: hex.EncodeToString(sum[:]),
				bgpStatusVal: runner.BGPStatus{
					AllEstablished: true,
					Peers: []runner.BGPPeerStatus{
						{Address: "10.0.0.1", Established: true},
					},
				},
			}
			route := netip.MustParsePrefix("0.0.0.0/0")
			setupErr := errors.New("gateway rejected MTU 1500")
			testCase := runner.Test{
				ID:             "port-mtu",
				Gateway:        runner.GatewayConfig{NetworkJSON: network},
				MTUs:           []int{1500, 1600},
				RequiredRoutes: []netip.Prefix{route},
				WatchedRoute:   route,
				Action: func(context.Context, runner.Host, runner.Gateway) error {
					defer func() {
						host.routeEvents <- runner.RouteEvent{Removed: true}
					}()
					events = append(events, "action")

					return nil
				},
			}.WithMTUSetup(
				func(_ context.Context, _ runner.Gateway, _ runner.GatewayConfig, mtu int) error {
					if gateway.seq.Load() != 0 {
						t.Fatal("Card sampling started before gateway setup")
					}

					if mtu == 1500 {
						return setupErr
					}

					events = append(events, "setup")

					return nil
				},
			)

			results := runner.Run(
				t.Context(),
				testCase,
				runner.RunOptions{},
				host,
				gateway,
				slog.New(slog.DiscardHandler),
			)
			if len(results) != 2 || results[0].Status != runner.StatusNotMeasured ||
				results[0].Reason != setupErr.Error() {
				t.Fatalf("Expected setup failure at MTU 1500, got %+v", results)
			}

			if results[1].Status != runner.StatusFail || !results[1].RouteRemoved {
				t.Fatalf("Expected route loss at MTU 1600, got %+v", results[1])
			}

			want := []string{"setup", "wait-route:0.0.0.0/0", "watch-route", "action"}
			if !slices.Equal(events, want) {
				t.Fatalf("events = %v, want %v", events, want)
			}
		},
	)
}
