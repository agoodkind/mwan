package ovs

import (
	"context"
	"errors"
	"testing"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/forwarding"
)

func TestPreservedForwardingReportsSwitchState(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	wantErr := errors.New("ovsdb unreachable")

	t.Run(
		"nil store reports false without error",
		func(t *testing.T) {
			t.Parallel()

			dp := New(nil)
			got, err := dp.PreservedForwarding(ctx)
			if err != nil {
				t.Fatalf("PreservedForwarding error = %v", err)
			}

			if got != (forwarding.State{IPv4: false, IPv6: false}) {
				t.Fatalf("got %+v, want both false", got)
			}
		},
	)

	ovsConfig := func() *ovsconfig.Config {
		return &ovsconfig.Config{Bridge: "br0"}
	}

	t.Run(
		"preserved switch reports both families true",
		func(t *testing.T) {
			t.Parallel()

			dp := Dataplane{
				store:      nil,
				currentOVS: ovsConfig,
				readPreserved: func(context.Context, ovsconfig.Config) (bool, error) {
					return true, nil
				},
			}

			got, err := dp.PreservedForwarding(ctx)
			if err != nil {
				t.Fatalf("PreservedForwarding error = %v", err)
			}

			if got != (forwarding.State{IPv4: true, IPv6: true}) {
				t.Fatalf("got %+v, want both true", got)
			}
		},
	)

	t.Run(
		"clean switch reports both families false",
		func(t *testing.T) {
			t.Parallel()

			dp := Dataplane{
				store:      nil,
				currentOVS: ovsConfig,
				readPreserved: func(context.Context, ovsconfig.Config) (bool, error) {
					return false, nil
				},
			}

			got, err := dp.PreservedForwarding(ctx)
			if err != nil {
				t.Fatalf("PreservedForwarding error = %v", err)
			}

			if got != (forwarding.State{IPv4: false, IPv6: false}) {
				t.Fatalf("got %+v, want both false", got)
			}
		},
	)

	t.Run(
		"reader error returns false and wraps error",
		func(t *testing.T) {
			t.Parallel()

			dp := Dataplane{
				store:      nil,
				currentOVS: ovsConfig,
				readPreserved: func(context.Context, ovsconfig.Config) (bool, error) {
					return false, wantErr
				},
			}

			got, err := dp.PreservedForwarding(ctx)
			if !errors.Is(err, wantErr) {
				t.Fatalf("error = %v, want %v", err, wantErr)
			}

			if got != (forwarding.State{IPv4: false, IPv6: false}) {
				t.Fatalf("got %+v, want both false", got)
			}
		},
	)
}
