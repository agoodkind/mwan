package ovs

// Conditional OpenFlow rules need a live health snapshot. This fixture checks
// that both Setup and module reconciliation reject a configuration when the
// caller cannot provide the health state needed to evaluate its condition.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

func TestConditionRequiresRuntimeEvaluation(t *testing.T) {
	config := ovsconfig.Config{
		StatusPollMillis:   50,
		PortRetryMaxMillis: 300000,
		OpenFlow: &ovsconfig.OpenFlowConfig{
			ReconnectMaxMillis: 1000,
			Flows: []ovsconfig.Flow{
				{
					Condition: &ovsconfig.Condition{HealthyConnection: "wan-a"},
				},
			},
		},
	}
	if err := Setup(t.Context(), config, nil); !errors.Is(err, errHealthStore) {
		t.Fatalf("Setup error = %v, want missing health snapshot", err)
	}

	mod, err := newModule(Loader(func() (ovsconfig.Config, error) { return config, nil }))
	if err != nil {
		t.Fatal(err)
	}

	mod.listen = func(
		_ monitorTarget,
		ctx context.Context,
		_ func(*tableWatch),
		_ func(string),
	) error {
		<-ctx.Done()

		return ctx.Err()
	}

	requests := make(chan string, 8)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, nil, time.Minute)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = mod.Shutdown(context.Background(), logger) })

	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial Reconcile error = %v, want errApplyPending", err)
	}

	waitForRequestReason(t, requests, "OVS configuration failed", "missing health store apply")

	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errHealthStore) {
		t.Fatalf("Reconcile error = %v, want missing health store", err)
	}
}
