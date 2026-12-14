package ovs

// Conditional OpenFlow rules need a live health snapshot. This fixture checks
// that both Setup and module reconciliation reject a configuration when the
// caller cannot provide the health state needed to evaluate its condition.

import (
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/internal/ifmgr"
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

	module, err := newModule(Loader(func() (ovsconfig.Config, error) { return config, nil }))
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := module.Init(
		t.Context(),
		&ifmgr.Env{Log: logger, ReconcileInterval: time.Minute},
	); err != nil {
		t.Fatal(err)
	}

	if err := module.Reconcile(t.Context(), logger); !errors.Is(err, errHealthStore) {
		t.Fatalf("Reconcile error = %v, want missing health store", err)
	}
}
