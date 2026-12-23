package controller

import (
	"context"
	"errors"
	"testing"

	"goodkind.io/mwan/hwtest/internal/result"
	"goodkind.io/mwan/hwtest/internal/runner"
	"goodkind.io/mwan/hwtest/internal/transport"
)

type fakeAgent struct {
	host    string
	pingErr error
}

func (f fakeAgent) Host() string {
	return f.host
}

func (f fakeAgent) Ping(context.Context) error {
	return f.pingErr
}

func (fakeAgent) Run(context.Context, runner.CommandSpec) (runner.CommandResult, error) {
	return runner.CommandResult{}, nil
}

func (fakeAgent) Close() error {
	return nil
}

func TestControllerStopsOnRequiredFailureAndRunsCleanup(t *testing.T) {
	secondRan := false
	cleanedUp := false

	res, err := Run(
		context.Background(),
		result.RunIdentity{RunLabel: "test"},
		Dependencies{
			Peer: fakeAgent{host: "peer"},
			Card: fakeAgent{host: "card"},
			Cleanup: func(context.Context) error {
				cleanedUp = true

				return nil
			},
			Steps: []Step{
				{
					Name:     "translation",
					Required: true,
					Execute: func(context.Context, transport.AgentClient, transport.AgentClient) result.CheckResult {
						return result.CheckResult{
							Status: result.StatusFail,
							Detail: "wrong source IP",
						}
					},
				},
				{
					Name:     "throughput",
					Required: true,
					Execute: func(context.Context, transport.AgentClient, transport.AgentClient) result.CheckResult {
						secondRan = true

						return result.CheckResult{Status: result.StatusPass}
					},
				},
			},
		},
	)
	if err != nil {
		t.Fatalf("Run returned unexpected error: %v", err)
	}

	if secondRan {
		t.Fatal("second step ran after required first step failed")
	}

	if !cleanedUp {
		t.Fatal("cleanup did not run after failed step")
	}

	if !res.StoppedEarly || res.ExitCode() == 0 {
		t.Fatalf("unexpected run result: %+v", res)
	}
}

func TestControllerFailsOnPreflightPingError(t *testing.T) {
	cleanedUp := false
	res, err := Run(
		context.Background(),
		result.RunIdentity{RunLabel: "test"},
		Dependencies{
			Peer: fakeAgent{host: "peer", pingErr: errors.New("connection refused")},
			Card: fakeAgent{host: "card"},
			Cleanup: func(context.Context) error {
				cleanedUp = true

				return nil
			},
		},
	)
	if err == nil {
		t.Fatal("expected preflight error")
	}

	if !cleanedUp || res.ExitCode() == 0 {
		t.Fatalf(
			"expected cleanup and nonzero exit, got cleanedUp=%v exit=%d",
			cleanedUp,
			res.ExitCode(),
		)
	}
}
