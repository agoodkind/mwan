// Package controller coordinates preflight checks, remote agents, scenario
// execution, and cleanup across the peer host and the BlueField-2 card.
//
// Example:
//
//	Run executes preflight pings on both hosts, runs each step callback,
//	runs cleanup even after a failure, and returns a RunResult whose
//	ExitCode is nonzero on any failure or unmeasured required check.
package controller

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/hwtest/internal/result"
	"goodkind.io/mwan/hwtest/internal/transport"
)

const preflightCheckCount = 2

// Dependencies supplies the remote clients and hooks required by Run.
type Dependencies struct {
	Peer    transport.AgentClient
	Card    transport.AgentClient
	Cleanup func(ctx context.Context) error
	Steps   []Step
}

// Step describes one named scenario step executed by the controller.
type Step struct {
	Name     string
	Required bool
	Execute  func(ctx context.Context, peer transport.AgentClient, card transport.AgentClient) result.CheckResult
}

// Run executes preflight health checks, runs steps in order, always invokes
// cleanup when set, and aggregates outcomes into a RunResult.
//
// It stops executing remaining steps after a required step fails or returns
// StatusNotMeasured so downstream numbers are never collected on a broken
// path.
//
// Example:
//
//	If step "translation" returns StatusFail, Run sets StoppedEarly to
//	true, runs Cleanup, and returns ExitCode 1.
func Run(
	ctx context.Context,
	identity result.RunIdentity,
	deps Dependencies,
) (result.RunResult, error) {
	outcome := result.RunResult{
		Identity:         identity,
		Checks:           make([]result.CheckResult, 0, len(deps.Steps)+preflightCheckCount),
		CleanupSucceeded: true,
		StoppedEarly:     false,
	}

	if err := deps.Peer.Ping(ctx); err != nil {
		slog.Error("peer preflight ping failed", "host", deps.Peer.Host(), "err", err)
		outcome.StoppedEarly = true
		outcome.Checks = append(
			outcome.Checks,
			result.CheckResult{
				Name:     "preflight_peer_ping",
				Status:   result.StatusFail,
				Required: true,
				Detail:   err.Error(),
			},
		)
		runCleanup(ctx, deps.Cleanup, &outcome)

		return outcome, fmt.Errorf("peer preflight: %w", err)
	}

	if err := deps.Card.Ping(ctx); err != nil {
		slog.Error("card preflight ping failed", "host", deps.Card.Host(), "err", err)
		outcome.StoppedEarly = true
		outcome.Checks = append(
			outcome.Checks,
			result.CheckResult{
				Name:     "preflight_card_ping",
				Status:   result.StatusFail,
				Required: true,
				Detail:   err.Error(),
			},
		)
		runCleanup(ctx, deps.Cleanup, &outcome)

		return outcome, fmt.Errorf("card preflight: %w", err)
	}

	for _, step := range deps.Steps {
		check := step.Execute(ctx, deps.Peer, deps.Card)
		check.Name = step.Name
		check.Required = step.Required
		outcome.Checks = append(outcome.Checks, check)

		if step.Required && check.Status != result.StatusPass {
			slog.Warn(
				"required step did not pass; stopping run",
				"step",
				step.Name,
				"status",
				check.Status,
			)
			outcome.StoppedEarly = true

			break
		}
	}

	runCleanup(ctx, deps.Cleanup, &outcome)

	return outcome, nil
}

func runCleanup(
	ctx context.Context,
	cleanup func(ctx context.Context) error,
	outcome *result.RunResult,
) {
	if cleanup == nil {
		return
	}

	if err := cleanup(ctx); err != nil {
		slog.Error("cleanup failed", "err", err)
		outcome.CleanupSucceeded = false
		outcome.Checks = append(
			outcome.Checks,
			result.CheckResult{
				Name:     "cleanup",
				Status:   result.StatusFail,
				Required: true,
				Detail:   err.Error(),
			},
		)
	}
}
