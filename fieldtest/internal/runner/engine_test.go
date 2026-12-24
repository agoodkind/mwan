package runner_test

import (
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestEvaluate(t *testing.T) {
	t.Parallel()

	good := runner.StreamReport{Name: "ipv4-out", Sent: 100, Received: 100}
	with := func(change func(*runner.StreamReport)) []runner.StreamReport {
		bad := good
		change(&bad)

		// Place the passing stream first to verify that
		// Evaluate checks every stream in the slice.
		return []runner.StreamReport{good, bad}
	}

	tests := []struct {
		name         string
		reports      []runner.StreamReport
		routeRemoved bool
		samples      uint64
		want         runner.Status
	}{
		{"all arrived", []runner.StreamReport{good}, false, 2, runner.StatusPass},
		{
			"lost packets",
			with(func(r *runner.StreamReport) {
				r.Received = 95
				r.Lost = 5
			}),
			false,
			2,
			runner.StatusFail,
		},
		{
			"send errors",
			with(func(r *runner.StreamReport) { r.SendErrors = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"wrong source",
			with(func(r *runner.StreamReport) { r.WrongSrc = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"wrong destination",
			with(func(r *runner.StreamReport) { r.WrongDst = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"wrong ttl",
			with(func(r *runner.StreamReport) { r.WrongTTL = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"nat port changed",
			with(func(r *runner.StreamReport) { r.PortChanged = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{"route removed", []runner.StreamReport{good}, true, 2, runner.StatusFail},
		{"no streams", nil, false, 2, runner.StatusNotMeasured},
		{
			"one stream sent nothing",
			with(func(r *runner.StreamReport) {
				r.Sent = 0
				r.Received = 0
			}),
			false,
			2,
			runner.StatusNotMeasured,
		},
		{"no card metrics", []runner.StreamReport{good}, false, 0, runner.StatusNotMeasured},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got := runner.Evaluate(
					runner.Test{ID: "bf2-example"},
					1500,
					tc.reports,
					tc.routeRemoved,
					tc.samples,
					nil,
				)
				if got.Status != tc.want {
					t.Fatalf("status = %q (%s), want %q", got.Status, got.Reason, tc.want)
				}
			},
		)
	}
}
