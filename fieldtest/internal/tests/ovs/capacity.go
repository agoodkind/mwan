package ovs

// An offload boundary requires successful UDP
// replies on both sides. For example, if all
// connections forward but one stays in software,
// test the adjacent counts with fresh entries.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

var errCTUnstable = errors.New("cannot confirm a stable offload boundary")

func (test ctRun) load(ctx context.Context, pressure, control ctTraffic) error {
	for _, count := range []int{1, 2048, 2553, 2554, 2555, ipv6CTBaseline} {
		if err := test.verify(ctx, pressure, count); err != nil {
			slog.Error("IPv6 probe failed", "count", count, "err", err)

			return fmt.Errorf("IPv6 pressure at %d destinations: %w", count, err)
		}
	}

	if err := test.flush(control); err != nil {
		return err
	}

	matched, err := test.observePopulation(ctx, ipv6CTBaseline)
	if err != nil {
		return err
	}

	if matched != ipv6CTBaseline {
		return errCTObservation
	}

	low := ipv6CTBaseline

	for {
		high := low + low
		observed, err := test.capacityProbe(ctx, pressure, control, high)
		if err != nil {
			return err
		}

		if observed < high {
			return test.refine(ctx, pressure, control, low, high, observed)
		}

		low = high
	}
}

// A connection can still be awaiting hardware
// installation after its first reply. Repeat
// traffic before treating a partial count as
// evidence of software forwarding.
func (test ctRun) capacityProbe(
	ctx context.Context,
	pressure ctTraffic,
	control ctTraffic,
	count int,
) (int, error) {
	offloaded, err := test.sample(ctx, pressure, control, count)
	if err != nil {
		return 0, err
	}

	if offloaded < count {
		offloaded, err = test.sample(ctx, pressure, control, count)
		if err != nil {
			return 0, err
		}
	}

	return offloaded, nil
}

func (test ctRun) freshProbe(
	ctx context.Context,
	pressure ctTraffic,
	control ctTraffic,
	count int,
) (int, error) {
	if err := test.release(pressure); err != nil {
		return 0, err
	}

	return test.capacityProbe(ctx, pressure, control, count)
}

// Use the measured offload count as a first
// estimate. A partial dump alone cannot prove
// how many destinations all fit simultaneously.
func (test ctRun) refine(
	ctx context.Context,
	pressure ctTraffic,
	control ctTraffic,
	low int,
	high int,
	estimate int,
) error {
	const halves = 2

	prediction := estimate

	for high-low > 1 {
		candidate := low + (high-low)/halves
		if estimate > low && estimate < high {
			candidate = estimate
		}

		offloaded, err := test.freshProbe(ctx, pressure, control, candidate)
		if err != nil {
			return err
		}

		if offloaded < candidate {
			high = candidate
			estimate = 0

			continue
		}

		low = candidate
		if low == prediction && high-low > 1 {
			estimate = low + 1
		} else {
			estimate = 0
		}
	}

	return test.confirmBoundary(ctx, pressure, control, low)
}

func (test ctRun) confirmBoundary(
	ctx context.Context,
	pressure ctTraffic,
	control ctTraffic,
	low int,
) error {
	for _, count := range []int{low, low + 1} {
		offloaded, err := test.freshProbe(ctx, pressure, control, count)
		if err != nil {
			return err
		}

		if offloaded != low {
			slog.Error(
				"Offload boundary changed",
				"count",
				count,
				"offloaded",
				offloaded,
				"err",
				errCTUnstable,
			)

			return fmt.Errorf(
				"%w: %d of %d offloaded, expected %d",
				errCTUnstable,
				offloaded,
				count,
				low,
			)
		}
	}

	slog.Info(
		"Verified IPv6 UDP offload boundary for p1 to p0 and replies from p0 to p1",
		"mtu",
		test.mtu,
		"fully_offloaded",
		low,
		"first_partial",
		low+1,
		"ovs_vswitchd_pid",
		test.pid,
	)

	return nil
}

// A full connection dump can stall switch
// monitoring at high counts. Validate the
// aggregate on a small known population first.
// Remove the IPv4 probe before each count so
// only the requested IPv6 population remains.
func (test ctRun) observePopulation(ctx context.Context, count int) (int, error) {
	var totals runner.CTCounts

	for {
		if err := ctx.Err(); err != nil {
			slog.Error("Offload observation canceled", "err", err)

			return 0, fmt.Errorf("observe offload: %w", err)
		}

		var err error
		totals, err = test.session.Counts()
		if err != nil {
			slog.Error("Read offload totals failed", "err", err)

			return 0, fmt.Errorf("read offload totals: %w", err)
		}

		if totals.Pending != 0 {
			continue
		}

		if totals.Active != count || totals.Both > count {
			slog.Error(
				"Unexpected connection population",
				"expected",
				count,
				"active",
				totals.Active,
				"both",
				totals.Both,
				"err",
				errCTObservation,
			)

			return 0, fmt.Errorf(
				"%w: active=%d both=%d expected=%d",
				errCTObservation,
				totals.Active,
				totals.Both,
				count,
			)
		}

		break
	}

	slog.Info(
		"Measured IPv6 requests from p1 to p0 and replies from p0 to p1",
		"mtu",
		test.mtu,
		"active",
		totals.Active,
		"offloaded_both",
		totals.Both,
		"pending",
		totals.Pending,
		"ovs_vswitchd_pid",
		test.pid,
	)

	return totals.Both, test.checkProcess()
}

func (test ctRun) sample(
	ctx context.Context,
	pressure ctTraffic,
	control ctTraffic,
	count int,
) (int, error) {
	slog.Info("Starting IPv6 load", "mtu", test.mtu, "destinations", count)

	if err := test.sendProbes(ctx, pressure, count); err != nil {
		return 0, err
	}

	if err := test.sendProbes(ctx, control, 1); err != nil {
		return 0, err
	}

	if err := test.flush(control); err != nil {
		return 0, err
	}

	return test.observePopulation(ctx, count)
}
