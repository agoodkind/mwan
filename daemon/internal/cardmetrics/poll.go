package cardmetrics

// OVS may still be working after a timeout. A
// collector that misses its deadline skips its
// next poll, so a slow switch cannot make every
// BGP sample start with an expired deadline.

import (
	"context"
	"errors"
	"os"
	"time"
)

// The service ticker schedules every collector.
// A separate retry timer could overlap a regular
// poll. Count skipped polls instead, doubling
// the delay after each consecutive timeout.
type collectorRetry struct {
	delay int
	skip  int
}

type switchPoll struct {
	snap     *Snapshot
	retries  map[string]collectorRetry
	outcomes map[string]string
}

type switchReading interface {
	*OVSDBSample | *OpenFlowSample | *OVSDatapathMetrics | *ConntrackMetrics | []PMDThreadMetric
}

func collect[T switchReading](
	ctx context.Context,
	poll switchPoll,
	name string,
	read func(context.Context) (T, error),
) T {
	var missing T

	if ctx.Err() != nil {
		return missing
	}

	retry := poll.retries[name]
	if retry.skip > 0 {
		retry.skip--
		poll.retries[name] = retry
		poll.snap.Warnings = append(poll.snap.Warnings, name+": backing off after timeout")

		return missing
	}

	timeout := time.Duration(poll.snap.IntervalMillis) * time.Millisecond
	attempt, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	result, err := read(attempt)
	if err == nil {
		delete(poll.retries, name)
		poll.outcomes[name] = ""

		return result
	}

	if ctx.Err() != nil {
		return missing
	}

	if errors.Is(attempt.Err(), context.DeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		const maxSkippedPolls = 8
		retry.delay = min(max(retry.delay+retry.delay, 1), maxSkippedPolls)
		retry.skip = retry.delay
		poll.retries[name] = retry
	} else {
		delete(poll.retries, name)
	}

	recordCollectorError(poll.snap, poll.outcomes, name, err)

	return missing
}
