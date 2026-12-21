package clock

// Timer scheduling and context deadlines use a controllable clock seam so
// callers run lease timers on wall time in production and on a fake clock in
// tests. Fake tracks active timers and wakes WaitForTimer whenever a caller
// schedules a new timer.
//
// Example:
//
//	2026-01-01T00:00:00Z + 30m -> timer fires at 2026-01-01T00:30:00Z

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// Timer delivers one timestamp on its channel when its scheduled time arrives.
type Timer struct {
	channel <-chan time.Time
	stop    func() bool
}

// NewWallTimer creates a wall-clock timer that fires after delay elapses.
//
// Production code calls NewWallTimer when the configured clock does not
// implement TimerClock, keeping standard library timers on wall time.
//
// Example:
//
//	10s -> timer fires at least 10 seconds after creation
func NewWallTimer(delay time.Duration) *Timer {
	timer := time.NewTimer(delay)

	return &Timer{
		channel: timer.C,
		stop:    timer.Stop,
	}
}

// C returns the channel that receives the timestamp when Timer fires.
//
// Callers select on this channel alongside context cancellation to wait for
// scheduled lease renewals or retries.
//
// Example:
//
//	30m -> receives 2026-01-01T00:30:00Z when the timer expires
func (t *Timer) C() <-chan time.Time {
	return t.channel
}

// Stop prevents Timer from firing if it has not already fired or stopped.
//
// Callers invoke Stop when exiting a wait loop early so inactive timers do not
// remain registered on Fake or leak runtime resources on Real.
//
// Example:
//
//	active 5s timer -> true
//	already fired   -> false
func (t *Timer) Stop() bool {
	return t.stop()
}

// TimerClock extends Clock with controllable timer creation.
type TimerClock interface {
	Clock
	NewTimer(delay time.Duration) *Timer
}

// Fake implements TimerClock with manual time progression and timer tracking.
type Fake struct {
	mu      sync.Mutex
	now     time.Time
	timers  []*fakeTimer
	changed chan struct{}
}

type fakeTimer struct {
	clock    *Fake
	deadline time.Time
	channel  chan time.Time
	stopped  bool
	fired    bool
}

// NewFake creates a Fake clock initialized to start.
//
// Tests start Fake at a known timestamp so lease deadlines and timer advances
// remain deterministic across slow runners.
//
// Example:
//
//	2026-01-01T00:00:00Z -> &Fake{now: 2026-01-01 00:00:00 +0000 UTC}
func NewFake(start time.Time) *Fake {
	return &Fake{
		mu:      sync.Mutex{},
		now:     start,
		timers:  nil,
		changed: make(chan struct{}),
	}
}

// Now returns the current time stored in Fake.
//
// Concurrent goroutines can read Now safely while another goroutine advances
// Fake with Set or Advance.
//
// Example:
//
//	2026-01-01T00:00:00Z
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.now
}

// NewTimer registers a timer that fires when Fake reaches now plus delay.
//
// A non-positive delay fires immediately on the returned channel without
// registering an active entry. A positive delay notifies WaitForTimer callers.
//
// Example:
//
//	30m at 2026-01-01T00:00:00Z -> fires at 2026-01-01T00:30:00Z
func (f *Fake) NewTimer(delay time.Duration) *Timer {
	f.mu.Lock()
	defer f.mu.Unlock()

	channel := make(chan time.Time, 1)
	if delay <= 0 {
		channel <- f.now

		return &Timer{
			channel: channel,
			stop:    func() bool { return false },
		}
	}

	entry := &fakeTimer{
		clock:    f,
		deadline: f.now.Add(delay),
		channel:  channel,
		stopped:  false,
		fired:    false,
	}
	f.timers = append(f.timers, entry)
	f.notifyLocked()

	return &Timer{
		channel: channel,
		stop:    entry.stop,
	}
}

// Set moves Fake to target and fires every active timer at or before target.
//
// Tests use Set with the deadline returned by WaitForTimer to jump straight to
// T1, T2, or lease expiry without waiting for real time.
//
// Example:
//
//	target 2026-01-01T00:30:00Z -> fires timers due at or before 2026-01-01T00:30:00Z
func (f *Fake) Set(target time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.now = target
	f.fireDueLocked()
}

// Advance moves Fake forward by delta and fires every active timer now due.
//
// Active timers with deadlines after the updated time remain registered until
// a later Set or Advance reaches them.
//
// Example:
//
//	delta 30m from 2026-01-01T00:00:00Z -> now becomes 2026-01-01T00:30:00Z
func (f *Fake) Advance(delta time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.now = f.now.Add(delta)
	f.fireDueLocked()
}

// WaitForTimer blocks until Fake has an active timer or ctx ends.
//
// On success, WaitForTimer returns the earliest scheduled timer deadline so a
// test can confirm the client parked before advancing Fake.
//
// Example:
//
//	active timer at 2026-01-01T00:30:00Z -> 2026-01-01T00:30:00Z
func (f *Fake) WaitForTimer(ctx context.Context) (time.Time, error) {
	return f.WaitForTimerAtLeast(ctx, time.Time{})
}

// WaitForTimerAtLeast blocks until the earliest active timer on Fake is at or
// after minDeadline, or until ctx ends.
//
// Callers use WaitForTimerAtLeast to skip short request deadlines and wait
// until the client parks on a longer lease timer such as T1 renewal.
//
// Example:
//
//	minDeadline 2026-01-01T00:15:00Z -> 2026-01-01T00:30:00Z
func (f *Fake) WaitForTimerAtLeast(
	ctx context.Context,
	minDeadline time.Time,
) (time.Time, error) {
	for {
		f.mu.Lock()
		if earliest, ok := f.earliestDeadlineLocked(); ok && !earliest.Before(minDeadline) {
			f.mu.Unlock()

			return earliest, nil
		}

		changed := f.changed
		f.mu.Unlock()

		select {
		case <-ctx.Done():
			slog.WarnContext(ctx, "clock: wait for fake timer interrupted", "err", ctx.Err())

			return time.Time{}, fmt.Errorf("wait for fake clock timer: %w", ctx.Err())
		case <-changed:
		}
	}
}

func (f *Fake) earliestDeadlineLocked() (time.Time, bool) {
	if len(f.timers) == 0 {
		return time.Time{}, false
	}

	earliest := f.timers[0].deadline
	for _, timer := range f.timers[1:] {
		if timer.deadline.Before(earliest) {
			earliest = timer.deadline
		}
	}

	return earliest, true
}

func (f *Fake) fireDueLocked() {
	remaining := f.timers[:0]
	for _, timer := range f.timers {
		if timer.deadline.After(f.now) {
			remaining = append(remaining, timer)

			continue
		}

		timer.fired = true
		timer.channel <- f.now
	}

	clear(f.timers[len(remaining):])
	f.timers = remaining
}

func (f *Fake) notifyLocked() {
	close(f.changed)
	f.changed = make(chan struct{})
}

func (f *Fake) stopTimer(target *fakeTimer) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	if target.stopped || target.fired {
		return false
	}

	target.stopped = true
	if index := slices.Index(f.timers, target); index >= 0 {
		f.timers = slices.Delete(f.timers, index, index+1)
		f.notifyLocked()
	}

	return true
}

func (t *fakeTimer) stop() bool {
	return t.clock.stopTimer(t)
}

type valueParent interface {
	context.Context
}

type deadlineContext struct {
	valueParent

	deadline time.Time
	done     chan struct{}
	mu       sync.Mutex
	err      error
}

func (c *deadlineContext) Deadline() (time.Time, bool) {
	return c.deadline, true
}

func (c *deadlineContext) Done() <-chan struct{} {
	return c.done
}

func (c *deadlineContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.err
}

func (c *deadlineContext) finish(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
		close(c.done)
	}

	c.mu.Unlock()
}

// WithDeadline returns a context that ends when parent cancels, when cancel
// runs, or when clk reaches deadline.
//
// When clk implements TimerClock, WithDeadline schedules a timer on clk and
// returns [context.DeadlineExceeded] if that timer fires before parent cancels.
//
// Example:
//
//	deadline +10s -> ctx.Err() == context.DeadlineExceeded after 10s
func WithDeadline(
	parent context.Context,
	clk Clock,
	deadline time.Time,
) (context.Context, context.CancelFunc) {
	timerClock, ok := clk.(TimerClock)
	if !ok {
		return context.WithDeadline(parent, deadline)
	}

	dctx := &deadlineContext{
		valueParent: parent,
		deadline:    deadline,
		done:        make(chan struct{}),
		mu:          sync.Mutex{},
		err:         nil,
	}

	if parentErr := parent.Err(); parentErr != nil {
		dctx.finish(parentErr)

		return dctx, func() {}
	}

	delay := max(deadline.Sub(timerClock.Now()), 0)
	if delay == 0 {
		dctx.finish(context.DeadlineExceeded)

		return dctx, func() {}
	}

	timer := timerClock.NewTimer(delay)
	cancelled := make(chan struct{})
	var stopOnce sync.Once

	cancel := func() {
		stopOnce.Do(func() {
			dctx.finish(context.Canceled)
			timer.Stop()
			close(cancelled)
		})
	}

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(
					parent,
					"clock: deadline watcher panicked",
					"err",
					fmt.Sprint(recovered),
				)
			}
		}()
		defer timer.Stop()

		select {
		case <-parent.Done():
			dctx.finish(parent.Err())
		case <-cancelled:
		case <-timer.C():
			dctx.finish(context.DeadlineExceeded)
		}
	}()

	return dctx, cancel
}
