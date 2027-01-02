// Package clock defines an injectable time source for
// domain logic and deterministic unit tests.
package clock

import (
	"sync"
	"time"
)

// Clock provides the current time, one-shot timers,
// and periodic tickers.
type Clock interface {
	Now() time.Time
	NewTimer(duration time.Duration) Timer
	NewTicker(duration time.Duration) Ticker
}

type timerImpl interface {
	C() <-chan time.Time
	Stop() bool
	Reset(duration time.Duration) bool
}

type tickerImpl interface {
	C() <-chan time.Time
	Stop()
	Reset(duration time.Duration)
}

// Timer delivers a single timestamp after its
// configured duration elapses.
type Timer struct {
	impl timerImpl
}

// C returns the channel on which the timer delivers
// its expiration timestamp.
//
// Callstack: runtime > [clock] > timer
//
// Called by:
//
//	Callers waiting for a scheduled timeout.
//
// What it does:
//  1. Returns the receive-only channel from the
//     underlying timer implementation.
//
// Example:
//
//	Input:  3-second timer after 3 seconds elapse
//	Output: channel receives the expiration time
func (t Timer) C() <-chan time.Time {
	return t.impl.C()
}

// Stop prevents the timer from firing and reports
// whether the timer was active.
//
// Callstack: runtime > [clock] > timer
//
// Called by:
//
//	Callers canceling an in-flight timeout.
//
// What it does:
//  1. Deactivates the underlying timer and reports
//     whether the timer had not yet fired.
//
// Example:
//
//	Input:  active 10-second timer stopped at 4s
//	Output: true
func (t Timer) Stop() bool {
	return t.impl.Stop()
}

// Reset changes the timer to expire after duration
// and reports whether the timer was active.
//
// Callstack: runtime > [clock] > timer
//
// Called by:
//
//	Callers rescheduling an existing timer.
//
// What it does:
//  1. Sets the timer deadline to Now() + duration
//     and marks the timer active.
//
// Example:
//
//	Input:  inactive timer reset to 5 seconds
//	Output: false, timer fires 5 seconds later
func (t Timer) Reset(duration time.Duration) bool {
	return t.impl.Reset(duration)
}

// Ticker delivers repeated timestamps at its
// configured interval.
type Ticker struct {
	impl tickerImpl
}

// C returns the channel on which the ticker delivers
// periodic timestamps.
//
// Callstack: runtime > [clock] > ticker
//
// Called by:
//
//	Periodic poll loops waiting for the next tick.
//
// What it does:
//  1. Returns the receive-only channel from the
//     underlying ticker implementation.
//
// Example:
//
//	Input:  1-second ticker after 1 second elapses
//	Output: channel receives the tick timestamp
func (t Ticker) C() <-chan time.Time {
	return t.impl.C()
}

// Stop disables future ticks on the ticker.
//
// Callstack: runtime > [clock] > ticker
//
// Called by:
//
//	Loop shutdown handlers cleaning up tickers.
//
// What it does:
//  1. Deactivates the underlying ticker without
//     closing its channel.
//
// Example:
//
//	Input:  active 1-second ticker on shutdown
//	Output: channel does not receive further ticks
func (t Ticker) Stop() {
	t.impl.Stop()
}

// Reset stops the ticker and sets its period to
// duration.
//
// Callstack: runtime > [clock] > ticker
//
// Called by:
//
//	Poll loops adjusting cadence after reload.
//
// What it does:
//  1. Sets the tick period to duration and
//     schedules the next tick at Now() + duration.
//
// Example:
//
//	Input:  2-second ticker reset to 5 seconds
//	Output: next tick fires 5 seconds later
func (t Ticker) Reset(duration time.Duration) {
	t.impl.Reset(duration)
}

// Real implements Clock using the Go standard library
// time package.
type Real struct{}

// NewReal returns a Clock backed by wall-clock time.
//
// Callstack: start > runtime > [clock] > loop
//
// Called by:
//
//	Daemon startup and production callers.
//
// What it does:
//  1. Returns a Real value that delegates to the Go
//     time package.
//
// Example:
//
//	Production services pass clock.NewReal() so
//	timers fire on wall-clock deadlines.
func NewReal() Real {
	return Real{}
}

// Now returns the current wall-clock time.
//
// Callstack: runtime > [clock] > time
//
// Called by:
//
//	Any subsystem reading the current timestamp.
//
// What it does:
//  1. Delegates directly to [time.Now].
//
// Example:
//
//	Calling Real.Now() records the observation
//	timestamp for a health check result.
func (Real) Now() time.Time {
	return time.Now()
}

// NewTimer creates a wall-clock Timer that fires
// after duration.
//
// Callstack: runtime > [clock] > time
//
// Called by:
//
//	Any subsystem scheduling a one-shot timeout.
//
// What it does:
//  1. Allocates a stdlib [time.Timer] wrapped in a
//     Timer value.
//
// Example:
//
//	A DHCP renewal loop schedules a T1 timer with
//	clock.NewTimer(t1Duration).
func (Real) NewTimer(duration time.Duration) Timer {
	return Timer{impl: realTimer{timer: time.NewTimer(duration)}}
}

// NewTicker creates a wall-clock Ticker that fires
// every duration.
//
// Callstack: runtime > [clock] > time
//
// Called by:
//
//	Any subsystem running a periodic poll loop.
//
// What it does:
//  1. Allocates a stdlib [time.Ticker] wrapped in a
//     Ticker value.
//
// Example:
//
//	A metrics collector polls counters every second
//	using clock.NewTicker(time.Second).
func (Real) NewTicker(duration time.Duration) Ticker {
	return Ticker{impl: realTicker{ticker: time.NewTicker(duration)}}
}

type realTimer struct {
	timer *time.Timer
}

func (t realTimer) C() <-chan time.Time {
	return t.timer.C
}

func (t realTimer) Stop() bool {
	return t.timer.Stop()
}

func (t realTimer) Reset(duration time.Duration) bool {
	return t.timer.Reset(duration)
}

type realTicker struct {
	ticker *time.Ticker
}

func (t realTicker) C() <-chan time.Time {
	return t.ticker.C
}

func (t realTicker) Stop() {
	t.ticker.Stop()
}

func (t realTicker) Reset(duration time.Duration) {
	t.ticker.Reset(duration)
}

// Fake implements Clock with manually controlled time
// so unit tests advance deadlines without sleeping.
type Fake struct {
	mu      sync.Mutex
	now     time.Time
	timers  []*fakeTimer
	tickers []*fakeTicker
}

// NewFake creates a Fake clock starting at start.
//
// Callstack: test > [clock] > fake
//
// Called by:
//
//	Unit tests requiring deterministic time control.
//
// What it does:
//  1. Initializes a Fake clock fixed at start with
//     empty timer and ticker lists.
//
// Example:
//
//	Input:  2026-06-01T12:00:00Z
//	Output: Fake clock reporting 2026-06-01T12:00:00Z
func NewFake(start time.Time) *Fake {
	return &Fake{
		mu:      sync.Mutex{},
		now:     start,
		timers:  nil,
		tickers: nil,
	}
}

// Now returns the fake clock's current timestamp.
//
// Callstack: test > [clock] > fake
//
// Called by:
//
//	Subsystems under test reading current time.
//
// What it does:
//  1. Returns the stored timestamp under lock.
//
// Example:
//
//	After Advance(5*time.Second), Now returns the
//	start time plus five seconds.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.now
}

// Advance moves the fake clock forward by d and fires
// every timer and ticker that reached its deadline.
//
// Callstack: test > [clock] > fake
//
// Called by:
//
//	Unit tests simulating elapsed time.
//
// Calls:
//   - fireDueLocked (clock.go)
//
// What it does:
//  1. Adds d to the fake clock's current time.
//  2. Delivers timestamps to every active timer and
//     ticker with a deadline at or before the new
//     time.
//
// Example:
//
//	Calling clk.Advance(10 * time.Second) fires a
//	5-second timer immediately without sleeping.
func (f *Fake) Advance(duration time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.now = f.now.Add(duration)
	f.fireDueLocked()
}

// Set moves the fake clock to t and fires every timer
// and ticker with a deadline at or before t.
//
// Callstack: test > [clock] > fake
//
// Called by:
//
//	Unit tests jumping to a specific timestamp.
//
// Calls:
//   - fireDueLocked (clock.go)
//
// What it does:
//  1. Sets the stored timestamp to t.
//  2. Fires every active timer or ticker due at or
//     before t.
//
// Example:
//
//	Calling clk.Set(expiry) triggers lease expiry
//	handlers at an exact wall-clock instant.
func (f *Fake) Set(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.now = t
	f.fireDueLocked()
}

// NewTimer creates a Fake-backed Timer scheduled to
// fire at Now() + duration.
//
// Callstack: test > [clock] > fake
//
// Called by:
//
//	Subsystems under test scheduling a timeout.
//
// Calls:
//   - fireDueLocked (clock.go)
//
// What it does:
//  1. Registers a buffered one-slot timer channel
//     scheduled for f.now + duration.
//  2. Fires immediately when duration <= 0.
//
// Example:
//
//	timer := clk.NewTimer(3 * time.Second) fires
//	when clk.Advance(3 * time.Second) runs.
func (f *Fake) NewTimer(duration time.Duration) Timer {
	f.mu.Lock()
	defer f.mu.Unlock()

	timer := &fakeTimer{
		clock:    f,
		ch:       make(chan time.Time, 1),
		deadline: f.now.Add(duration),
		active:   true,
	}
	f.timers = append(f.timers, timer)
	f.fireDueLocked()

	return Timer{impl: timer}
}

// NewTicker creates a Fake-backed Ticker that fires
// every duration starting at Now() + duration.
//
// Callstack: test > [clock] > fake
//
// Called by:
//
//	Subsystems under test scheduling periodic work.
//
// What it does:
//  1. Clamps non-positive intervals to one
//     nanosecond.
//  2. Registers a buffered one-slot ticker channel
//     scheduled for f.now + duration.
//
// Example:
//
//	ticker := clk.NewTicker(time.Second) delivers
//	a tick when clk.Advance(time.Second) runs.
func (f *Fake) NewTicker(duration time.Duration) Ticker {
	if duration <= 0 {
		duration = time.Nanosecond
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	ticker := &fakeTicker{
		clock:    f,
		ch:       make(chan time.Time, 1),
		period:   duration,
		nextFire: f.now.Add(duration),
		active:   true,
	}
	f.tickers = append(f.tickers, ticker)

	return Ticker{impl: ticker}
}

func (f *Fake) fireDueLocked() {
	for _, timer := range f.timers {
		if !timer.active || timer.deadline.After(f.now) {
			continue
		}

		timer.active = false
		select {
		case timer.ch <- f.now:
		default:
		}
	}

	for _, ticker := range f.tickers {
		if !ticker.active || ticker.nextFire.After(f.now) {
			continue
		}

		firedAt := ticker.nextFire
		for !ticker.nextFire.After(f.now) {
			firedAt = ticker.nextFire
			ticker.nextFire = ticker.nextFire.Add(ticker.period)
		}

		select {
		case ticker.ch <- firedAt:
		default:
		}
	}
}

type fakeTimer struct {
	clock    *Fake
	ch       chan time.Time
	deadline time.Time
	active   bool
}

func (t *fakeTimer) C() <-chan time.Time {
	return t.ch
}

func (t *fakeTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()

	wasActive := t.active
	t.active = false

	return wasActive
}

func (t *fakeTimer) Reset(duration time.Duration) bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()

	wasActive := t.active
	t.deadline = t.clock.now.Add(duration)
	t.active = true
	t.clock.fireDueLocked()

	return wasActive
}

type fakeTicker struct {
	clock    *Fake
	ch       chan time.Time
	period   time.Duration
	nextFire time.Time
	active   bool
}

func (t *fakeTicker) C() <-chan time.Time {
	return t.ch
}

func (t *fakeTicker) Stop() {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()

	t.active = false
}

func (t *fakeTicker) Reset(duration time.Duration) {
	if duration <= 0 {
		duration = time.Nanosecond
	}

	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()

	t.period = duration
	t.nextFire = t.clock.now.Add(duration)
	t.active = true
}
