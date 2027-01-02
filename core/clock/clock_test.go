package clock_test

import (
	"testing"
	"time"

	"goodkind.io/mwan/core/clock"
)

func TestFakeNowAdvanceAndSet(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)

	if got := clk.Now(); !got.Equal(start) {
		t.Fatalf("Now() = %v, want %v", got, start)
	}

	clk.Advance(5 * time.Second)
	if got := clk.Now(); !got.Equal(start.Add(5 * time.Second)) {
		t.Fatalf("Now() after Advance = %v, want %v", got, start.Add(5*time.Second))
	}

	target := start.Add(time.Hour)
	clk.Set(target)
	if got := clk.Now(); !got.Equal(target) {
		t.Fatalf("Now() after Set = %v, want %v", got, target)
	}
}

func TestFakeTimerFireStopAndReset(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)

	timer := clk.NewTimer(10 * time.Second)
	clk.Advance(9 * time.Second)
	select {
	case ts := <-timer.C():
		t.Fatalf("timer fired early at %v", ts)
	default:
	}

	clk.Advance(time.Second)
	select {
	case ts := <-timer.C():
		if !ts.Equal(start.Add(10 * time.Second)) {
			t.Fatalf("timer fired at %v, want %v", ts, start.Add(10*time.Second))
		}
	default:
		t.Fatal("timer did not fire at deadline")
	}

	if timer.Stop() {
		t.Fatal("Stop() returned true on already-fired timer")
	}

	if timer.Reset(5 * time.Second) {
		t.Fatal("Reset() returned true on inactive timer")
	}

	if !timer.Stop() {
		t.Fatal("Stop() returned false on active timer")
	}

	clk.Advance(10 * time.Second)
	select {
	case ts := <-timer.C():
		t.Fatalf("stopped timer fired at %v", ts)
	default:
	}
}

func TestFakeTickerFireResetAndStop(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)

	ticker := clk.NewTicker(2 * time.Second)
	clk.Advance(2 * time.Second)
	select {
	case ts := <-ticker.C():
		if !ts.Equal(start.Add(2 * time.Second)) {
			t.Fatalf("first tick = %v, want %v", ts, start.Add(2*time.Second))
		}
	default:
		t.Fatal("ticker did not fire on first interval")
	}

	ticker.Reset(5 * time.Second)
	clk.Advance(4 * time.Second)
	select {
	case ts := <-ticker.C():
		t.Fatalf("ticker fired early after Reset at %v", ts)
	default:
	}

	clk.Advance(time.Second)
	select {
	case ts := <-ticker.C():
		if !ts.Equal(start.Add(7 * time.Second)) {
			t.Fatalf("tick after Reset = %v, want %v", ts, start.Add(7*time.Second))
		}
	default:
		t.Fatal("ticker did not fire after Reset interval")
	}

	ticker.Stop()
	clk.Advance(20 * time.Second)
	select {
	case ts := <-ticker.C():
		t.Fatalf("stopped ticker fired at %v", ts)
	default:
	}
}

func TestRealClockImplementsClock(t *testing.T) {
	t.Parallel()

	var clk clock.Clock = clock.NewReal()
	if clk.Now().IsZero() {
		t.Fatal("Real.Now() returned zero time")
	}

	timer := clk.NewTimer(time.Hour)
	if !timer.Stop() {
		t.Fatal("Real timer Stop() returned false")
	}

	ticker := clk.NewTicker(time.Hour)
	ticker.Stop()
}
