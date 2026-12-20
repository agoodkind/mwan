package clock_test

// These tests verify Fake clock progression, timer cancellation, WaitForTimer
// notifications, and WithDeadline behavior under Real and Fake clocks.
//
//	fake := clock.NewFake(start)
//	ctx, cancel := clock.WithDeadline(parent, fake, start.Add(30*time.Minute))
//	fake.Advance(30 * time.Minute)

import (
	"context"
	"errors"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/internal/clock"
)

func TestFakeTimerAdvanceAndSet(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fake := clock.NewFake(start)

	first := fake.NewTimer(10 * time.Minute)
	second := fake.NewTimer(30 * time.Minute)
	stopped := fake.NewTimer(5 * time.Minute)

	if !stopped.Stop() {
		t.Fatal("Stop returned false for an active timer.")
	}

	if stopped.Stop() {
		t.Fatal("Stop returned true for a timer that was already stopped.")
	}

	earliest, err := fake.WaitForTimer(t.Context())
	if err != nil {
		t.Fatalf("WaitForTimer failed: %v", err)
	}

	if !earliest.Equal(start.Add(10 * time.Minute)) {
		t.Fatalf("WaitForTimer returned %s, want %s", earliest, start.Add(10*time.Minute))
	}

	fake.Advance(10 * time.Minute)

	select {
	case firedAt := <-first.C():
		if !firedAt.Equal(start.Add(10 * time.Minute)) {
			t.Fatalf("first timer fired at %s, want %s", firedAt, start.Add(10*time.Minute))
		}
	default:
		t.Fatal("first timer did not fire after Advance reached its deadline.")
	}

	select {
	case <-second.C():
		t.Fatal("second timer fired before its deadline.")
	default:
	}

	fake.Set(start.Add(30 * time.Minute))

	select {
	case firedAt := <-second.C():
		if !firedAt.Equal(start.Add(30 * time.Minute)) {
			t.Fatalf("second timer fired at %s, want %s", firedAt, start.Add(30*time.Minute))
		}
	default:
		t.Fatal("second timer did not fire after Set reached its deadline.")
	}
}

func TestFakeWaitForTimerBlocksUntilRegistered(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fake := clock.NewFake(start)

	resultCh := make(chan time.Time, 1)
	errCh := make(chan error, 1)

	go func() {
		deadline, err := fake.WaitForTimer(t.Context())
		if err != nil {
			errCh <- err

			return
		}

		resultCh <- deadline
	}()

	timer := fake.NewTimer(15 * time.Minute)
	defer timer.Stop()

	select {
	case err := <-errCh:
		t.Fatalf("WaitForTimer failed: %v", err)
	case deadline := <-resultCh:
		if !deadline.Equal(start.Add(15 * time.Minute)) {
			t.Fatalf("WaitForTimer returned %s, want %s", deadline, start.Add(15*time.Minute))
		}
	case <-time.After(time.Second):
		t.Fatal("WaitForTimer did not wake after NewTimer registered a timer.")
	}
}

func TestWithDeadlineFakeClock(t *testing.T) {
	start := time.Now().UTC()
	fake := clock.NewFake(start)
	fake.Advance(time.Hour)

	parent, cancelParent := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelParent()

	deadline := fake.Now().Add(10 * time.Second)
	ctx, cancel := clock.WithDeadline(parent, fake, deadline)
	defer cancel()

	select {
	case <-ctx.Done():
		t.Fatalf("WithDeadline ended early: %v", ctx.Err())
	default:
	}

	fake.Advance(10 * time.Second)

	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("WithDeadline did not end after Fake reached deadline.")
	}

	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("ctx.Err() = %v, want context.DeadlineExceeded", ctx.Err())
	}
}

func TestWithDeadlineCancelAndParentCancel(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fake := clock.NewFake(start)

	ctx, cancel := clock.WithDeadline(t.Context(), fake, start.Add(time.Minute))
	cancel()
	<-ctx.Done()

	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("ctx.Err() = %v, want context.Canceled", ctx.Err())
	}

	parent, cancelParent := context.WithCancel(t.Context())
	child, cancelChild := clock.WithDeadline(parent, fake, start.Add(time.Minute))
	defer cancelChild()

	cancelParent()

	select {
	case <-child.Done():
	case <-time.After(time.Second):
		t.Fatal("child context did not end after parent cancellation.")
	}

	if !errors.Is(child.Err(), context.Canceled) {
		t.Fatalf("child.Err() = %v, want context.Canceled", child.Err())
	}
}

func TestWallTimerAndRealWithDeadline(t *testing.T) {
	timer := clock.NewWallTimer(time.Millisecond)
	defer timer.Stop()

	select {
	case <-timer.C():
	case <-time.After(time.Second):
		t.Fatal("NewWallTimer did not fire.")
	}

	ctx, cancel := clock.WithDeadline(
		t.Context(),
		clock.Real{},
		time.Now().Add(time.Millisecond),
	)
	defer cancel()

	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("WithDeadline with Real did not expire on wall time.")
	}

	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("ctx.Err() = %v, want context.DeadlineExceeded", ctx.Err())
	}
}

func TestFakeWaitForTimerAtLeast(t *testing.T) {
	start := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	fake := clock.NewFake(start)
	shortTimer := fake.NewTimer(2 * time.Second)

	deadlineCh := make(chan time.Time, 1)
	errCh := make(chan error, 1)
	go func() {
		deadline, err := fake.WaitForTimerAtLeast(t.Context(), start.Add(15*time.Minute))
		if err != nil {
			errCh <- err

			return
		}

		deadlineCh <- deadline
	}()

	longTimer := fake.NewTimer(30 * time.Minute)
	defer longTimer.Stop()

	shortTimer.Stop()

	select {
	case err := <-errCh:
		t.Fatalf("WaitForTimerAtLeast failed: %v", err)
	case deadline := <-deadlineCh:
		want := start.Add(30 * time.Minute)
		if !deadline.Equal(want) {
			t.Fatalf("WaitForTimerAtLeast() = %v, want %v", deadline, want)
		}
	case <-time.After(time.Second):
		t.Fatal("WaitForTimerAtLeast did not wake after the short timer stopped.")
	}
}
