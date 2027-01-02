package netlink

import (
	"errors"
	"fmt"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestRetryNetlinkDumpRetriesTransientErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		failures []error
	}{
		{
			name:     "ErrDumpInterrupted",
			failures: []error{netlink.ErrDumpInterrupted, netlink.ErrDumpInterrupted},
		},
		{
			name:     "WrappedErrDumpInterrupted",
			failures: []error{fmt.Errorf("table changed: %w", netlink.ErrDumpInterrupted)},
		},
		{
			name:     "EINTR",
			failures: []error{unix.EINTR},
		},
		{
			name: "MixedTransientErrors",
			failures: []error{
				netlink.ErrDumpInterrupted,
				unix.EINTR,
				netlink.ErrDumpInterrupted,
			},
		},
	}

	for _, testCase := range cases {
		runCase := func(t *testing.T) {
			t.Parallel()

			attempts := 0
			dump := func() error {
				attempts++
				if attempts <= len(testCase.failures) {
					return testCase.failures[attempts-1]
				}

				return nil
			}

			if err := retryNetlinkDump(dump); err != nil {
				t.Fatalf("retryNetlinkDump returned unexpected error: %v", err)
			}

			wantAttempts := len(testCase.failures) + 1
			if attempts != wantAttempts {
				t.Fatalf("attempt count = %d, want %d", attempts, wantAttempts)
			}
		}

		t.Run(testCase.name, runCase)
	}
}

func TestRetryNetlinkDumpStopsAtAttemptBound(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
	}{
		{name: "BoundedErrDumpInterrupted", err: netlink.ErrDumpInterrupted},
		{name: "BoundedEINTR", err: unix.EINTR},
	}

	for _, testCase := range cases {
		runCase := func(t *testing.T) {
			t.Parallel()

			attempts := 0
			dump := func() error {
				attempts++

				return testCase.err
			}

			err := retryNetlinkDump(dump)
			if err == nil {
				t.Fatal("retryNetlinkDump returned nil error, want transient failure")
			}

			if !errors.Is(err, testCase.err) {
				t.Fatalf("error = %v, want errors.Is(_, %v)", err, testCase.err)
			}

			if attempts != netlinkDumpMaxAttempts {
				t.Fatalf("attempt count = %d, want %d", attempts, netlinkDumpMaxAttempts)
			}
		}

		t.Run(testCase.name, runCase)
	}
}

func TestRetryNetlinkDumpReturnsImmediatelyOnNonTransientError(t *testing.T) {
	t.Parallel()

	sentinelErr := errors.New("permission denied")
	cases := []struct {
		name string
		err  error
	}{
		{name: "ENOENT", err: unix.ENOENT},
		{name: "CustomError", err: sentinelErr},
	}

	for _, testCase := range cases {
		runCase := func(t *testing.T) {
			t.Parallel()

			attempts := 0
			dump := func() error {
				attempts++

				return testCase.err
			}

			err := retryNetlinkDump(dump)
			if err == nil {
				t.Fatal("retryNetlinkDump returned nil error, want non-transient failure")
			}

			if !errors.Is(err, testCase.err) {
				t.Fatalf("error = %v, want errors.Is(_, %v)", err, testCase.err)
			}

			if attempts != 1 {
				t.Fatalf("attempt count = %d, want 1", attempts)
			}
		}

		t.Run(testCase.name, runCase)
	}
}
