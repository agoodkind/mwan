//go:build linux

package runtime

// Monotonic clock timestamps for systemd Type=notify-reload notifications.
//
// systemd requires RELOADING=1 notifications to include MONOTONIC_USEC from
// CLOCK_MONOTONIC so systemd can correlate reload completion with the reload
// signal.
//
// Example:
//
//	During a SIGHUP reload, notifyDaemonReloading calls monotonicUsec() to
//	format "RELOADING=1\nMONOTONIC_USEC=<microseconds>".

import "golang.org/x/sys/unix"

const nanosecondsPerMicrosecond = 1_000

func monotonicUsec() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}

	return ts.Nano() / nanosecondsPerMicrosecond
}
