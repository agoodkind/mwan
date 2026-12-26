//go:build !linux

package runtime

// Fallback monotonic timestamp stub for non-Linux builds where systemd
// Type=notify-reload does not run.
//
// Example:
//
//	On macOS builds, monotonicUsec() returns 0 so the runtime package compiles
//	without Linux CLOCK_MONOTONIC syscalls.

func monotonicUsec() int64 {
	return 0
}
