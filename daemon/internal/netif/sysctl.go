package netif

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

// SysctlRunner reads and writes /proc/sys keys via direct file I/O. Used
// by slaac_health to toggle disable_ipv6 and by diagnostics modules to
// observe interface tunables. No /sbin/sysctl shellout.
//
// Capabilities required for write: CAP_SYS_ADMIN, or systemd
// ProtectKernelTunables=false / ReadWritePaths=/proc/sys/net/ipv6/conf
// in the unit. Read is always allowed.
type SysctlRunner interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string) error
	DryRun() bool
}

// ProcSysctlRunner is the production SysctlRunner. Set respects dryRun:
// when true, writes are logged at INFO and skipped, while reads always
// execute.
type ProcSysctlRunner struct {
	log    *slog.Logger
	dryRun bool
	clock  clock
}

// NewProcSysctlRunner constructs a ProcSysctlRunner that reads and writes
// Linux kernel tunables under /proc/sys during interface reconciliation.
//
// Passing a nil logger falls back to [slog.Default]. When dryRun is true,
// Set logs intended writes without modifying /proc/sys.
//
// Example:
//
//	Input:  daemon logger with dryRun=false on a Linux gateway
//	Output: ProcSysctlRunner bound to /proc/sys for live sysctl updates.
func NewProcSysctlRunner(log *slog.Logger, dryRun bool) *ProcSysctlRunner {
	if log == nil {
		log = slog.Default()
	}

	runner := &ProcSysctlRunner{
		log:    log.With("component", "sysctl"),
		dryRun: dryRun,
		clock:  realClock{},
	}
	runner.log.Debug("sysctl: constructed", "dry_run", dryRun)

	return runner
}

// Get reads the current kernel tunable value for dotted key from /proc/sys
// during interface policy reconciliation and health checks.
//
// Trailing newlines, tabs, and spaces are trimmed. Read errors log a warning
// and return a wrapped error naming the sysctl key.
//
// Example:
//
//	Input:  key "net.ipv6.conf.enatt0.accept_ra"
//	Output: trimmed value "2" read from /proc/sys/net/ipv6/conf/enatt0.
func (r *ProcSysctlRunner) Get(ctx context.Context, key string) (string, error) {
	path := keyToPath(key)
	startTime := r.clock.Now()
	data, err := os.ReadFile(path)
	dur := r.clock.Now().Sub(startTime)
	val := strings.TrimRight(string(data), "\n\t ")
	r.log.DebugContext(
		ctx,
		"sysctl: read",
		"key",
		key,
		"path",
		path,
		"value",
		val,
		"duration_ms",
		dur.Milliseconds(),
		"err",
		err,
	)
	if err != nil {
		r.log.WarnContext(ctx, "sysctl: read failed", "key", key, "path", path, "err", err)

		return "", fmt.Errorf("sysctl read %s: %w", key, err)
	}

	return val, nil
}

// Set writes value to the /proc/sys tunable identified by dotted key during
// kernel policy reconciliation.
//
// In dry-run mode Set logs the intended write and returns nil. Write errors
// log a warning and return a wrapped error, highlighting permission hints
// when [os.ErrPermission] occurs.
//
// Example:
//
//	Input:  key "net.ipv6.conf.enatt0.accept_ra" with value "2"
//	Output: "2" written to /proc/sys/net/ipv6/conf/enatt0/accept_ra.
func (r *ProcSysctlRunner) Set(ctx context.Context, key, value string) error {
	path := keyToPath(key)
	if r.dryRun {
		r.log.InfoContext(
			ctx,
			"sysctl: dry-run skipping write",
			"key",
			key,
			"path",
			path,
			"value",
			value,
		)

		return nil
	}

	startTime := r.clock.Now()
	err := os.WriteFile(path, []byte(value), 0o600)
	dur := r.clock.Now().Sub(startTime)
	r.log.DebugContext(
		ctx,
		"sysctl: write",
		"key",
		key,
		"path",
		path,
		"value",
		value,
		"duration_ms",
		dur.Milliseconds(),
		"err",
		err,
	)
	if err != nil {
		r.log.WarnContext(
			ctx,
			"sysctl: write failed",
			"key",
			key,
			"path",
			path,
			"value",
			value,
			"err",
			err,
		)
		// Surface EACCES specifically; it's the most common operator
		// misconfiguration and the diagnostic message helps unblock.
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf(
				"sysctl write %s: permission denied (need CAP_SYS_ADMIN or "+
					"ReadWritePaths=/proc/sys/net/ipv6/conf in systemd unit): %w",
				key,
				err,
			)
		}

		return fmt.Errorf("sysctl write %s: %w", key, err)
	}

	return nil
}

// DryRun reports whether ProcSysctlRunner skips kernel /proc/sys writes
// when the daemon or CLI runs in read-only inspection mode.
//
// When DryRun returns true, Set logs the intended key and value without
// writing to /proc/sys while Get continues reading live kernel values.
//
// Example:
//
//	Input:  dry-run reconciliation checking net.ipv6.conf.enatt0.accept_ra=2
//	Output: true returned so writes are logged without altering /proc/sys.
func (r *ProcSysctlRunner) DryRun() bool { return r.dryRun }

// keyToPath translates a sysctl dotted key into the corresponding /proc/sys
// path. "." becomes "/" except for components that contain a literal dot
// in the interface name (e.g. "enatt0.3242"). The kernel's
// /proc/sys hierarchy escapes those by reversing dot-vs-slash convention
// only at the interface name token. We follow the same convention as the
// `sysctl(8)` userspace tool: the FIRST occurrence of a dot in an
// interface name is preserved as a dot; subsequent dots remain. In
// practice the simpler rule is: if a key segment looks like a NIC name
// (contains a dot AND its surrounding context is "conf.<NAME>.<key>"),
// preserve dots in NAME.
//
// Implementation: pattern-match the well-known "conf.<NAME>.<leaf>" form;
// outside that form, treat all dots as path separators. This handles
// every key the daemon needs to write today.
func keyToPath(key string) string {
	const procSys = "/proc/sys/"

	// Special-case interface tunables: net.ipv{4,6}.conf.<NAME>.<leaf>.
	// The NAME may itself contain dots (e.g. "enatt0.3242").
	for _, prefix := range []string{"net.ipv4.conf.", "net.ipv6.conf."} {
		rest, ok := strings.CutPrefix(key, prefix)
		if ok {
			// rest is "<NAME>.<leaf>" where leaf is a single token without
			// dots in the kernel's tree. Split on the LAST dot.
			name, leaf, found := strings.CutLast(rest, ".")
			if !found {
				return procSys + strings.ReplaceAll(key, ".", "/")
			}

			head := strings.ReplaceAll(strings.TrimSuffix(prefix, "."), ".", "/")

			return procSys + head + "/" + name + "/" + leaf
		}
	}

	// Default: every dot becomes a slash.
	return procSys + strings.ReplaceAll(key, ".", "/")
}
