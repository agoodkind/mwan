// Package logging is the mwan-specific glue around goodkind.io/gklog.
// gklog provides the slog primitives (TeeHandler, TextHandler,
// rotating file writer, locked writer, email handler) and the
// handler-list factory. This package adds:
//
//   - re-exports of the bits mwan call sites use most so existing
//     imports of "goodkind.io/mwan/daemon/internal/logging" keep working.
//   - ContextHandler, the project-specific [slog.Handler] that pulls
//     trace attrs out of context (depends on internal/tracing).
//
// Email delivery is owned by goodkind.io/mwan/daemon/internal/notify; the
// slog email handler that used to live here is intentionally absent so
// alerts flow through one path with state-change semantics.
//
// New project code can also import goodkind.io/gklog directly; this
// package is intentionally a thin adapter, not a wrapper hierarchy.
package logging

import (
	"io"
	"log/slog"

	"goodkind.io/gklog"
)

// Config is the gklog Config re-exported so mwan call sites read
// naturally without dropping the gklog import on every line.
type Config = gklog.Config

// New builds the daemon logger during startup and wraps the gklog handler in
// ContextHandler so context trace attributes appear on every record.
//
// When cfg.BuildVersion is non-empty, New attaches a permanent "build"
// attribute to the returned logger. The returned [io.Closer] flushes and
// closes any file-backed rotating handlers; callers should defer closer.Close
// before exit so buffered log records are not lost.
//
// Example:
//
//	Input:  BuildVersion "1.0.0" with stdout JSON and file text handlers
//	Output: context-aware slog.Logger and io.Closer for daemon shutdown.
func New(cfg Config) (*slog.Logger, io.Closer) {
	logger, closer := gklog.New(cfg)
	wrapped := slog.New(NewContextHandler(logger.Handler()))
	if cfg.BuildVersion != "" {
		wrapped = wrapped.With("build", cfg.BuildVersion)
	}

	return wrapped, closer
}

// NewCommandLogger creates the text logger for the mwan command process.
//
// It writes records to the diagnostics stream and attaches the build version
// to each record.
//
// Example:
//
//	Input:  stderr diagnostics writer and build version during mwan-cli run
//	Output: text slog.Logger attaching build version to every CLI record.
func NewCommandLogger(diagnostics io.Writer, buildVersion string) (*slog.Logger, io.Closer) {
	return New(Config{
		BuildVersion: buildVersion,
		Handlers:     []slog.Handler{slog.NewTextHandler(diagnostics, nil)},
	})
}

// A zero gklog.RotationConfig sets lumberjack's MaxBackups and MaxAge to 0.
// lumberjack deletes rotated files only when either value exceeds 0.
// maxRotatedLogFiles limits retention to 20 rotated files.
const maxRotatedLogFiles = 20

// StdoutJSON builds a debug-level JSON handler writing to stdout for
// ContextHandler fallback logging and daemon startup defaults.
//
// It delegates to StdoutJSONLevel at [slog.LevelDebug] and performs no file
// I/O or rotation setup.
//
// Example:
//
//	Input:  daemon startup initializing stdout fallback logging
//	Output: debug-level JSON handler writing structured lines to stdout.
func StdoutJSON() slog.Handler { return StdoutJSONLevel(slog.LevelDebug) }

// StdoutJSONLevel builds a JSON handler writing to stdout at level for
// daemons whose stdout rsyslog copies into syslog.
//
// Setting level above [slog.LevelDebug] suppresses verbose debug records in
// syslog without changing the JSON format.
//
// Example:
//
//	Input:  minimum level INFO for systemd service stdout forwarded to rsyslog
//	Output: JSON handler omitting DEBUG records while keeping INFO and above.
func StdoutJSONLevel(level slog.Level) slog.Handler { return gklog.StdoutJSON(level) }

// FileText builds a rotating text-format [slog.Handler] writing to path
// during daemon logging initialization.
//
// Each line is prefixed with label and rotated with maxRotatedLogFiles (20)
// backup files through gklog.FileText.
//
// Example:
//
//	Input:  path "/var/log/mwan.log" and prefix "[mwan]"
//	Output: rotating text handler retaining up to 20 backup log files.
func FileText(path, label string) slog.Handler {
	return gklog.FileText(path, label, rotationConfig())
}

// FileJSON builds a rotating debug-level JSON [slog.Handler] writing to path
// during daemon logging initialization.
//
// Records are written at [slog.LevelDebug] and rotated with
// maxRotatedLogFiles (20) backup files through gklog.FileJSON.
//
// Example:
//
//	Input:  path "/var/log/mwan.jsonl" at daemon startup
//	Output: rotating debug-level JSON handler retaining 20 backup files.
func FileJSON(path string) slog.Handler {
	return gklog.FileJSON(path, slog.LevelDebug, rotationConfig())
}

func rotationConfig() gklog.RotationConfig {
	return gklog.RotationConfig{
		MaxSizeMB:  0,
		MaxBackups: maxRotatedLogFiles,
		MaxAgeDays: 0,
		Compress:   nil,
		LocalTime:  nil,
	}
}
