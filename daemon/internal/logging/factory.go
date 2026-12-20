// Package logging is the mwan-specific glue around goodkind.io/gklog.
// gklog provides the slog primitives (TeeHandler, TextHandler,
// rotating file writer, locked writer, email handler) and the
// handler-list factory. This package adds:
//
//   - re-exports of the bits mwan call sites use most so existing
//     imports of "goodkind.io/mwan/gateway/internal/logging" keep working.
//   - ContextHandler, the project-specific [slog.Handler] that pulls
//     trace attrs out of context (depends on internal/tracing).
//
// Email delivery is owned by goodkind.io/mwan/gateway/internal/notify; the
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

// New constructs a logger via gklog and wraps the result in mwan's
// ContextHandler so trace attrs from the request/operation context
// flow into every record. Returns the logger plus a Closer that
// releases any file-backed handlers; daemons should
// `defer closer.Close()` at the end of their lifetime to flush rotation
// state cleanly. Long-running daemons that exit only on SIGTERM can
// safely discard the closer (the OS reclaims open file handles on
// exit) but doing so leaks any in-flight rotation buffers.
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
//	logger, closer := logging.NewCommandLogger(
//		os.Stderr, version.BuildVersionString(),
//	)
//	defer closer.Close()
//	logger.Info("started")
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

// StdoutJSON returns a JSON-to-stdout handler at LevelDebug. Re-exports
// gklog.StdoutJSON for short imports.
func StdoutJSON() slog.Handler { return StdoutJSONLevel(slog.LevelDebug) }

// StdoutJSONLevel exists because some daemons need DEBUG off in syslog by default.
// rsyslog copies those daemons' standard output into syslog.
func StdoutJSONLevel(level slog.Level) slog.Handler { return gklog.StdoutJSON(level) }

// FileText uses gklog.FileText to return a [slog.Handler] that writes text
// records to the file at path with label.
func FileText(path, label string) slog.Handler {
	return gklog.FileText(path, label, rotationConfig())
}

// FileJSON uses gklog.FileJSON to return a [slog.Handler] that writes JSON
// records at [slog.LevelDebug] to the file at path.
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
