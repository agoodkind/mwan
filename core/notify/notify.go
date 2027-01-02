// Package notify tracks active alerts, writes log records, and forwards
// alert transitions to an optional Sink.
package notify

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Event records an alert for a keyed gateway resource.
type Event struct {
	Now     time.Time
	Level   slog.Level
	Kind    string
	Key     string
	Message string
	Fields  []slog.Attr
}

// Notifier tracks active alert state and sends configured notifications.
type Notifier interface {
	Notify(ctx context.Context, ev Event)
	Resolve(ctx context.Context, kind, key, msg string, fields ...slog.Attr)
	Active(kind, key string) bool
}

// Config controls reminder intervals for all alerts and specific alert kinds.
// A zero repeat interval disables reminders.
type Config struct {
	RepeatEvery time.Duration
	PerKind     map[string]time.Duration
}

// New builds an alert Manager during daemon startup from reminder cadence cfg,
// structured logger log, and optional delivery sink.
//
// When sink is nil, Manager records alert transitions and recoveries through
// log only. A nil log returns a wrapped error.
//
// Example:
//
//	Input:  repeat cadence 30m, active slog logger, and nil sink
//	Output: Manager that tracks active alerts and writes records to slog.
func New(cfg Config, log *slog.Logger, sink Sink) (*Manager, error) {
	manager, err := newManager(log, cfg, sink)
	if err != nil {
		if log != nil {
			log.Error("notify: construct manager failed", "err", err)
		}

		return nil, fmt.Errorf("notify new: %w", err)
	}

	return manager, nil
}

// FromConfig builds a Manager during daemon runtime startup and degrades
// cleanly to a disabled Manager when log is nil.
//
// When New returns an error with a non-nil log, FromConfig logs an error
// record and returns a no-op Manager so daemon startup still completes.
//
// Example:
//
//	Input:  Config with active slog logger and nil sink
//	Output: Manager that logs alerts locally without an external sink.
func FromConfig(cfg Config, log *slog.Logger, sink Sink) *Manager {
	if log == nil {
		return &Manager{
			cfg:   Config{RepeatEvery: 0, PerKind: nil},
			log:   nil,
			sink:  nil,
			mu:    sync.Mutex{},
			state: nil,
		}
	}

	manager, err := New(cfg, log, sink)
	if err != nil {
		log.Error("notify: construction failed, falling back to null notifier", "err", err)

		return &Manager{
			cfg:   Config{RepeatEvery: 0, PerKind: nil},
			log:   nil,
			sink:  nil,
			mu:    sync.Mutex{},
			state: nil,
		}
	}

	return manager
}
