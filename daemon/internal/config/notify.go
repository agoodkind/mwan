package config

import (
	"time"

	"goodkind.io/mwan/daemon/internal/notify"
)

// NotifyConfig builds the notification cadence from [notify], falling back to
// [daemon.alerts] only when the matching [notify] field is empty. Invalid
// duration strings are ignored without triggering fallback.
func (c *Config) NotifyConfig() notify.Config {
	if c == nil {
		return notify.Config{RepeatEvery: 0, PerKind: nil}
	}

	return NotifyCadence(c.Notify, c.Daemon.Alerts)
}

// NotifyCadence parses repeat intervals from section and falls back to
// fallback only when the matching setting in section is empty. Unparseable
// durations are skipped rather than falling back.
func NotifyCadence(section NotifySection, fallback DaemonAlertsSection) notify.Config {
	var repeat time.Duration
	if section.RepeatEvery != "" {
		if duration, err := time.ParseDuration(section.RepeatEvery); err == nil {
			repeat = duration
		}
	} else if fallback.RepeatEvery != "" {
		if duration, err := time.ParseDuration(fallback.RepeatEvery); err == nil {
			repeat = duration
		}
	}

	source := section.PerKind
	if len(source) == 0 {
		source = fallback.PerModule
	}

	if len(source) == 0 {
		return notify.Config{RepeatEvery: repeat, PerKind: nil}
	}

	perKind := make(map[string]time.Duration, len(source))
	for kind, raw := range source {
		if raw == "" {
			continue
		}

		if duration, err := time.ParseDuration(raw); err == nil {
			perKind[kind] = duration
		}
	}

	return notify.Config{RepeatEvery: repeat, PerKind: perKind}
}
