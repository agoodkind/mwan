package config

import (
	"time"

	"goodkind.io/mwan/daemon/internal/notify"
)

// NotifyConfig builds the alert reminder cadence from Config during daemon
// startup and notifier initialization.
//
// A nil receiver returns a zero notify.Config; otherwise it delegates to
// NotifyCadence using [notify] settings with [daemon.alerts] as fallback.
//
// Example:
//
//	Input:  [notify] repeat_every="30m" in /etc/mwan/config.toml
//	Output: notify.Config with RepeatEvery set to 30m.
func (c *Config) NotifyConfig() notify.Config {
	if c == nil {
		return notify.Config{RepeatEvery: 0, PerKind: nil}
	}

	return NotifyCadence(c.Notify, c.Daemon.Alerts)
}

// NotifyCadence resolves alert reminder intervals for Config.NotifyConfig
// during daemon startup from [notify] and legacy [daemon.alerts] tables.
//
// RepeatEvery and PerKind fall back to fallback.RepeatEvery and
// fallback.PerModule only when the corresponding [notify] field is empty.
// Unparseable duration strings are skipped without triggering fallback, and
// a nil PerKind map is returned when no per-kind overrides exist.
//
// Example:
//
//	Input:  [notify] repeat_every="15m" and per_kind.bgp="5m"
//	Output: notify.Config with 15m default repeat and 5m BGP cadence.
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
