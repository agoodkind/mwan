// Package notify tracks active alerts and sends log messages and email.
package notify

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"goodkind.io/gklog"
	"goodkind.io/mwan/daemon/internal/email"
	"goodkind.io/send-email/mailer"
)

// EmailConfig contains the recipient and mail transport settings for alerts.
type EmailConfig struct {
	SMTP2GOAPIKey string `toml:"smtp2go_api_key"`
	AlertEmail    string `toml:"alert_email"`
	From          string `toml:"from"`
	SubjectPrefix string `toml:"subject_prefix"`
	MinLevel      string `toml:"min_level"`
	Cooldown      string `toml:"cooldown"`
	MsmtprcPath   string `toml:"msmtprc_path"`
}

// Event records an alert or recovery for a keyed gateway resource.
type Event struct {
	Now        time.Time
	Level      slog.Level
	Kind       string
	Key        string
	Message    string
	Fields     []slog.Attr
	IsRecovery bool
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

const defaultEmailAttemptTimeout = 15 * time.Second

// New constructs an alert Manager during daemon startup from emailCfg,
// reminder cadence cfg, structured logger log, and serviceName.
//
// When emailCfg supplies a recipient and either SMTP2GOAPIKey or
// MsmtprcPath, New creates an email.Sender with defaultEmailAttemptTimeout
// and attaches an emailSink using serviceName as the caller footer. Without
// email settings, Manager logs alerts to log only; a nil log or invalid
// mail configuration returns a wrapped error.
//
// Example:
//
//	Input:  SMTP2GO key, AlertEmail ops@example.com, repeat cadence 30m
//	Output: Manager wired to slog and emailSink for mwan-daemon alerts.
func New(emailCfg EmailConfig, cfg Config, log *slog.Logger, serviceName string) (*Manager, error) {
	var sink Sink
	var sender *email.Sender
	if (emailCfg.SMTP2GOAPIKey != "" || emailCfg.MsmtprcPath != "") && emailCfg.AlertEmail != "" {
		var err error
		sender, err = email.NewSenderFromConfig(email.SenderConfig{
			Mail: mailer.Config{
				SMTP2GOAPIKey:     emailCfg.SMTP2GOAPIKey,
				SMTP2GOEndpoint:   "",
				MsmtprcPath:       emailCfg.MsmtprcPath,
				DefaultFromDomain: "",
				BindInterface:     "",
				Transport:         mailer.MethodAuto,
				Now:               nil,
			},
			From:           emailCfg.From,
			Caller:         serviceName,
			AttemptTimeout: defaultEmailAttemptTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("notify email: %w", err)
		}

		if mailSink := newEmailSink(
			sender,
			emailCfg.AlertEmail,
			emailCfg.SubjectPrefix,
			parseMinLevel(emailCfg.MinLevel),
		); mailSink != nil {
			sink = mailSink
		}
	}

	manager, err := newManager(log, cfg, sink)
	if err != nil {
		if log != nil {
			log.Error("notify: construct manager failed", "err", err, "service", serviceName)
		}

		return nil, fmt.Errorf("notify new: %w", err)
	}

	return manager, nil
}

// FromConfig builds a Manager during daemon runtime startup and degrades
// cleanly to a disabled Manager if log is nil or mail setup fails.
//
// When New returns an error with a non-nil log, FromConfig logs an error
// record and returns a no-op Manager so daemon startup still completes.
//
// Example:
//
//	Input:  empty EmailConfig with active slog logger for mwan-daemon
//	Output: Manager that logs alerts locally without sending email.
func FromConfig(
	emailCfg EmailConfig,
	cfg Config,
	log *slog.Logger,
	serviceName string,
) *Manager {
	if log == nil {
		return &Manager{
			cfg:   Config{RepeatEvery: 0, PerKind: nil},
			log:   nil,
			sink:  nil,
			clock: nil,
			mu:    sync.Mutex{},
			state: nil,
		}
	}

	manager, err := New(emailCfg, cfg, log, serviceName)
	if err != nil {
		log.Error("notify: construction failed, falling back to null notifier", "err", err)

		return &Manager{
			cfg:   Config{RepeatEvery: 0, PerKind: nil},
			log:   nil,
			sink:  nil,
			clock: nil,
			mu:    sync.Mutex{},
			state: nil,
		}
	}

	return manager
}

func parseMinLevel(s string) slog.Level { return gklog.ParseLevel(s) }
