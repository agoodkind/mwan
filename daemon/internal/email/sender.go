// Package email sends gateway alert messages through the configured transport.
package email

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"goodkind.io/send-email/mailer"
)

// Sender sends alert email through the configured transport.
type Sender struct {
	cfg SenderConfig
}

// SenderConfig supplies mail transport settings and sender identity.
type SenderConfig struct {
	Mail           mailer.Config
	From, Caller   string
	AttemptTimeout time.Duration
}

var (
	errMissingTransport = errors.New(
		"configure SMTP2GO credentials or msmtprc_path for email delivery",
	)
	errNonPositiveTimeout = errors.New("email attempt timeout must be positive")
	errMissingRecipient   = errors.New("email recipient is required")
)

// NewSenderFromConfig constructs a validated email Sender when
// internal/notify builds an alert sink from the daemon configuration.
//
// It requires either Mail.SMTP2GOAPIKey or Mail.MsmtprcPath to be non-empty
// and AttemptTimeout to be greater than zero, returning a static error
// without opening network connections when validation fails.
//
// Example:
//
//	Input:  SMTP2GO API key configured with 15s attempt timeout
//	Output: validated Sender ready to dispatch alert emails.
func NewSenderFromConfig(cfg SenderConfig) (*Sender, error) {
	if cfg.Mail.SMTP2GOAPIKey == "" && cfg.Mail.MsmtprcPath == "" {
		return nil, errMissingTransport
	}

	if cfg.AttemptTimeout <= 0 {
		return nil, errNonPositiveTimeout
	}

	return &Sender{cfg: cfg}, nil
}

// Send delivers one plain-text alert message when notify.emailSink dispatches
// an alert or recovery event through the configured mail transport.
//
// It requires a configured transport and a non-empty recipient, applies
// SenderConfig.AttemptTimeout on top of ctx, and logs a warning before
// returning a wrapped error if mailer delivery fails.
//
// Example:
//
//	Input:  recipient ops@example.com, subject "WAN down", alert body
//	Output: plain-text alert email sent within AttemptTimeout or error.
func (s *Sender) Send(ctx context.Context, recipient, subject, body string) error {
	if s.cfg.Mail.SMTP2GOAPIKey == "" && s.cfg.Mail.MsmtprcPath == "" {
		return errMissingTransport
	}

	if recipient == "" {
		return errMissingRecipient
	}

	msg := mailer.Message{
		Report:      nil,
		Content:     nil,
		Preheader:   "",
		To:          recipient,
		Subject:     subject,
		Body:        body,
		From:        s.cfg.From,
		Name:        "",
		Caller:      s.cfg.Caller,
		Tables:      nil,
		HTML:        "",
		Inlines:     nil,
		Attachments: nil,
	}

	cfg := s.cfg.Mail
	cfg.BindInterface = ""
	if cfg.MsmtprcPath != "" {
		cfg.Transport = mailer.MethodSendmail
	}

	m := mailer.New(cfg)
	ctx, cancel := context.WithTimeout(ctx, s.cfg.AttemptTimeout)
	defer cancel()
	err := m.Send(ctx, msg)
	if err != nil {
		slog.WarnContext(ctx, "mwan.email.send_attempt_failed", slog.String("err", err.Error()))

		return fmt.Errorf("send email: %w", err)
	}

	return nil
}
