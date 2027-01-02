// Package otlp adapts the OTLP/HTTP card metrics exporter to the
// cardmetrics.SnapshotPublisher outbound port.
//
// Example:
//
//	Input:  OTLPConfig{Endpoint: "http://127.0.0.1:4318", Insecure: true}
//	Output: SnapshotPublisher pushing each Snapshot over OTLP/HTTP
package otlp

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

// Adapter implements cardmetrics.SnapshotPublisher over OTLP/HTTP.
type Adapter struct {
	exporter *cardmetrics.OTLPExporter
}

// New initializes an OTLP/HTTP SnapshotPublisher adapter for cfg.
//
// Example:
//
//	Input:  OTLPConfig with endpoint "http://127.0.0.1:4318"
//	Output: ready *Adapter that pushes snapshots on Publish
func New(ctx context.Context, cfg cardmetrics.OTLPConfig) (*Adapter, error) {
	exporter, err := cardmetrics.NewOTLPExporter(ctx, cfg)
	if err != nil {
		slog.WarnContext(ctx, "otlp: create exporter failed", "endpoint", cfg.Endpoint, "err", err)

		return nil, fmt.Errorf("create OTLP publisher: %w", err)
	}

	return &Adapter{exporter: exporter}, nil
}

// Publish exports snap over OTLP/HTTP.
//
// Example:
//
//	Input:  Snapshot from bridge br-wan
//	Output: nil error when OTLP collector accepts the batch
func (a *Adapter) Publish(ctx context.Context, snap cardmetrics.Snapshot) error {
	if a == nil || a.exporter == nil {
		return nil
	}

	if err := a.exporter.Export(ctx, snap); err != nil {
		slog.WarnContext(ctx, "otlp: publish snapshot failed", "err", err)

		return fmt.Errorf("publish OTLP snapshot: %w", err)
	}

	return nil
}

// Shutdown flushes and closes the underlying OTLP exporter.
//
// Example:
//
//	Input:  5-second shutdown context on daemon stop
//	Output: nil error once OTLP resources are released
func (a *Adapter) Shutdown(ctx context.Context) error {
	if a == nil || a.exporter == nil {
		return nil
	}

	if err := a.exporter.Shutdown(ctx); err != nil {
		slog.WarnContext(ctx, "otlp: shutdown exporter failed", "err", err)

		return fmt.Errorf("shutdown OTLP publisher: %w", err)
	}

	return nil
}
