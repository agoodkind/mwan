// Package docatelemetry scrapes OVS-DOCA's built-in doca-telemetry HTTP
// Prometheus exporter so switch scrapes stay decoupled from the ovs-vswitchd
// Unix control socket.
//
// Example:
//
//	Input:  endpoint "http://127.0.0.1:6104/metrics"
//	Output: SwitchTelemetrySample decoded from HTTP Prometheus exposition
package docatelemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/promparse"
)

const maxHTTPResponseBytes = 16 << 20

// ErrEmptyEndpoint indicates doca-telemetry-endpoint was unset.
var ErrEmptyEndpoint = errors.New("doca-telemetry endpoint is required")

// ErrHTTPStatus indicates the HTTP exporter returned a non-200 status code.
var ErrHTTPStatus = errors.New("doca-telemetry HTTP scrape failed")

// Adapter implements cardmetrics.SwitchTelemetrySource by scraping an HTTP
// Prometheus endpoint exposed by ovs-vswitchd doca-telemetry-http.
type Adapter struct {
	client *http.Client
}

// New constructs a doca-telemetry HTTP SwitchTelemetrySource adapter using
// client, or [http.DefaultClient] when client is nil.
//
// Example:
//
//	Input:  nil client
//	Output: *Adapter ready to scrape doca-telemetry-endpoint
func New(client *http.Client) *Adapter {
	if client == nil {
		client = http.DefaultClient
	}

	return &Adapter{client: client}
}

// CollectSwitchTelemetry fetches Prometheus exposition from
// req.OVS.Metrics.DOCATelemetryEndpoint and decodes it into domain types.
//
// Example:
//
//	Input:  SwitchTelemetryRequest with DOCATelemetryEndpoint "http://127.0.0.1:6104/metrics"
//	Output: SwitchTelemetrySample with datapath, conntrack, and PMD metrics
func (a *Adapter) CollectSwitchTelemetry(
	ctx context.Context,
	req cardmetrics.SwitchTelemetryRequest,
) (*cardmetrics.SwitchTelemetrySample, error) {
	endpoint := ""
	if req.OVS != nil && req.OVS.Metrics != nil {
		endpoint = strings.TrimSpace(req.OVS.Metrics.DOCATelemetryEndpoint)
	}

	if endpoint == "" {
		return nil, ErrEmptyEndpoint
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		slog.WarnContext(
			ctx,
			"docatelemetry: build request failed",
			"endpoint",
			endpoint,
			"err",
			err,
		)

		return nil, fmt.Errorf("build doca-telemetry request: %w", err)
	}

	resp, err := a.client.Do(httpReq)
	if err != nil {
		slog.WarnContext(ctx, "docatelemetry: scrape failed", "endpoint", endpoint, "err", err)

		return nil, fmt.Errorf("scrape doca-telemetry %s: %w", endpoint, err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		slog.WarnContext(
			ctx,
			"docatelemetry: non-OK HTTP status",
			"endpoint",
			endpoint,
			"status",
			resp.StatusCode,
		)

		return nil, fmt.Errorf("%w: status %d from %s", ErrHTTPStatus, resp.StatusCode, endpoint)
	}

	limited := io.LimitReader(resp.Body, maxHTTPResponseBytes)
	sample, err := promparse.Parse(limited, req.ConntrackLimit, req.NATPortLimit)
	if err != nil {
		slog.WarnContext(
			ctx,
			"docatelemetry: parse response failed",
			"endpoint",
			endpoint,
			"err",
			err,
		)

		return nil, fmt.Errorf("parse doca-telemetry response: %w", err)
	}

	return sample, nil
}
