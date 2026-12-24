package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func writeResults(
	out io.Writer,
	results []runner.Result,
	asJSON bool,
	logger *slog.Logger,
) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			logger.Error("encode JSON results failed", "err", err)

			return fmt.Errorf("encode JSON results: %w", err)
		}

		return nil
	}

	for _, res := range results {
		if _, err := fmt.Fprintf(
			out,
			"%s mtu=%d status=%s metrics_samples=%d route_removed=%t\n",
			res.TestID,
			res.MTU,
			res.Status,
			res.MetricsSamples,
			res.RouteRemoved,
		); err != nil {
			logger.Error("write result line failed", "err", err)

			return fmt.Errorf("write result line: %w", err)
		}

		if res.Reason != "" {
			if _, err := fmt.Fprintf(out, "  reason: %s\n", res.Reason); err != nil {
				logger.Error("write result reason failed", "err", err)

				return fmt.Errorf("write result reason: %w", err)
			}
		}

		for _, stream := range res.Streams {
			if _, err := fmt.Fprintf(
				out,
				"  stream=%s sent=%d send_err=%d received=%d dup=%d lost=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d port_chg=%d\n",
				stream.Name,
				stream.Sent,
				stream.SendErrors,
				stream.Received,
				stream.Duplicates,
				stream.Lost,
				stream.WrongSrc,
				stream.WrongDst,
				stream.WrongTTL,
				stream.PortChanged,
			); err != nil {
				logger.Error("write stream line failed", "err", err)

				return fmt.Errorf("write stream line: %w", err)
			}
		}
	}

	return nil
}

func allPassed(results []runner.Result) bool {
	if len(results) == 0 {
		return false
	}

	for _, res := range results {
		if res.Status != runner.StatusPass {
			return false
		}
	}

	return true
}
