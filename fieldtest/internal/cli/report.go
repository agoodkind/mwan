package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"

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

		if res.CardMetrics != nil {
			if err := writeCardMetrics(out, res.CardMetrics, logger); err != nil {
				return err
			}
		}

		if res.Throughput != nil {
			if err := writeThroughput(out, res.Throughput, logger); err != nil {
				return err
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

const notMeasuredLabel = "not_measured"

func writeCardMetrics(
	out io.Writer,
	report *runner.CardMetricsReport,
	logger *slog.Logger,
) error {
	after := report.After

	chipShare := notMeasuredLabel
	if after.ChipShareMeasured {
		chipShare = fmt.Sprintf("%d%%", after.ChipSharePercent)
	}

	dpOffloaded := notMeasuredLabel
	if after.DPFlowsOffloadedMeasured {
		dpOffloaded = strconv.FormatUint(after.DPFlowsOffloaded, 10)
	}

	stuckDrops := notMeasuredLabel
	if after.StuckDropFlowsMeasured {
		stuckDrops = strconv.FormatUint(uint64(after.StuckDropFlows), 10)
	}

	alerts := "none"
	if len(after.ActiveAlerts) > 0 {
		alerts = strings.Join(after.ActiveAlerts, ",")
	}

	const format = "  card_metrics: offload_verified=%t chip_share_percent=%s " +
		"dp_flows_offloaded=%s/%d stuck_drop_flows=%s active_alerts=%s\n"

	if _, err := fmt.Fprintf(
		out,
		format,
		report.OffloadVerified,
		chipShare,
		dpOffloaded,
		after.DPFlowsTotal,
		stuckDrops,
		alerts,
	); err != nil {
		logger.Error("write card metrics line failed", "err", err)

		return fmt.Errorf("write card metrics line: %w", err)
	}

	return nil
}

func writeThroughput(
	out io.Writer,
	report *runner.ThroughputReport,
	logger *slog.Logger,
) error {
	header := fmt.Sprintf(
		"  throughput: protocol=%s duration=%.2fs",
		report.Protocol,
		report.DurationSeconds,
	)
	if report.Protocol == "udp" {
		header += fmt.Sprintf(" udp_lost=%d/%d", report.UDPLostPackets, report.UDPPackets)
	}

	if _, err := fmt.Fprintf(out, "%s\n", header); err != nil {
		logger.Error("write throughput header failed", "err", err)

		return fmt.Errorf("write throughput header: %w", err)
	}

	uploadLine := fmt.Sprintf(
		"    upload   (nic0 -> p1): %.2f Mbps  %.0f pps",
		report.UploadMbps,
		report.UploadPPS,
	)
	if report.Protocol == "tcp" {
		uploadLine += fmt.Sprintf("  retransmits=%d", report.UploadRetransmits)
	}

	if _, err := fmt.Fprintf(
		out,
		"%s\n    download (nic1 -> p0): %.2f Mbps  %.0f pps\n    total:                 %.2f Mbps  %.0f pps\n",
		uploadLine,
		report.DownloadMbps,
		report.DownloadPPS,
		report.TotalMbps,
		report.TotalPPS,
	); err != nil {
		logger.Error("write throughput summary failed", "err", err)

		return fmt.Errorf("write throughput summary: %w", err)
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
