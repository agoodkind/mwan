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

// RunResults wraps the runner results produced by
// one execution of the run subcommand.
type RunResults struct {
	Results []runner.Result
}

// MarshalJSON encodes RunResults as a JSON array
// of runner.Result values.
//
// What it does:
//  1. Normalizes a nil Results slice to an empty
//     slice so JSON output is always an array.
//  2. Marshals the slice with encoding/json.
//
// Example:
//
//	[{"test_id":"bf2-clean-restart","mtu":1500,"status":"pass"}]
func (r RunResults) MarshalJSON() ([]byte, error) {
	results := r.Results
	if results == nil {
		results = []runner.Result{}
	}

	data, err := json.Marshal(results)
	if err != nil {
		return nil, fmt.Errorf("marshal run results: %w", err)
	}

	return data, nil
}

// WriteText writes the human-readable run result
// summary to out.
//
// What it does:
//  1. Writes the status line for each result.
//  2. Appends optional failure reason, card
//     metrics, throughput, and stream lines.
//
// Example:
//
//	bf2-clean-restart mtu=1500 status=pass metrics_samples=3 route_removed=false
func (r RunResults) WriteText(out io.Writer, logger *slog.Logger) error {
	for _, res := range r.Results {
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

// TableHeaders returns the column names for
// tabular run result output.
//
// What it does:
//  1. Returns the fourteen column labels for run
//     results, card metrics, and throughput.
//
// Example:
//
//	test_id,mtu,status,metrics_samples,route_removed,offload_verified,chip_share_percent
//	upload_mbps,download_mbps,total_mbps,upload_pps,download_pps,total_pps,reason
func (RunResults) TableHeaders() []string {
	return []string{
		"test_id",
		"mtu",
		"status",
		"metrics_samples",
		"route_removed",
		"offload_verified",
		"chip_share_percent",
		"upload_mbps",
		"download_mbps",
		"total_mbps",
		"upload_pps",
		"download_pps",
		"total_pps",
		"reason",
	}
}

// TableRows returns one tabular row per runner
// result.
//
// What it does:
//  1. Formats core status fields for each result.
//  2. Leaves optional card metrics and throughput
//     columns empty when absent or unmeasured.
//
// Example:
//
//	bf2-clean-restart,1500,pass,3,false,true,98,,,,,,,
func (r RunResults) TableRows() [][]string {
	rows := make([][]string, 0, len(r.Results))
	for _, res := range r.Results {
		offloadVerified := ""
		chipSharePercent := ""
		if res.CardMetrics != nil {
			offloadVerified = strconv.FormatBool(res.CardMetrics.OffloadVerified)
			if res.CardMetrics.After.ChipShareMeasured {
				chipSharePercent = strconv.FormatUint(
					uint64(res.CardMetrics.After.ChipSharePercent),
					10,
				)
			}
		}

		uploadMbps := ""
		downloadMbps := ""
		totalMbps := ""
		uploadPPS := ""
		downloadPPS := ""
		totalPPS := ""
		if res.Throughput != nil {
			uploadMbps = fmt.Sprintf("%.2f", res.Throughput.UploadMbps)
			downloadMbps = fmt.Sprintf("%.2f", res.Throughput.DownloadMbps)
			totalMbps = fmt.Sprintf("%.2f", res.Throughput.TotalMbps)
			uploadPPS = fmt.Sprintf("%.0f", res.Throughput.UploadPPS)
			downloadPPS = fmt.Sprintf("%.0f", res.Throughput.DownloadPPS)
			totalPPS = fmt.Sprintf("%.0f", res.Throughput.TotalPPS)
		}

		rows = append(
			rows,
			[]string{
				res.TestID,
				strconv.Itoa(res.MTU),
				string(res.Status),
				strconv.FormatUint(res.MetricsSamples, 10),
				strconv.FormatBool(res.RouteRemoved),
				offloadVerified,
				chipSharePercent,
				uploadMbps,
				downloadMbps,
				totalMbps,
				uploadPPS,
				downloadPPS,
				totalPPS,
				res.Reason,
			},
		)
	}

	return rows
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
