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
		if err := writeSingleResult(out, res, logger); err != nil {
			return err
		}
	}

	return nil
}

func writeSingleResult(out io.Writer, res runner.Result, logger *slog.Logger) error {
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

	if res.HostResources != nil {
		if err := writeHostResources(out, res.HostResources, logger); err != nil {
			return err
		}
	}

	if res.CardResources != nil {
		if err := writeCardResources(out, res.CardResources, logger); err != nil {
			return err
		}
	}

	return writeStreams(out, res.Streams, logger)
}

func writeStreams(out io.Writer, streams []runner.StreamReport, logger *slog.Logger) error {
	for _, stream := range streams {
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

	return nil
}

// TableHeaders returns the column names for
// tabular run result output.
//
// What it does:
//  1. Returns the twenty-four column labels for
//     run results, card metrics, throughput, and
//     host/card resource utilization.
//
// Example:
//
//	test_id,mtu,status,metrics_samples,route_removed,offload_verified,chip_share_percent,
//	offloaded_pkts_delta,sw_cpu_pkts_delta,upload_mbps,download_mbps,total_mbps,
//	upload_pps,download_pps,total_pps,host_cpu_percent,host_mem_used_mib,
//	card_cpu_avg_percent,card_cpu_max_percent,card_real_cpu_percent,
//	card_busy_loop_cpu_percent,card_mem_used_mib,card_temp_c,reason
func (RunResults) TableHeaders() []string {
	return []string{
		"test_id",
		"mtu",
		"status",
		"metrics_samples",
		"route_removed",
		"offload_verified",
		"chip_share_percent",
		"offloaded_pkts_delta",
		"sw_cpu_pkts_delta",
		"upload_mbps",
		"download_mbps",
		"total_mbps",
		"upload_pps",
		"download_pps",
		"total_pps",
		"host_cpu_percent",
		"host_mem_used_mib",
		"card_cpu_avg_percent",
		"card_cpu_max_percent",
		"card_real_cpu_percent",
		"card_busy_loop_cpu_percent",
		"card_mem_used_mib",
		"card_temp_c",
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
		offloadedPktsDelta := ""
		swCPUPktsDelta := ""
		if res.CardMetrics != nil {
			offloadVerified = strconv.FormatBool(res.CardMetrics.OffloadVerified)
			offloadedPktsDelta = strconv.FormatUint(res.CardMetrics.OffloadedPacketsDelta, 10)
			swCPUPktsDelta = strconv.FormatUint(res.CardMetrics.SoftwarePacketsDelta, 10)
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

		hostCPUPercent := ""
		hostMemUsedMiB := ""
		if res.HostResources != nil {
			hostCPUPercent = fmt.Sprintf("%.1f", res.HostResources.CPUPercent)
			hostMemUsedMiB = strconv.FormatUint(res.HostResources.MemUsedMiB, 10)
		}

		cardCPUAvgPercent := ""
		cardCPUMaxPercent := ""
		cardRealCPUPercent := ""
		cardBusyLoopCPUPercent := ""
		cardMemUsedMiB := ""
		cardTempC := ""
		if res.CardResources != nil {
			cardCPUAvgPercent = fmt.Sprintf("%.1f", res.CardResources.CPUAveragePercent)
			cardCPUMaxPercent = fmt.Sprintf("%.1f", res.CardResources.CPUMaxCorePercent)
			cardRealCPUPercent = fmt.Sprintf("%.1f", res.CardResources.RealWorkCPUPercent)
			cardBusyLoopCPUPercent = fmt.Sprintf("%.1f", res.CardResources.BusyLoopCPUPercent)
			cardMemUsedMiB = strconv.FormatUint(res.CardResources.MemUsedMiB, 10)
			if res.CardResources.TemperatureMeasured {
				cardTempC = fmt.Sprintf("%.1f", res.CardResources.TemperatureCelsius)
			}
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
				offloadedPktsDelta,
				swCPUPktsDelta,
				uploadMbps,
				downloadMbps,
				totalMbps,
				uploadPPS,
				downloadPPS,
				totalPPS,
				hostCPUPercent,
				hostMemUsedMiB,
				cardCPUAvgPercent,
				cardCPUMaxPercent,
				cardRealCPUPercent,
				cardBusyLoopCPUPercent,
				cardMemUsedMiB,
				cardTempC,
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
		"dp_flows_offloaded=%s/%d offloaded_pkts=%d sw_cpu_pkts=%d " +
		"offload_pkt_pct=%.1f%% sw_cpu_pkt_pct=%.1f%% stuck_drop_flows=%s " +
		"delta_chip_internal_oob=%d active_alerts=%s\n"

	if _, err := fmt.Fprintf(
		out,
		format,
		report.OffloadVerified,
		chipShare,
		dpOffloaded,
		after.DPFlowsTotal,
		report.OffloadedPacketsDelta,
		report.SoftwarePacketsDelta,
		report.OffloadedPacketsPercent,
		report.SoftwarePacketsPercent,
		stuckDrops,
		report.DeltaChipInternalOOB,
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

	for _, phase := range report.Phases {
		if _, err := fmt.Fprintf(
			out,
			"    phase=%s upload=%.2f Mbps (%.0f pps) download=%.2f Mbps (%.0f pps) total=%.2f Mbps (%.0f pps)\n",
			phase.Name,
			phase.Report.UploadMbps,
			phase.Report.UploadPPS,
			phase.Report.DownloadMbps,
			phase.Report.DownloadPPS,
			phase.Report.TotalMbps,
			phase.Report.TotalPPS,
		); err != nil {
			logger.Error("write throughput phase failed", "err", err)

			return fmt.Errorf("write throughput phase: %w", err)
		}
	}

	return nil
}

func writeHostResources(
	out io.Writer,
	report *runner.HostResourceReport,
	logger *slog.Logger,
) error {
	if _, err := fmt.Fprintf(
		out,
		"  host_resources: cpu=%.1f%% mem=%d/%d MiB\n",
		report.CPUPercent,
		report.MemUsedMiB,
		report.MemTotalMiB,
	); err != nil {
		logger.Error("write host resources line failed", "err", err)

		return fmt.Errorf("write host resources line: %w", err)
	}

	return nil
}

func writeCardResources(
	out io.Writer,
	report *runner.CardResourceReport,
	logger *slog.Logger,
) error {
	temp := notMeasuredLabel
	if report.TemperatureMeasured {
		temp = fmt.Sprintf("%.1fC", report.TemperatureCelsius)
	}

	const format = "  card_resources: real_work_cpu=%.1f%% busy_loop_cpu=%.1f%% " +
		"non_pmd_cpu=%.1f%% pmd_work=%.1f%% pmd_busy_loop=%.1f%% " +
		"raw_cpu_avg=%.1f%% raw_cpu_max=%.1f%% ct_clean=%.1f%% mem=%d/%dMiB temp=%s\n"

	if _, err := fmt.Fprintf(
		out,
		format,
		report.RealWorkCPUPercent,
		report.BusyLoopCPUPercent,
		report.NonPMDCPUAveragePercent,
		report.PMDProcessingPercent,
		report.PMDBusyLoopPercent,
		report.CPUAveragePercent,
		report.CPUMaxCorePercent,
		report.CTCleanCPUPercent,
		report.MemUsedMiB,
		report.MemTotalMiB,
		temp,
	); err != nil {
		logger.Error("write card resources line failed", "err", err)

		return fmt.Errorf("write card resources line: %w", err)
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
