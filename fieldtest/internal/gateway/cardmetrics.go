package gateway

// Card metrics parsing converts a GetCardMetrics gRPC response and its
// embedded snapshot_json payload into a runner.CardMetricsSample. Measured
// flags are set only when snapshot_json reports status "measured" with a
// non-nil value.
//
// Example:
//
//	A response whose snapshot_json carries chip_share_percent
//	{"status":"measured","value":98} produces ChipSharePercent 98 and
//	ChipShareMeasured true.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strconv"

	"goodkind.io/mwan/fieldtest/internal/runner"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

const (
	metricStatusMeasured = "measured"
	bytesPerMiB          = 1024 * 1024
	millicelsiusPerC     = 1000.0
)

type measuredUint64 struct {
	Status string  `json:"status"`
	Value  *uint64 `json:"value"`
}

func (m measuredUint64) measured() (uint64, bool) {
	if m.Status != metricStatusMeasured || m.Value == nil {
		return 0, false
	}

	return *m.Value, true
}

type measuredUint32 struct {
	Status string  `json:"status"`
	Value  *uint32 `json:"value"`
}

func (m measuredUint32) measured() (uint32, bool) {
	if m.Status != metricStatusMeasured || m.Value == nil {
		return 0, false
	}

	return *m.Value, true
}

type cardMetricsSnapshotJSON struct {
	SampleSequence uint64                  `json:"sample_sequence"`
	Summary        cardMetricsSummaryJSON  `json:"summary"`
	OVS            *cardMetricsOVSJSON     `json:"ovs"`
	Runtime        *cardMetricsRuntimeJSON `json:"runtime"`
	Host           *cardMetricsHostJSON    `json:"host"`
	ActiveAlerts   []string                `json:"active_alerts"`
}

type cardMetricsRuntimeJSON struct {
	Table0RefreshCount *uint64 `json:"table0_refresh_count"`
}

type cardMetricsOVSJSON struct {
	Datapath   *cardMetricsDatapathJSON   `json:"datapath"`
	PMDThreads []cardMetricsPMDThreadJSON `json:"pmd_threads"`
}

type cardMetricsDatapathJSON struct {
	SoftwarePackets           uint64 `json:"software_packets"`
	OffloadedPackets          uint64 `json:"offloaded_packets"`
	AggregateOnly             bool   `json:"aggregate_only"`
	EstimatedOffloadedPackets uint64 `json:"estimated_offloaded_packets"`
}

type cardMetricsPMDThreadJSON struct {
	CoreID            int     `json:"core_id"`
	PacketsReceived   uint64  `json:"packets_received"`
	ProcessingPercent float64 `json:"processing_percent"`
	IdlePollPercent   float64 `json:"idle_poll_percent"`
}

type cardMetricsHostJSON struct {
	CPUCores                []cardMetricsCoreCPUJSON `json:"cpu_cores"`
	TemperatureMillicelsius *int32                   `json:"temperature_millicelsius"`
	MemoryTotalBytes        uint64                   `json:"memory_total_bytes"`
	MemoryUsedBytes         uint64                   `json:"memory_used_bytes"`
	HugePagesTotal          uint64                   `json:"hugepages_total"`
	HugePagesFree           uint64                   `json:"hugepages_free"`
	HugePageSizeKiB         uint64                   `json:"hugepage_size_kib"`
	OVSRestarts             uint64                   `json:"ovs_restarts"`
	OVSUptimeSeconds        uint64                   `json:"ovs_uptime_seconds"`
	CTCleanCPUPercent       float64                  `json:"ct_clean_cpu_percent"`
}

type cardMetricsCoreCPUJSON struct {
	Core        string  `json:"core"`
	BusyPercent float64 `json:"busy_percent"`
}

type cardMetricsSummaryJSON struct {
	ChipInternalOOBTotal    measuredUint64 `json:"chip_internal_oob_total"`
	HairpinOOBTotal         measuredUint64 `json:"hairpin_oob_total"`
	DPFlowsTotal            measuredUint64 `json:"dp_flows_total"`
	DPFlowsOffloaded        measuredUint64 `json:"dp_flows_offloaded"`
	DPFlowsSoftware         measuredUint64 `json:"dp_flows_software"`
	SWPacketsPerSec         measuredUint64 `json:"sw_packets_per_sec"`
	ChipSharePercent        measuredUint32 `json:"chip_share_percent"`
	SoftwareFallbackPercent measuredUint32 `json:"software_fallback_percent"`
	StuckDropFlows          measuredUint32 `json:"stuck_drop_flows"`
	IntervalCardDrops       measuredUint64 `json:"interval_card_drops"`
}

func parseCardMetricsResponse(
	resp *mwanv1.GetCardMetricsResponse,
	logger *slog.Logger,
) (runner.CardMetricsSample, error) {
	return parseCardMetricsResponseWithQuiet(resp, logger, false)
}

func parseCardMetricsResponseWithQuiet(
	resp *mwanv1.GetCardMetricsResponse,
	logger *slog.Logger,
	quiet bool,
) (runner.CardMetricsSample, error) {
	if resp == nil || !resp.GetConfigured() || !resp.GetAvailable() {
		logFn := logger.Error
		if quiet {
			logFn = logger.Debug
		}

		logFn(
			"card metrics unavailable",
			"configured",
			resp.GetConfigured(),
			"available",
			resp.GetAvailable(),
			"err",
			errMetricsUnavailable,
		)

		return runner.CardMetricsSample{}, errMetricsUnavailable
	}

	var sample runner.CardMetricsSample
	sample.SampleSequence = resp.GetSampleSequence()
	sample.ActiveAlerts = slices.Clone(resp.GetActiveAlerts())

	raw := resp.GetSnapshotJson()
	if raw != "" {
		return applySnapshotJSON(sample, raw, logger)
	}

	if summary := resp.GetSummary(); summary != nil {
		sample.ChipSharePercent = summary.GetChipSharePercent()
		sample.DPFlowsTotal = summary.GetDpFlowsTotal()
		sample.DPFlowsOffloaded = summary.GetDpFlowsOffloaded()
		sample.DPFlowsSoftware = summary.GetDpFlowsSoftware()
		sample.SWPacketsPerSec = summary.GetSwPacketsPerSec()
		sample.StuckDropFlows = summary.GetStuckDropFlows()
		sample.ChipInternalOOBTotal = summary.GetChipInternalOobTotal()
		sample.HairpinOOBTotal = summary.GetHairpinOobTotal()
	}

	return sample, nil
}

func applySnapshotJSON(
	sample runner.CardMetricsSample,
	raw string,
	logger *slog.Logger,
) (runner.CardMetricsSample, error) {
	var snap cardMetricsSnapshotJSON
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		logger.Error("decode card metrics snapshot_json failed", "err", err)

		return runner.CardMetricsSample{}, fmt.Errorf("decode card metrics snapshot_json: %w", err)
	}

	if sample.SampleSequence == 0 && snap.SampleSequence > 0 {
		sample.SampleSequence = snap.SampleSequence
	}

	if len(sample.ActiveAlerts) == 0 && len(snap.ActiveAlerts) > 0 {
		sample.ActiveAlerts = slices.Clone(snap.ActiveAlerts)
	}

	sample.ChipSharePercent, sample.ChipShareMeasured = snap.Summary.ChipSharePercent.measured()
	sample.SoftwareFallbackPercent, sample.SoftwareFallbackMeasured = snap.Summary.SoftwareFallbackPercent.measured()
	sample.DPFlowsTotal, _ = snap.Summary.DPFlowsTotal.measured()
	sample.DPFlowsOffloaded, sample.DPFlowsOffloadedMeasured = snap.Summary.DPFlowsOffloaded.measured()
	sample.DPFlowsSoftware, _ = snap.Summary.DPFlowsSoftware.measured()
	sample.SWPacketsPerSec, _ = snap.Summary.SWPacketsPerSec.measured()
	sample.StuckDropFlows, sample.StuckDropFlowsMeasured = snap.Summary.StuckDropFlows.measured()
	sample.ChipInternalOOBTotal, _ = snap.Summary.ChipInternalOOBTotal.measured()
	sample.HairpinOOBTotal, _ = snap.Summary.HairpinOOBTotal.measured()
	sample.IntervalCardDrops, _ = snap.Summary.IntervalCardDrops.measured()

	var pmdThreads []cardMetricsPMDThreadJSON
	if snap.OVS != nil {
		if snap.OVS.Datapath != nil {
			sample.OffloadedPackets = snap.OVS.Datapath.OffloadedPackets
			if snap.OVS.Datapath.AggregateOnly {
				sample.OffloadedPackets = snap.OVS.Datapath.EstimatedOffloadedPackets
			}

			sample.SoftwarePackets = snap.OVS.Datapath.SoftwarePackets
		}

		pmdThreads = snap.OVS.PMDThreads
	}

	if snap.Runtime != nil && snap.Runtime.Table0RefreshCount != nil {
		sample.Table0RefreshCount = *snap.Runtime.Table0RefreshCount
		sample.Table0RefreshMeasured = true
	}

	if snap.Host != nil {
		sample.CardResources = buildCardResourceReport(snap.Host, pmdThreads)
	}

	return sample, nil
}

type pmdSummary struct {
	byLabel   map[string]cardMetricsPMDThreadJSON
	reports   []runner.PMDThreadReport
	workAvg   float64
	busyAvg   float64
	coreCount int
}

func summarizePMDThreads(pmdThreads []cardMetricsPMDThreadJSON) pmdSummary {
	byLabel := make(map[string]cardMetricsPMDThreadJSON, len(pmdThreads))
	reports := make([]runner.PMDThreadReport, 0, len(pmdThreads))
	var sumWork float64
	var sumBusy float64

	for _, thread := range pmdThreads {
		byLabel["cpu"+strconv.Itoa(thread.CoreID)] = thread
		reports = append(
			reports,
			runner.PMDThreadReport{
				CoreID:            thread.CoreID,
				PacketsReceived:   thread.PacketsReceived,
				ProcessingPercent: thread.ProcessingPercent,
				BusyLoopPercent:   thread.IdlePollPercent,
			},
		)
		sumWork += thread.ProcessingPercent
		sumBusy += thread.IdlePollPercent
	}

	var workAvg float64
	var busyAvg float64
	if len(reports) > 0 {
		workAvg = sumWork / float64(len(reports))
		busyAvg = sumBusy / float64(len(reports))
	}

	return pmdSummary{
		byLabel:   byLabel,
		reports:   reports,
		workAvg:   workAvg,
		busyAvg:   busyAvg,
		coreCount: len(reports),
	}
}

func buildCardResourceReport(
	host *cardMetricsHostJSON,
	pmdThreads []cardMetricsPMDThreadJSON,
) *runner.CardResourceReport {
	pmd := summarizePMDThreads(pmdThreads)
	cores := make([]runner.CoreCPU, 0, len(host.CPUCores))
	var sumCPU float64
	var maxCPU float64
	var sumRealWork float64
	var sumBusyLoop float64
	var sumNonPMD float64
	var nonPMDCount int

	for _, core := range host.CPUCores {
		cores = append(
			cores,
			runner.CoreCPU{
				Core:        core.Core,
				BusyPercent: core.BusyPercent,
			},
		)
		sumCPU += core.BusyPercent
		if core.BusyPercent > maxCPU {
			maxCPU = core.BusyPercent
		}

		if pmdCore, isPMD := pmd.byLabel[core.Core]; isPMD {
			sumRealWork += pmdCore.ProcessingPercent
			sumBusyLoop += pmdCore.IdlePollPercent
		} else {
			sumRealWork += core.BusyPercent
			sumNonPMD += core.BusyPercent
			nonPMDCount++
		}
	}

	var avgCPU float64
	var realWorkCPU float64
	var busyLoopCPU float64
	if len(cores) > 0 {
		totalCores := float64(len(cores))
		avgCPU = sumCPU / totalCores
		realWorkCPU = sumRealWork / totalCores
		busyLoopCPU = sumBusyLoop / totalCores
	}

	var nonPMDCPUAvg float64
	if nonPMDCount > 0 {
		nonPMDCPUAvg = sumNonPMD / float64(nonPMDCount)
	}

	var tempC float64
	var tempMeasured bool
	if host.TemperatureMillicelsius != nil {
		tempC = float64(*host.TemperatureMillicelsius) / millicelsiusPerC
		tempMeasured = true
	}

	var hugePagesUsed uint64
	if host.HugePagesTotal >= host.HugePagesFree {
		hugePagesUsed = host.HugePagesTotal - host.HugePagesFree
	}

	return &runner.CardResourceReport{
		CPUAveragePercent:       avgCPU,
		CPUMaxCorePercent:       maxCPU,
		CPUCores:                cores,
		RealWorkCPUPercent:      realWorkCPU,
		BusyLoopCPUPercent:      busyLoopCPU,
		NonPMDCPUAveragePercent: nonPMDCPUAvg,
		PMDProcessingPercent:    pmd.workAvg,
		PMDBusyLoopPercent:      pmd.busyAvg,
		PMDCoreCount:            pmd.coreCount,
		PMDThreads:              pmd.reports,
		CTCleanCPUPercent:       host.CTCleanCPUPercent,
		TemperatureCelsius:      tempC,
		TemperatureMeasured:     tempMeasured,
		MemUsedMiB:              host.MemoryUsedBytes / bytesPerMiB,
		MemTotalMiB:             host.MemoryTotalBytes / bytesPerMiB,
		HugePagesUsed:           hugePagesUsed,
		HugePagesTotal:          host.HugePagesTotal,
		HugePageSizeKiB:         host.HugePageSizeKiB,
		OVSRestarts:             host.OVSRestarts,
		OVSUptimeSeconds:        host.OVSUptimeSeconds,
	}
}
