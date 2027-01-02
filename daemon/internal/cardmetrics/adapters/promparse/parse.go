// Package promparse converts OVS-DOCA metrics/show or
// doca-telemetry HTTP text output into cardmetrics domain structs without any
// transport or socket dependency.
//
// Example:
//
//	Input:  Prometheus text from ovs-appctl metrics/show -d
//	Output: SwitchTelemetrySample with datapath, offload, conntrack, and PMD metrics
package promparse

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

const (
	metricDatapathNFlows                      = "ovs_vswitchd_datapath_n_flows"
	metricDatapathNOffloadedFlows             = "ovs_vswitchd_datapath_n_offloaded_flows"
	metricDatapathPacketsTotal                = "ovs_vswitchd_datapath_packets_total"
	metricDatapathOffloadedPktsTotal          = "ovs_vswitchd_datapath_offloaded_packets_total"
	metricHWOffloadInserted                   = "ovs_vswitchd_datapath_hw_offload_n_inserted"
	metricHWOffloadEnqueued                   = "ovs_vswitchd_datapath_hw_offload_n_enqueued"
	metricHWOffloadCTBidir                    = "ovs_vswitchd_datapath_hw_offload_n_ct_bidir"
	metricHWOffloadCTUnidir                   = "ovs_vswitchd_datapath_hw_offload_n_ct_unidir"
	metricRevalidatorFlowsOffloaded           = "ovs_vswitchd_datapath_revalidator_flows_offloaded"
	metricRevalidatorFlowsSoftware            = "ovs_vswitchd_datapath_revalidator_flows_software"
	metricRevalidatorStuckDropFlows           = "ovs_vswitchd_datapath_revalidator_stuck_drop_flows"
	metricRevalidatorSweepCountTotal          = "ovs_vswitchd_datapath_revalidator_sweep_count_total"
	metricDatapathNConnections                = "ovs_vswitchd_datapath_n_connections"
	metricDatapathNConnectionsIPv4            = "ovs_vswitchd_datapath_n_connections_ipv4"
	metricDatapathNConnectionsIPv6            = "ovs_vswitchd_datapath_n_connections_ipv6"
	metricDatapathNConnectionsIPv6Dest        = "ovs_vswitchd_datapath_n_connections_ipv6_destinations"
	metricDatapathNNATUniquePorts             = "ovs_vswitchd_datapath_n_nat_unique_ports"
	metricCTZoneConnectionsIPv4               = "ovs_vswitchd_datapath_ct_zone_connections_ipv4"
	metricCTZoneConnectionsIPv6               = "ovs_vswitchd_datapath_ct_zone_connections_ipv6"
	metricCTNATUniquePorts                    = "ovs_vswitchd_datapath_ct_nat_unique_ports"
	metricCoverage                            = "ovs_vswitchd_coverage"
	metricPollThreadsPacketsTotal             = "ovs_vswitchd_poll_threads_packets_total"
	metricPollThreadsBusyCycles               = "ovs_vswitchd_poll_threads_busy_cycles"
	metricPollThreadsIdleCycles               = "ovs_vswitchd_poll_threads_idle_cycles"
	revFlowTableCounterName                   = "rev_flow_table"
	decimalBase                               = 10
	bitSize16                                 = 16
	uint64FloatOverflowExp                    = 64
	maxPlausibleDatapathPackets        uint64 = 1 << 63
)

// Parse decodes Prometheus text exposition from reader into a
// cardmetrics.SwitchTelemetrySample using optional capacity limits.
//
// The parser supports both patched OVS-DOCA (with constant-time conntrack and
// revalidator counters) and unpatched OVS-DOCA (marking unavailable breakdown
// fields with AggregateOnly).
//
// Example:
//
//	Input:  ovs_vswitchd_datapath_n_flows{datapath="doca@ovs-doca"} 42
//	Output: SwitchTelemetrySample with Datapath.FlowsTotal equal to 42
func Parse(
	reader io.Reader,
	conntrackLimit *uint32,
	natPortLimit *uint32,
) (*cardmetrics.SwitchTelemetrySample, error) {
	cleaned, err := dedupExpositionHeaders(reader)
	if err != nil {
		slog.Warn("cardmetrics: read Prometheus text failed", "err", err)

		return nil, fmt.Errorf("read OVS Prometheus metrics: %w", err)
	}

	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(bytes.NewReader(cleaned))
	if err != nil {
		slog.Warn("cardmetrics: parse Prometheus text failed", "err", err)

		return nil, fmt.Errorf("parse OVS Prometheus metrics: %w", err)
	}

	dp, warnings := parseDatapath(families)
	ct := parseConntrack(families, conntrackLimit, natPortLimit)
	pmds := parsePMDThreads(families)

	return &cardmetrics.SwitchTelemetrySample{
		Datapath:   dp,
		Conntrack:  ct,
		PMDThreads: pmds,
		Warnings:   warnings,
	}, nil
}

func parseDatapath(
	families map[string]*dto.MetricFamily,
) (*cardmetrics.OVSDatapathMetrics, []string) {
	flowsTotal, hasFlows := sumMetricFamily(families[metricDatapathNFlows])
	if !hasFlows {
		return nil, nil
	}

	var out cardmetrics.OVSDatapathMetrics
	var warnings []string
	out.FlowsTotal = flowsTotal

	if offload := parseOffloadStats(families); offload != nil {
		out.Offload = offload
	}

	if rev, ok := labeledMetricValue(
		families[metricCoverage],
		"counter",
		revFlowTableCounterName,
	); ok {
		out.RevFlowTable = new(rev)
	}

	_, hasRevSweep := sumMetricFamily(families[metricRevalidatorSweepCountTotal])
	if hasRevSweep {
		out.FlowsOffloaded, _ = sumMetricFamily(families[metricRevalidatorFlowsOffloaded])
		out.FlowsSoftware, _ = sumMetricFamily(families[metricRevalidatorFlowsSoftware])
		stuckDrops, _ := sumMetricFamily(families[metricRevalidatorStuckDropFlows])
		out.StuckDropFlows = clampUint32(stuckDrops)
	} else {
		out.AggregateOnly = true
		if offloaded, ok := sumMetricFamily(families[metricDatapathNOffloadedFlows]); ok {
			out.FlowsOffloaded = offloaded
			out.FlowsSoftware = cardmetrics.ComputeDelta(offloaded, flowsTotal)
		}
	}

	totalPkts, hasTotalPkts := sumMetricFamily(families[metricDatapathPacketsTotal])
	offloadedPkts, hasOffloadedPkts := sumMetricFamily(families[metricDatapathOffloadedPktsTotal])
	if hasTotalPkts && hasOffloadedPkts {
		if totalPkts >= maxPlausibleDatapathPackets ||
			offloadedPkts >= maxPlausibleDatapathPackets {
			slog.Warn(
				"cardmetrics: datapath packet counter saturated",
				"total_packets",
				totalPkts,
				"offloaded_packets",
				offloadedPkts,
			)
			warnings = append(
				warnings,
				fmt.Sprintf(
					"datapath packet counter saturated (total=%d offloaded=%d); "+
						"omitting packet offload breakdown",
					totalPkts,
					offloadedPkts,
				),
			)
		} else {
			out.OffloadedPackets = offloadedPkts
			out.SoftwarePackets = cardmetrics.ComputeDelta(offloadedPkts, totalPkts)
		}
	}

	return &out, warnings
}

func parseOffloadStats(families map[string]*dto.MetricFamily) *cardmetrics.OffloadStats {
	inserted, hasIns := sumMetricFamily(families[metricHWOffloadInserted])
	pending, hasPend := sumMetricFamily(families[metricHWOffloadEnqueued])
	bidir, hasBidir := sumMetricFamily(families[metricHWOffloadCTBidir])
	unidir, hasUnidir := sumMetricFamily(families[metricHWOffloadCTUnidir])
	if !hasIns && !hasPend && !hasBidir && !hasUnidir {
		return nil
	}

	return &cardmetrics.OffloadStats{
		Inserted:       inserted,
		Pending:        pending,
		Bidirectional:  bidir,
		Unidirectional: unidir,
	}
}

func parseConntrack(
	families map[string]*dto.MetricFamily,
	conntrackLimit *uint32,
	natPortLimit *uint32,
) *cardmetrics.ConntrackMetrics {
	total, hasTotal := sumMetricFamily(families[metricDatapathNConnections])
	if !hasTotal {
		return nil
	}

	var out cardmetrics.ConntrackMetrics
	out.Total = total
	if conntrackLimit != nil {
		out.ConfiguredLimit = new(*conntrackLimit)
	}

	if natPortLimit != nil {
		out.NATPortLimit = new(*natPortLimit)
	}

	ipv4Count, hasIPv4 := sumMetricFamily(families[metricDatapathNConnectionsIPv4])
	ipv6Count, hasIPv6 := sumMetricFamily(families[metricDatapathNConnectionsIPv6])
	if !hasIPv4 && !hasIPv6 {
		out.AggregateOnly = true

		return &out
	}

	out.IPv4Count = ipv4Count
	out.IPv6Count = ipv6Count

	ipv6Dests, _ := sumMetricFamily(families[metricDatapathNConnectionsIPv6Dest])
	out.IPv6Destinations = clampUint32(ipv6Dests)

	uniqueNAT, _ := sumMetricFamily(families[metricDatapathNNATUniquePorts])
	out.UniqueNATPorts = clampUint32(uniqueNAT)

	out.Zones = parseConntrackZones(families)
	out.NATPortsByAddress = parseNATPools(families, natPortLimit)

	return &out
}

func parseConntrackZones(families map[string]*dto.MetricFamily) []cardmetrics.ConntrackZoneMetric {
	byZone := make(map[uint16]*cardmetrics.ConntrackZoneMetric)

	addZone := func(mf *dto.MetricFamily, isV6 bool) {
		if mf == nil {
			return
		}

		for _, metric := range mf.GetMetric() {
			rawZone := labelValue(metric, "zone")
			parsed, err := strconv.ParseUint(rawZone, decimalBase, bitSize16)
			if err != nil {
				continue
			}

			zoneID := uint16(parsed)
			entry, exists := byZone[zoneID]
			if !exists {
				entry = &cardmetrics.ConntrackZoneMetric{
					Zone:      zoneID,
					IPv4Count: 0,
					IPv6Count: 0,
				}
				byZone[zoneID] = entry
			}

			val := metricUint64(metric)
			if isV6 {
				entry.IPv6Count += val
			} else {
				entry.IPv4Count += val
			}
		}
	}

	addZone(families[metricCTZoneConnectionsIPv4], false)
	addZone(families[metricCTZoneConnectionsIPv6], true)

	if len(byZone) == 0 {
		return nil
	}

	zones := make([]cardmetrics.ConntrackZoneMetric, 0, len(byZone))
	for _, entry := range byZone {
		zones = append(zones, *entry)
	}

	slices.SortFunc(
		zones,
		func(left, right cardmetrics.ConntrackZoneMetric) int {
			return int(left.Zone) - int(right.Zone)
		},
	)

	return zones
}

func parseNATPools(
	families map[string]*dto.MetricFamily,
	natPortLimit *uint32,
) []cardmetrics.NATPoolMetric {
	family := families[metricCTNATUniquePorts]
	if family == nil {
		return nil
	}

	byAddr := make(map[string]uint32)

	for _, metric := range family.GetMetric() {
		addr := strings.TrimSpace(labelValue(metric, "address"))
		if addr == "" {
			continue
		}

		byAddr[addr] += clampUint32(metricUint64(metric))
	}

	if len(byAddr) == 0 {
		return nil
	}

	pools := make([]cardmetrics.NATPoolMetric, 0, len(byAddr))
	for addr, ports := range byAddr {
		var pool cardmetrics.NATPoolMetric
		pool.Address = addr
		pool.UniquePorts = ports
		if natPortLimit != nil {
			pool.Limit = *natPortLimit
		}

		pools = append(pools, pool)
	}

	slices.SortFunc(
		pools,
		func(left, right cardmetrics.NATPoolMetric) int {
			return strings.Compare(left.Address, right.Address)
		},
	)

	return pools
}

func parsePMDThreads(families map[string]*dto.MetricFamily) []cardmetrics.PMDThreadMetric {
	pktsMF := families[metricPollThreadsPacketsTotal]
	if pktsMF == nil {
		return nil
	}

	byCore := make(map[int]*cardmetrics.PMDThreadMetric)

	for _, metric := range pktsMF.GetMetric() {
		coreID, numaID, ok := parseCoreNUMA(metric)
		if !ok {
			continue
		}

		entry := &cardmetrics.PMDThreadMetric{
			NUMAID:            numaID,
			CoreID:            coreID,
			PacketsReceived:   metricUint64(metric),
			IdleCycles:        0,
			ProcessingCycles:  0,
			ProcessingPercent: 0,
			IdlePollPercent:   0,
		}
		byCore[coreID] = entry
	}

	applyPMDPercent(families[metricPollThreadsBusyCycles], byCore, true)
	applyPMDPercent(families[metricPollThreadsIdleCycles], byCore, false)

	if len(byCore) == 0 {
		return nil
	}

	threads := make([]cardmetrics.PMDThreadMetric, 0, len(byCore))
	for _, entry := range byCore {
		threads = append(threads, *entry)
	}

	slices.SortFunc(
		threads,
		func(left, right cardmetrics.PMDThreadMetric) int {
			return left.CoreID - right.CoreID
		},
	)

	return threads
}

func applyPMDPercent(
	family *dto.MetricFamily,
	byCore map[int]*cardmetrics.PMDThreadMetric,
	busy bool,
) {
	if family == nil {
		return
	}

	for _, metric := range family.GetMetric() {
		coreID, _, ok := parseCoreNUMA(metric)
		if !ok {
			continue
		}

		entry, exists := byCore[coreID]
		if !exists {
			continue
		}

		val := metricFloat64(metric)
		if busy {
			entry.ProcessingPercent = val
		} else {
			entry.IdlePollPercent = val
		}
	}
}

func parseCoreNUMA(metric *dto.Metric) (int, int, bool) {
	rawCore := labelValue(metric, "core")
	if rawCore == "" || rawCore == "main" {
		return 0, 0, false
	}

	coreID, err := strconv.Atoi(rawCore)
	if err != nil {
		return 0, 0, false
	}

	numaID, _ := strconv.Atoi(labelValue(metric, "numa"))

	return coreID, numaID, true
}

func sumMetricFamily(family *dto.MetricFamily) (uint64, bool) {
	if family == nil || len(family.GetMetric()) == 0 {
		return 0, false
	}

	var total uint64

	for _, metric := range family.GetMetric() {
		total += metricUint64(metric)
	}

	return total, true
}

func labeledMetricValue(family *dto.MetricFamily, key, want string) (uint64, bool) {
	if family == nil {
		return 0, false
	}

	for _, metric := range family.GetMetric() {
		if labelValue(metric, key) == want {
			return metricUint64(metric), true
		}
	}

	return 0, false
}

func labelValue(metric *dto.Metric, key string) string {
	for _, pair := range metric.GetLabel() {
		if pair.GetName() == key {
			return pair.GetValue()
		}
	}

	return ""
}

func metricFloat64(metric *dto.Metric) float64 {
	if metric.GetGauge() != nil {
		return metric.GetGauge().GetValue()
	}

	if metric.GetCounter() != nil {
		return metric.GetCounter().GetValue()
	}

	if metric.GetUntyped() != nil {
		return metric.GetUntyped().GetValue()
	}

	return 0
}

func metricUint64(metric *dto.Metric) uint64 {
	val := metricFloat64(metric)
	if val <= 0 || math.IsNaN(val) || math.IsInf(val, 0) {
		return 0
	}

	if val >= math.Ldexp(1, uint64FloatOverflowExp) {
		return math.MaxUint64
	}

	return uint64(val)
}

func clampUint32(value uint64) uint32 {
	if value > math.MaxUint32 {
		return math.MaxUint32
	}

	return uint32(value)
}

func dedupExpositionHeaders(reader io.Reader) ([]byte, error) {
	var out bytes.Buffer
	seenType := make(map[string]bool)
	seenHelp := make(map[string]bool)

	const (
		initialBufBytes = 64 << 10
		maxLineBytes    = 1 << 20
	)

	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, initialBufBytes), maxLineBytes)

	for scanner.Scan() {
		line := scanner.Text()
		if isDuplicateHeader(line, seenType, seenHelp) {
			continue
		}

		out.WriteString(line)
		out.WriteByte('\n')
	}

	if err := scanner.Err(); err != nil {
		slog.Warn("cardmetrics: scan Prometheus text failed", "err", err)

		return nil, fmt.Errorf("scan Prometheus exposition: %w", err)
	}

	return out.Bytes(), nil
}

func isDuplicateHeader(line string, seenType, seenHelp map[string]bool) bool {
	const (
		minTypeFields = 4
		minHelpFields = 3
		metricNameIdx = 2
	)

	switch {
	case strings.HasPrefix(line, "# TYPE "):
		fields := strings.Fields(line)
		if len(fields) < minTypeFields {
			return false
		}

		if seenType[fields[metricNameIdx]] {
			return true
		}

		seenType[fields[metricNameIdx]] = true

		return false
	case strings.HasPrefix(line, "# HELP "):
		fields := strings.Fields(line)
		if len(fields) < minHelpFields {
			return false
		}

		if seenHelp[fields[metricNameIdx]] {
			return true
		}

		seenHelp[fields[metricNameIdx]] = true

		return false
	default:
		return false
	}
}
