package api

// GetCardMetrics serves the latest structured card, switch, offload, and
// daemon telemetry snapshot stored in wanstate for the MwanDaemon gRPC API.
//
// Example:
//
//	Input:  GetCardMetricsRequest while bridge "br-wan" has sequence 5 stored
//	Output: GetCardMetricsResponse with configured true, summary, and JSON

import (
	"context"
	"encoding/json"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// GetCardMetrics returns the latest card and switch telemetry summary,
// active alerts, and JSON snapshot for the MwanDaemon.GetCardMetrics RPC.
//
// When card metrics polling is absent from config, GetCardMetrics returns
// Configured false and Available false. When polling is configured before
// the first sample completes, GetCardMetrics returns Configured true and
// Available false.
//
// Example:
//
//	Input:  mwan-cli card-metrics against an OVS host with bridge br-wan
//	Output: GetCardMetricsResponse with summary counters and snapshot JSON
func (s *Server) GetCardMetrics(
	ctx context.Context,
	_ *mwanv1.GetCardMetricsRequest,
) (*mwanv1.GetCardMetricsResponse, error) {
	ctx = s.enrichRPCContext(ctx)

	configured := s.cardMetricsConfigured != nil && s.cardMetricsConfigured()
	var snap *cardmetrics.Snapshot
	if s.liveState != nil {
		snap = s.liveState.Snapshot().CardMetrics
	}

	if snap != nil {
		configured = true
	}

	if !configured {
		var empty mwanv1.GetCardMetricsResponse

		return &empty, nil
	}

	if snap == nil {
		var pending mwanv1.GetCardMetricsResponse
		pending.Configured = true

		return &pending, nil
	}

	encoded, err := json.Marshal(snap)
	if err != nil {
		s.log.ErrorContext(ctx, "marshal card metrics snapshot", "error", err)

		return nil, status.Errorf(codes.Internal, "encode card metrics: %v", err)
	}

	var collectedAt int64
	if !snap.CollectedAt.IsZero() {
		collectedAt = snap.CollectedAt.Unix()
	}

	var resp mwanv1.GetCardMetricsResponse
	resp.Configured = true
	resp.Available = true
	resp.Bridge = snap.Bridge
	resp.IntervalMillis = snap.IntervalMillis
	resp.CollectedAtEpoch = collectedAt
	resp.SampleSequence = snap.SampleSequence
	resp.Summary = buildCardMetricsSummaryProto(snap.Summary)
	resp.ActiveAlerts = append([]string(nil), snap.ActiveAlerts...)
	resp.SnapshotJson = string(encoded)

	return &resp, nil
}

func buildCardMetricsSummaryProto(summary cardmetrics.Summary) *mwanv1.CardMetricsSummary {
	var out mwanv1.CardMetricsSummary
	out.ChipInternalOobTotal = summary.ChipInternalOOBTotal.ValueOrZero()
	out.ChipInternalOobPerSec = summary.ChipInternalOOBPerSec.ValueOrZero()
	out.HairpinOobTotal = summary.HairpinOOBTotal.ValueOrZero()
	out.DpFlowsTotal = summary.DPFlowsTotal.ValueOrZero()
	out.DpFlowsOffloaded = summary.DPFlowsOffloaded.ValueOrZero()
	out.DpFlowsSoftware = summary.DPFlowsSoftware.ValueOrZero()
	out.SwPacketsPerSec = summary.SWPacketsPerSec.ValueOrZero()
	out.ChipSharePercent = uint32(summary.ChipSharePercent.ValueOrZero())
	out.StuckDropFlows = summary.StuckDropFlows.ValueOrZero()
	out.ConntrackTotal = summary.ConntrackTotal.ValueOrZero()
	out.ConntrackIpv6Destinations = summary.ConntrackIPv6Destinations.ValueOrZero()
	out.LearnedTable6Entries = summary.LearnedTable6Entries.ValueOrZero()
	out.RevFlowTablePerSec = summary.RevFlowTablePerSec.ValueOrZero()
	out.Table0RefreshesPerMin = summary.Table0RefreshesPerMin.ValueOrZero()
	out.OvsPid = summary.OVSPID.ValueOrZero()
	out.OvsRestarts = summary.OVSRestarts.ValueOrZero()
	out.OvsUptimeSeconds = summary.OVSUptimeSeconds.ValueOrZero()

	if summary.TemperatureMillicelsius.IsMeasured() {
		temp := summary.TemperatureMillicelsius.ValueOrZero()
		out.TemperatureMillicelsius = &temp
	}

	return &out
}
