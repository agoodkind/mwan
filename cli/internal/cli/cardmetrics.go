package cli

// Card metrics command queries GetCardMetrics on mwan-daemon and renders the
// latest card, switch, offload, conntrack, and daemon telemetry snapshot
// through the shared Presenter chokepoint.
//
// Example:
//
//	Input:  mwan-cli card-metrics
//	Output: bridge header, aligned summary counter table, and active alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"text/tabwriter"

	"github.com/spf13/cobra"

	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

type cardMetricRow struct {
	label string
	value string
}

type cardMetricsResult struct {
	resp    *mwanv1.GetCardMetricsResponse
	Summary map[string]struct {
		Status string `json:"status"`
	} `json:"summary"`
}

// newCardMetricsCommand builds the card-metrics subcommand that calls
// GetCardMetrics on mwan-daemon and prints live card and switch counters.
func newCardMetricsCommand(opts Options, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "card-metrics",
		Short: "Show OVS card, switch, offload, and daemon telemetry",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			call := func(rpcCtx context.Context, client mwanv1.MwanDaemonClient) error {
				resp, err := client.GetCardMetrics(rpcCtx, &mwanv1.GetCardMetricsRequest{})
				if err != nil {
					slog.Error("GetCardMetrics RPC failed", "err", err)

					return fmt.Errorf("get card metrics: %w", err)
				}

				result := cardMetricsResult{resp: resp, Summary: nil}
				// A scalar zero can also mean the daemon could not read a counter.
				// Only the snapshot distinguishes those cases.
				if raw := resp.GetSnapshotJson(); raw != "" && flags.resolvedFormat != FormatJSON {
					if err := json.Unmarshal([]byte(raw), &result); err != nil {
						slog.Error("Decode card metric statuses", "err", err)

						return fmt.Errorf("decode card metric statuses: %w", err)
					}
				}

				return flags.presentResult(cmd.OutOrStdout(), result)
			}

			return withClient(cmd, opts, flags, flags.timeout, call)
		},
	}
}

// WriteText renders a GetCardMetricsResponse to writer in aligned text format.
//
// It prints configured and availability headers first, followed by bridge
// metadata, the aligned counter summary table, and any active alerts when the
// telemetry snapshot is available.
//
// Example:
//
//	Output:
//	  Configured: true
//	  Available: true
//	  Bridge: br-wan
func (r cardMetricsResult) WriteText(writer io.Writer) error {
	resp := r.resp
	header := fmt.Sprintf(
		"Configured: %t\nAvailable: %t\n",
		resp.GetConfigured(),
		resp.GetAvailable(),
	)
	if err := writeText(writer, header); err != nil {
		return err
	}

	if !resp.GetConfigured() || !resp.GetAvailable() {
		return nil
	}

	meta := fmt.Sprintf(
		"Bridge: %s\nInterval Millis: %d\nSample Sequence: %d\nCollected At Epoch: %d\n",
		resp.GetBridge(),
		resp.GetIntervalMillis(),
		resp.GetSampleSequence(),
		resp.GetCollectedAtEpoch(),
	)
	if err := writeText(writer, meta); err != nil {
		return err
	}

	if resp.GetSummary() != nil {
		if err := writeCardMetricsSummary(writer, r.summaryRows()); err != nil {
			return err
		}
	}

	return writeCardMetricsAlerts(writer, resp.GetActiveAlerts())
}

func (r cardMetricsResult) jsonPayload() jsonPayload {
	return jsonPayload{
		proto:   r.resp,
		version: nil,
	}
}

func writeCardMetricsSummary(writer io.Writer, rows []cardMetricRow) error {
	table := tabwriter.NewWriter(writer, tabMinWidth, tabWidth, tabPadding, tabPadChar, tabFlags)

	if err := writeText(table, "METRIC\tVALUE\n"); err != nil {
		return err
	}

	for _, row := range rows {
		if err := writeText(table, fmt.Sprintf("%s\t%s\n", row.label, row.value)); err != nil {
			return err
		}
	}

	return flushTable(table)
}

func (r cardMetricsResult) summaryRows() []cardMetricRow {
	summary := r.resp.GetSummary()
	row := func(key, label, value string) cardMetricRow {
		status := r.Summary[key].Status
		if status != "" && status != "measured" {
			value = "-"
		}

		return cardMetricRow{label: label, value: value}
	}
	uintRow := func(key, label string, value uint64) cardMetricRow {
		return row(key, label, strconv.FormatUint(value, 10))
	}

	return []cardMetricRow{
		uintRow(
			"chip_internal_oob_total",
			"Chip Internal OOB Total",
			summary.GetChipInternalOobTotal(),
		),
		uintRow(
			"chip_internal_oob_per_sec",
			"Chip Internal OOB / s",
			summary.GetChipInternalOobPerSec(),
		),
		uintRow("hairpin_oob_total", "Hairpin OOB Total", summary.GetHairpinOobTotal()),
		uintRow("dp_flows_total", "Datapath Flows Total", summary.GetDpFlowsTotal()),
		uintRow("dp_flows_offloaded", "Datapath Flows Offloaded", summary.GetDpFlowsOffloaded()),
		uintRow("dp_flows_software", "Datapath Flows Software", summary.GetDpFlowsSoftware()),
		uintRow("sw_packets_per_sec", "Software Packets / s", summary.GetSwPacketsPerSec()),
		uintRow("chip_share_percent", "Chip Share %", uint64(summary.GetChipSharePercent())),
		uintRow("stuck_drop_flows", "Stuck Drop Flows", uint64(summary.GetStuckDropFlows())),
		uintRow("conntrack_total", "Conntrack Total", summary.GetConntrackTotal()),
		uintRow(
			"conntrack_ipv6_destinations",
			"Conntrack IPv6 Destinations",
			uint64(summary.GetConntrackIpv6Destinations()),
		),
		uintRow(
			"learned_table6_entries",
			"Learned Table 6 Entries",
			summary.GetLearnedTable6Entries(),
		),
		uintRow("rev_flow_table_per_sec", "Rev Flow Table / s", summary.GetRevFlowTablePerSec()),
		uintRow(
			"table0_refreshes_per_min",
			"Table 0 Refreshes / min",
			summary.GetTable0RefreshesPerMin(),
		),
		uintRow("ovs_pid", "OVS PID", uint64(summary.GetOvsPid())),
		uintRow("ovs_restarts", "OVS Restarts", summary.GetOvsRestarts()),
		uintRow("ovs_uptime_seconds", "OVS Uptime Seconds", summary.GetOvsUptimeSeconds()),
		row(
			"temperature_millicelsius",
			"Temperature (mC)",
			formatOptionalInt32(summary.TemperatureMillicelsius),
		),
	}
}

func writeCardMetricsAlerts(writer io.Writer, alerts []string) error {
	if len(alerts) == 0 {
		return nil
	}

	if err := writeText(writer, "Active Alerts:\n"); err != nil {
		return err
	}

	for _, alert := range alerts {
		if err := writeText(writer, fmt.Sprintf("- %s\n", alert)); err != nil {
			return err
		}
	}

	return nil
}

func formatOptionalInt32(value *int32) string {
	if value == nil {
		return "-"
	}

	return strconv.FormatInt(int64(*value), 10)
}
