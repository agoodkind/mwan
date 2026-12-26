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
	resp *mwanv1.GetCardMetricsResponse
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

				return flags.presentResult(cmd.OutOrStdout(), cardMetricsResult{resp: resp})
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

	if summary := resp.GetSummary(); summary != nil {
		if err := writeCardMetricsSummary(writer, summary); err != nil {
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

func writeCardMetricsSummary(writer io.Writer, summary *mwanv1.CardMetricsSummary) error {
	table := tabwriter.NewWriter(writer, tabMinWidth, tabWidth, tabPadding, tabPadChar, tabFlags)

	if err := writeText(table, "METRIC\tVALUE\n"); err != nil {
		return err
	}

	for _, row := range cardMetricsSummaryRows(summary) {
		if err := writeText(table, fmt.Sprintf("%s\t%s\n", row.label, row.value)); err != nil {
			return err
		}
	}

	return flushTable(table)
}

func cardMetricsSummaryRows(summary *mwanv1.CardMetricsSummary) []cardMetricRow {
	uintRow := func(label string, value uint64) cardMetricRow {
		return cardMetricRow{label: label, value: strconv.FormatUint(value, 10)}
	}

	return []cardMetricRow{
		uintRow("Chip Internal OOB Total", summary.GetChipInternalOobTotal()),
		uintRow("Chip Internal OOB / s", summary.GetChipInternalOobPerSec()),
		uintRow("Hairpin OOB Total", summary.GetHairpinOobTotal()),
		uintRow("Datapath Flows Total", summary.GetDpFlowsTotal()),
		uintRow("Datapath Flows Offloaded", summary.GetDpFlowsOffloaded()),
		uintRow("Datapath Flows Software", summary.GetDpFlowsSoftware()),
		uintRow("Software Packets / s", summary.GetSwPacketsPerSec()),
		uintRow("Chip Share %", uint64(summary.GetChipSharePercent())),
		uintRow("Stuck Drop Flows", uint64(summary.GetStuckDropFlows())),
		uintRow("Conntrack Total", summary.GetConntrackTotal()),
		uintRow("Conntrack IPv6 Destinations", uint64(summary.GetConntrackIpv6Destinations())),
		uintRow("Learned Table 6 Entries", summary.GetLearnedTable6Entries()),
		uintRow("Rev Flow Table / s", summary.GetRevFlowTablePerSec()),
		uintRow("Table 0 Refreshes / min", summary.GetTable0RefreshesPerMin()),
		uintRow("OVS PID", uint64(summary.GetOvsPid())),
		uintRow("OVS Restarts", summary.GetOvsRestarts()),
		uintRow("OVS Uptime Seconds", summary.GetOvsUptimeSeconds()),
		{label: "Temperature (mC)", value: formatOptionalInt32(summary.TemperatureMillicelsius)},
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
