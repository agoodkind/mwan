package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"text/tabwriter"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"goodkind.io/mwan/cli/internal/version"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

// Tabwriter layout constants keep aligned columns readable across terminal
// widths when formatting tabular text output.
const (
	tabMinWidth = 0
	tabWidth    = 8
	tabPadding  = 2
	tabPadChar  = ' '
	tabFlags    = 0
)

// writeText writes text into writer and logs any write error before
// returning it wrapped for callers.
func writeText(writer io.Writer, text string) error {
	if _, err := io.WriteString(writer, text); err != nil {
		slog.Error("failed to write CLI output", "err", err)

		return fmt.Errorf("write CLI output: %w", err)
	}

	return nil
}

// flushTable flushes buffered tabwriter rows into the underlying writer and
// logs any flush failure before returning it wrapped.
func flushTable(table *tabwriter.Writer) error {
	if err := table.Flush(); err != nil {
		slog.Error("failed to flush CLI table output", "err", err)

		return fmt.Errorf("flush table output: %w", err)
	}

	return nil
}

// writeProtoJSON marshals msg as indented JSON with unpopulated fields
// included and writes a trailing newline to writer.
func writeProtoJSON(writer io.Writer, msg proto.Message) error {
	opts := protojson.MarshalOptions{
		Multiline:       true,
		Indent:          "  ",
		EmitUnpopulated: true,
	}

	raw, err := opts.Marshal(msg)
	if err != nil {
		slog.Error("failed to marshal protobuf message as JSON", "err", err)

		return fmt.Errorf("marshal protobuf JSON: %w", err)
	}

	return writeText(writer, string(raw)+"\n")
}

// writeProtoJSONLine marshals msg as a single compact JSON line for
// streaming commands such as watch so line-oriented consumers can parse
// each event incrementally.
func writeProtoJSONLine(writer io.Writer, msg proto.Message) error {
	opts := protojson.MarshalOptions{
		EmitUnpopulated: true,
	}

	raw, err := opts.Marshal(msg)
	if err != nil {
		slog.Error("failed to marshal streaming event as JSON", "err", err)

		return fmt.Errorf("marshal event JSON: %w", err)
	}

	return writeText(writer, string(raw)+"\n")
}

// formatForwardingState maps a protobuf ForwardingState enum value to a
// lowercase operator-facing label. Every enum variant is matched
// explicitly.
func formatForwardingState(state mwanv1.ForwardingState) string {
	switch state {
	case mwanv1.ForwardingState_FORWARDING_STATE_UP:
		return "up"
	case mwanv1.ForwardingState_FORWARDING_STATE_DOWN:
		return "down"
	case mwanv1.ForwardingState_FORWARDING_STATE_UNKNOWN:
		return "unknown"
	case mwanv1.ForwardingState_FORWARDING_STATE_UNSPECIFIED:
		return "unspecified"
	}

	return "unspecified"
}

// writeStatus renders a GetStatusResponse to writer in either JSON or
// human-readable text format.
func writeStatus(writer io.Writer, format string, resp *mwanv1.GetStatusResponse) error {
	if format == FormatJSON {
		return writeProtoJSON(writer, resp)
	}

	if err := writeText(
		writer,
		fmt.Sprintf("Role: %s\nDataplane: %s\n", resp.GetRole(), resp.GetDataplane()),
	); err != nil {
		return err
	}

	if fwd := resp.GetForwarding(); fwd != nil {
		if err := writeText(
			writer,
			fmt.Sprintf(
				"Forwarding: ipv4=%s ipv6=%s\n",
				formatForwardingState(fwd.GetIpv4()),
				formatForwardingState(fwd.GetIpv6()),
			),
		); err != nil {
			return err
		}
	}

	if bgp := resp.GetBgp(); bgp != nil {
		if err := writeText(
			writer,
			fmt.Sprintf(
				"BGP: announcing=%t ipv4=%t ipv6=%t all_established=%t peers=%d\n",
				bgp.GetAnnouncing(),
				bgp.GetAnnouncingIpv4(),
				bgp.GetAnnouncingIpv6(),
				bgp.GetAllEstablished(),
				len(bgp.GetPeers()),
			),
		); err != nil {
			return err
		}
	}

	if health := resp.GetHealth(); health != nil {
		if err := writeText(
			writer,
			fmt.Sprintf(
				"Health: ipv4_ok=%t ipv6_ok=%t failed_units=%d\n",
				health.GetIpv4Ok(),
				health.GetIpv6Ok(),
				len(health.GetFailedUnits()),
			),
		); err != nil {
			return err
		}
	}

	return writeProvidersTable(writer, resp.GetProviders())
}

// writeProvidersTable writes aligned WAN provider rows under status output
// when at least one provider is present.
func writeProvidersTable(writer io.Writer, providers []*mwanv1.ProviderStatus) error {
	if len(providers) == 0 {
		return nil
	}

	table := tabwriter.NewWriter(writer, tabMinWidth, tabWidth, tabPadding, tabPadChar, tabFlags)

	if err := writeText(
		table,
		"PROVIDER\tINTERFACE\tTIER\tWEIGHT\tLINK\tV4_OK\tV6_OK\tV4_ELIG\tV6_ELIG\tPREFIX\n",
	); err != nil {
		return err
	}

	for _, provider := range providers {
		if err := writeText(
			table,
			fmt.Sprintf(
				"%s\t%s\t%d\t%d\t%t\t%t\t%t\t%t\t%t\t%s\n",
				provider.GetName(),
				provider.GetInterfaceName(),
				provider.GetTier(),
				provider.GetWeight(),
				provider.GetLinkUp(),
				provider.GetIpv4Healthy(),
				provider.GetIpv6Healthy(),
				provider.GetIpv4Eligible(),
				provider.GetIpv6Eligible(),
				provider.GetDelegatedPrefix(),
			),
		); err != nil {
			return err
		}
	}

	return flushTable(table)
}

// writeForwarding renders a GetForwardingStatusResponse to writer in JSON
// or text format.
func writeForwarding(
	writer io.Writer,
	format string,
	resp *mwanv1.GetForwardingStatusResponse,
) error {
	if format == FormatJSON {
		return writeProtoJSON(writer, resp)
	}

	return writeText(
		writer,
		fmt.Sprintf(
			"IPv4: %s\nIPv6: %s\n",
			formatForwardingState(resp.GetIpv4()),
			formatForwardingState(resp.GetIpv6()),
		),
	)
}

// writeOVSRules renders a GetOVSRulesResponse to writer in JSON or aligned
// text format, displaying "-" when optional packet counters are absent.
func writeOVSRules(writer io.Writer, format string, resp *mwanv1.GetOVSRulesResponse) error {
	if format == FormatJSON {
		return writeProtoJSON(writer, resp)
	}

	if err := writeText(
		writer,
		fmt.Sprintf("Configured: %t\nBridge: %s\n", resp.GetConfigured(), resp.GetBridge()),
	); err != nil {
		return err
	}

	if len(resp.GetRules()) == 0 {
		return nil
	}

	table := tabwriter.NewWriter(writer, tabMinWidth, tabWidth, tabPadding, tabPadChar, tabFlags)

	if err := writeText(table, "NAME\tFORWARDING\tPACKETS\tOFFLOADED\tDEFINITION\n"); err != nil {
		return err
	}

	for _, rule := range resp.GetRules() {
		packets := formatOptionalUint64(rule.Packets)
		offloaded := formatOptionalUint64(rule.OffloadedPackets)

		if err := writeText(
			table,
			fmt.Sprintf(
				"%s\t%s\t%s\t%s\t%s\n",
				rule.GetName(),
				rule.GetForwarding(),
				packets,
				offloaded,
				rule.GetDefinition(),
			),
		); err != nil {
			return err
		}
	}

	return flushTable(table)
}

// formatOptionalUint64 formats a proto3 optional uint64 pointer as a base-10
// string or "-" when unset.
func formatOptionalUint64(value *uint64) string {
	if value == nil {
		return "-"
	}

	return strconv.FormatUint(*value, 10)
}

// writeBGPStatus renders a GetBGPStatusResponse to writer in JSON or text
// format including per-peer session state rows.
func writeBGPStatus(writer io.Writer, format string, resp *mwanv1.GetBGPStatusResponse) error {
	if format == FormatJSON {
		return writeProtoJSON(writer, resp)
	}

	if err := writeText(
		writer,
		fmt.Sprintf(
			"Announcing: %t (ipv4=%t ipv6=%t)\nAll Established: %t\n",
			resp.GetAnnouncing(),
			resp.GetAnnouncingIpv4(),
			resp.GetAnnouncingIpv6(),
			resp.GetAllEstablished(),
		),
	); err != nil {
		return err
	}

	if len(resp.GetPeers()) == 0 {
		return nil
	}

	table := tabwriter.NewWriter(writer, tabMinWidth, tabWidth, tabPadding, tabPadChar, tabFlags)

	if err := writeText(table, "ADDRESS\tAFI\tSTATE\tESTABLISHED\tUP_SINCE\n"); err != nil {
		return err
	}

	for _, peer := range resp.GetPeers() {
		if err := writeText(
			table,
			fmt.Sprintf(
				"%s\t%s\t%s\t%t\t%d\n",
				peer.GetAddress(),
				peer.GetAfi(),
				peer.GetSessionState(),
				peer.GetEstablished(),
				peer.GetUpSinceEpoch(),
			),
		); err != nil {
			return err
		}
	}

	return flushTable(table)
}

// writeRouteAction renders an AnnounceRoutesResponse or
// WithdrawRoutesResponse to writer in JSON or text format.
func writeRouteAction(
	writer io.Writer,
	format string,
	action string,
	msg proto.Message,
	success bool,
	errMsg string,
) error {
	if format == FormatJSON {
		return writeProtoJSON(writer, msg)
	}

	if errMsg != "" {
		return writeText(
			writer,
			fmt.Sprintf("Action: %s\nSuccess: %t\nError: %s\n", action, success, errMsg),
		)
	}

	return writeText(writer, fmt.Sprintf("Action: %s\nSuccess: %t\n", action, success))
}

// writePing renders a PingResponse to writer in JSON or text format.
func writePing(
	writer io.Writer,
	format string,
	target string,
	resp *mwanv1.PingResponse,
) error {
	if format == FormatJSON {
		return writeProtoJSON(writer, resp)
	}

	return writeText(
		writer,
		fmt.Sprintf(
			"Target: %s\nSuccess: %t\nPackets Received: %d\n",
			target,
			resp.GetSuccess(),
			resp.GetPacketsReceived(),
		),
	)
}

// writeDaemonEvent renders one streamed DaemonEvent to writer as a compact
// JSON line or a single structured text line.
func writeDaemonEvent(writer io.Writer, format string, event *mwanv1.DaemonEvent) error {
	if format == FormatJSON {
		return writeProtoJSONLine(writer, event)
	}

	switch payload := event.GetEvent().(type) {
	case *mwanv1.DaemonEvent_ConfigChanged:
		cfg := payload.ConfigChanged

		return writeText(
			writer,
			fmt.Sprintf(
				"%d config_changed old_hash=%s new_hash=%s\n",
				event.GetTimestampEpoch(),
				cfg.GetOldHash(),
				cfg.GetNewHash(),
			),
		)
	case *mwanv1.DaemonEvent_HealthTransition:
		transition := payload.HealthTransition

		return writeText(
			writer,
			fmt.Sprintf(
				"%d health_transition interface=%s old_state=%s new_state=%s\n",
				event.GetTimestampEpoch(),
				transition.GetInterfaceName(),
				transition.GetOldState(),
				transition.GetNewState(),
			),
		)
	default:
		return writeText(writer, fmt.Sprintf("%d unknown_event\n", event.GetTimestampEpoch()))
	}
}

// writeConfigState renders a GetConfigStateResponse to writer in JSON or
// text format.
func writeConfigState(
	writer io.Writer,
	format string,
	resp *mwanv1.GetConfigStateResponse,
) error {
	if format == FormatJSON {
		return writeProtoJSON(writer, resp)
	}

	if err := writeText(
		writer,
		fmt.Sprintf(
			"Config Hash: %s\nLast Change Epoch: %d\n",
			resp.GetConfigHash(),
			resp.GetLastChangeEpoch(),
		),
	); err != nil {
		return err
	}

	if resp.GetConfigManifest() != "" {
		return writeText(writer, "Manifest:\n"+resp.GetConfigManifest())
	}

	return nil
}

// writeSystemInfo renders a GetSystemInfoResponse to writer in JSON or text
// format.
func writeSystemInfo(
	writer io.Writer,
	format string,
	resp *mwanv1.GetSystemInfoResponse,
) error {
	if format == FormatJSON {
		return writeProtoJSON(writer, resp)
	}

	return writeText(
		writer,
		fmt.Sprintf(
			"Hostname: %s\nUptime Seconds: %d\nLoad Average: %s\n"+
				"Memory Bytes: %d / %d\nDisk Bytes: %d / %d\n",
			resp.GetHostname(),
			resp.GetUptimeSeconds(),
			resp.GetLoadAverage(),
			resp.GetMemoryUsedBytes(),
			resp.GetMemoryTotalBytes(),
			resp.GetDiskUsedBytes(),
			resp.GetDiskTotalBytes(),
		),
	)
}

// writeVersion renders local build Metadata to writer in JSON or text
// format.
func writeVersion(writer io.Writer, format string, meta version.Metadata) error {
	if format == FormatJSON {
		raw, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			slog.Error("failed to marshal version metadata", "err", err)

			return fmt.Errorf("marshal version JSON: %w", err)
		}

		return writeText(writer, string(raw)+"\n")
	}

	return writeText(
		writer,
		fmt.Sprintf(
			"Version: %s\nCommit: %s\nDirty: %s\nBuild Time: %s\n",
			meta.Version,
			meta.Commit,
			meta.Dirty,
			meta.BuildTime,
		),
	)
}
