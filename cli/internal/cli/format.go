package cli

import (
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"text/tabwriter"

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

type statusResult struct {
	resp *mwanv1.GetStatusResponse
}

// WriteText renders a GetStatusResponse to writer in human-readable text
// format.
//
// It prints role and dataplane headers followed by optional forwarding, BGP,
// health, and aligned provider rows.
//
// Example:
//
//	Output:
//	  Role: primary
//	  Dataplane: ovs
func (r statusResult) WriteText(writer io.Writer) error {
	resp := r.resp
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

func (r statusResult) jsonPayload() jsonPayload {
	return jsonPayload{proto: r.resp, version: nil}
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

type forwardingResult struct {
	resp *mwanv1.GetForwardingStatusResponse
}

// WriteText renders a GetForwardingStatusResponse to writer in text format.
//
// It maps both IPv4 and IPv6 forwarding state enum values to lowercase labels
// and writes one line per address family.
//
// Example:
//
//	Output:
//	  IPv4: up
//	  IPv6: unknown
func (r forwardingResult) WriteText(writer io.Writer) error {
	return writeText(
		writer,
		fmt.Sprintf(
			"IPv4: %s\nIPv6: %s\n",
			formatForwardingState(r.resp.GetIpv4()),
			formatForwardingState(r.resp.GetIpv6()),
		),
	)
}

func (r forwardingResult) jsonPayload() jsonPayload {
	return jsonPayload{proto: r.resp, version: nil}
}

type ovsRulesResult struct {
	resp *mwanv1.GetOVSRulesResponse
}

// WriteText renders a GetOVSRulesResponse to writer in aligned text format.
//
// It prints configured and bridge headers followed by an aligned table of rule
// definitions and packet counters, showing "-" when optional counters are
// absent.
//
// Example:
//
//	Output:
//	  Configured: true
//	  Bridge: br-mwan
func (r ovsRulesResult) WriteText(writer io.Writer) error {
	resp := r.resp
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

func (r ovsRulesResult) jsonPayload() jsonPayload {
	return jsonPayload{proto: r.resp, version: nil}
}

// formatOptionalUint64 formats a proto3 optional uint64 pointer as a base-10
// string or "-" when unset.
func formatOptionalUint64(value *uint64) string {
	if value == nil {
		return "-"
	}

	return strconv.FormatUint(*value, 10)
}

type bgpStatusResult struct {
	resp *mwanv1.GetBGPStatusResponse
}

// WriteText renders a GetBGPStatusResponse to writer in text format.
//
// It prints announcement flags, session health summary, and an aligned table
// of peer sessions when peers are present.
//
// Example:
//
//	Output:
//	  Announcing: true (ipv4=true ipv6=false)
//	  All Established: false
func (r bgpStatusResult) WriteText(writer io.Writer) error {
	resp := r.resp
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

func (r bgpStatusResult) jsonPayload() jsonPayload {
	return jsonPayload{proto: r.resp, version: nil}
}

// WriteText renders an AnnounceRoutesResponse or WithdrawRoutesResponse to
// writer in text format.
//
// It writes the action name, success boolean, and an Error line when the
// daemon reported a non-empty failure reason.
//
// Example:
//
//	Output:
//	  Action: announce
//	  Success: true
func (r routeActionResult) WriteText(writer io.Writer) error {
	if r.errMsg != "" {
		return writeText(
			writer,
			fmt.Sprintf("Action: %s\nSuccess: %t\nError: %s\n", r.action, r.success, r.errMsg),
		)
	}

	return writeText(writer, fmt.Sprintf("Action: %s\nSuccess: %t\n", r.action, r.success))
}

func (r routeActionResult) jsonPayload() jsonPayload {
	return jsonPayload{proto: r.message, version: nil}
}

type pingResult struct {
	target string
	resp   *mwanv1.PingResponse
}

// WriteText renders a PingResponse to writer in text format.
//
// It prints the probe target, overall success flag, and count of echoed
// packets received.
//
// Example:
//
//	Output:
//	  Target: 1.1.1.1
//	  Success: true
//	  Packets Received: 3
func (r pingResult) WriteText(writer io.Writer) error {
	return writeText(
		writer,
		fmt.Sprintf(
			"Target: %s\nSuccess: %t\nPackets Received: %d\n",
			r.target,
			r.resp.GetSuccess(),
			r.resp.GetPacketsReceived(),
		),
	)
}

func (r pingResult) jsonPayload() jsonPayload {
	return jsonPayload{proto: r.resp, version: nil}
}

type daemonEventResult struct {
	event *mwanv1.DaemonEvent
}

// WriteText renders one streamed DaemonEvent to writer as a single text line.
//
// It formats config change and health transition events with key=value fields
// and falls back to unknown_event for unrecognized payloads.
//
// Example:
//
//	Output: 1700000300 config_changed old_hash=old111 new_hash=new222
func (r daemonEventResult) WriteText(writer io.Writer) error {
	event := r.event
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

func (r daemonEventResult) daemonEvent() *mwanv1.DaemonEvent {
	return r.event
}

type configStateResult struct {
	resp *mwanv1.GetConfigStateResponse
}

// WriteText renders a GetConfigStateResponse to writer in text format.
//
// It prints the active configuration hash and last change timestamp, followed
// by the file manifest when non-empty.
//
// Example:
//
//	Output:
//	  Config Hash: abc123def456
//	  Last Change Epoch: 1700000200
func (r configStateResult) WriteText(writer io.Writer) error {
	resp := r.resp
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

func (r configStateResult) jsonPayload() jsonPayload {
	return jsonPayload{proto: r.resp, version: nil}
}

type systemInfoResult struct {
	resp *mwanv1.GetSystemInfoResponse
}

// WriteText renders a GetSystemInfoResponse to writer in text format.
//
// It prints hostname, uptime, load averages, and used/total memory and disk
// byte counts.
//
// Example:
//
//	Output:
//	  Hostname: gw-primary
//	  Uptime Seconds: 86400
func (r systemInfoResult) WriteText(writer io.Writer) error {
	resp := r.resp

	if err := writeText(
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
	); err != nil {
		return err
	}

	components := resp.GetComponents()
	if len(components) == 0 {
		return nil
	}

	if err := writeText(writer, "\n"); err != nil {
		return err
	}

	table := tabwriter.NewWriter(writer, tabMinWidth, tabWidth, tabPadding, tabPadChar, tabFlags)
	if err := writeText(table, "COMPONENT\tDESCRIPTION\tVERSION\n"); err != nil {
		return err
	}

	for _, comp := range components {
		if err := writeText(
			table,
			fmt.Sprintf("%s\t%s\t%s\n", comp.GetName(), comp.GetDescription(), comp.GetVersion()),
		); err != nil {
			return err
		}
	}

	return flushTable(table)
}

func (r systemInfoResult) jsonPayload() jsonPayload {
	return jsonPayload{proto: r.resp, version: nil}
}

type versionResult struct {
	meta version.Metadata
}

// WriteText renders local build Metadata to writer in text format.
//
// It prints Version, Commit, Dirty, and Build Time on separate lines without
// contacting mwan-daemon.
//
// Example:
//
//	Output:
//	  Version: dev
//	  Commit: unknown
func (r versionResult) WriteText(writer io.Writer) error {
	return writeText(
		writer,
		fmt.Sprintf(
			"Version: %s\nCommit: %s\nDirty: %s\nBuild Time: %s\n",
			r.meta.Version,
			r.meta.Commit,
			r.meta.Dirty,
			r.meta.BuildTime,
		),
	)
}

func (r versionResult) jsonPayload() jsonPayload {
	meta := r.meta

	return jsonPayload{proto: nil, version: &meta}
}
