package cli

// Tabular projections expose structured mwan-cli command results as header and
// row slices for CSV and TSV rendering inside Presenter.
//
// Example:
//
//	Input:  mwan-cli --output tsv forwarding
//	Output:
//	  family	state
//	  ipv4	up
//	  ipv6	unknown

import (
	"strconv"
)

// TableHeaders returns column names for status WAN provider rows.
//
// Each column matches a field from ProviderStatus rendered in the status
// provider table.
//
// Example:
//
//	Output: provider,interface,tier,weight,link,v4_ok,v6_ok,v4_elig,v6_elig,prefix
func (r statusResult) TableHeaders() []string {
	return []string{
		"provider",
		"interface",
		"tier",
		"weight",
		"link",
		"v4_ok",
		"v6_ok",
		"v4_elig",
		"v6_elig",
		"prefix",
	}
}

// TableRows returns one delimited row per WAN provider in GetStatusResponse.
//
// Boolean and integer provider fields are formatted as standard base-10 and
// lowercase boolean strings.
//
// Example:
//
//	Output: fiber,eth1,1,100,true,true,true,true,true,2001:db8:1::/56
func (r statusResult) TableRows() [][]string {
	providers := r.resp.GetProviders()
	rows := make([][]string, 0, len(providers))

	for _, provider := range providers {
		rows = append(
			rows,
			[]string{
				provider.GetName(),
				provider.GetInterfaceName(),
				strconv.FormatInt(int64(provider.GetTier()), 10),
				strconv.FormatInt(int64(provider.GetWeight()), 10),
				strconv.FormatBool(provider.GetLinkUp()),
				strconv.FormatBool(provider.GetIpv4Healthy()),
				strconv.FormatBool(provider.GetIpv6Healthy()),
				strconv.FormatBool(provider.GetIpv4Eligible()),
				strconv.FormatBool(provider.GetIpv6Eligible()),
				provider.GetDelegatedPrefix(),
			},
		)
	}

	return rows
}

// TableHeaders returns column names for forwarding state rows.
//
// The two columns report the IP address family and its lowercase forwarding
// state label.
//
// Example:
//
//	Output: family,state
func (r forwardingResult) TableHeaders() []string {
	return []string{"family", "state"}
}

// TableRows returns IPv4 and IPv6 forwarding state rows.
//
// Each row maps the protobuf ForwardingState enum to its lowercase operator
// label.
//
// Example:
//
//	Output:
//	  ipv4,up
//	  ipv6,unknown
func (r forwardingResult) TableRows() [][]string {
	return [][]string{
		{"ipv4", formatForwardingState(r.resp.GetIpv4())},
		{"ipv6", formatForwardingState(r.resp.GetIpv6())},
	}
}

// TableHeaders returns column names for OVS rule rows.
//
// Columns report rule name, forwarding action, packet counters, and rule
// definition.
//
// Example:
//
//	Output: name,forwarding,packets,offloaded,definition
func (r ovsRulesResult) TableHeaders() []string {
	return []string{"name", "forwarding", "packets", "offloaded", "definition"}
}

// TableRows returns one delimited row per OVS rule in GetOVSRulesResponse.
//
// Absent optional packet counters are rendered as "-".
//
// Example:
//
//	Output: steer-fiber,output:1,42,40,"table=0,priority=100,ip"
func (r ovsRulesResult) TableRows() [][]string {
	rules := r.resp.GetRules()
	rows := make([][]string, 0, len(rules))

	for _, rule := range rules {
		packets := "-"
		if rule.Packets != nil {
			packets = strconv.FormatUint(rule.GetPackets(), 10)
		}

		offloaded := "-"
		if rule.OffloadedPackets != nil {
			offloaded = strconv.FormatUint(rule.GetOffloadedPackets(), 10)
		}

		rows = append(
			rows,
			[]string{
				rule.GetName(),
				rule.GetForwarding(),
				packets,
				offloaded,
				rule.GetDefinition(),
			},
		)
	}

	return rows
}

// TableHeaders returns column names for card-metrics summary rows.
//
// Each row pairs a telemetry metric label with its formatted numeric value.
//
// Example:
//
//	Output: metric,value
func (r cardMetricsResult) TableHeaders() []string {
	return []string{"metric", "value"}
}

// TableRows returns card-metrics summary rows when telemetry is available.
//
// When card metrics are unconfigured, unavailable, or missing a summary,
// TableRows returns an empty slice.
//
// Example:
//
//	Output: Chip Internal OOB Total,77
func (r cardMetricsResult) TableRows() [][]string {
	if !r.resp.GetConfigured() || !r.resp.GetAvailable() || r.resp.GetSummary() == nil {
		return nil
	}

	summaryRows := cardMetricsSummaryRows(r.resp.GetSummary())
	rows := make([][]string, 0, len(summaryRows))

	for _, row := range summaryRows {
		rows = append(rows, []string{row.label, row.value})
	}

	return rows
}

// TableHeaders returns column names for BGP peer session rows.
//
// Columns report peer address, AFI, session state, established flag, and
// uptime epoch.
//
// Example:
//
//	Output: address,afi,state,established,up_since
func (r bgpStatusResult) TableHeaders() []string {
	return []string{"address", "afi", "state", "established", "up_since"}
}

// TableRows returns one delimited row per BGP peer in GetBGPStatusResponse.
//
// Peer session fields match the columns printed in text mode.
//
// Example:
//
//	Output: 192.0.2.1,ipv4,established,true,1700000100
func (r bgpStatusResult) TableRows() [][]string {
	peers := r.resp.GetPeers()
	rows := make([][]string, 0, len(peers))

	for _, peer := range peers {
		rows = append(
			rows,
			[]string{
				peer.GetAddress(),
				peer.GetAfi(),
				peer.GetSessionState(),
				strconv.FormatBool(peer.GetEstablished()),
				strconv.FormatInt(peer.GetUpSinceEpoch(), 10),
			},
		)
	}

	return rows
}

// TableHeaders returns column names for diagnostic ping output.
//
// Columns report probe target, success boolean, and received packet count.
//
// Example:
//
//	Output: target,success,packets_received
func (r pingResult) TableHeaders() []string {
	return []string{"target", "success", "packets_received"}
}

// TableRows returns a single delimited row summarizing the ping reply.
//
// Values match the target argument and PingResponse fields.
//
// Example:
//
//	Output: 1.1.1.1,true,3
func (r pingResult) TableRows() [][]string {
	return [][]string{
		{
			r.target,
			strconv.FormatBool(r.resp.GetSuccess()),
			strconv.FormatInt(int64(r.resp.GetPacketsReceived()), 10),
		},
	}
}

// TableHeaders returns column names for config-state output.
//
// Columns report the active configuration hash, last change epoch, and file
// manifest.
//
// Example:
//
//	Output: config_hash,last_change_epoch,config_manifest
func (r configStateResult) TableHeaders() []string {
	return []string{"config_hash", "last_change_epoch", "config_manifest"}
}

// TableRows returns a single delimited row with active configuration metadata.
//
// Values match the fields of GetConfigStateResponse.
//
// Example:
//
//	Output: abc123def456,1700000200,"abc123  /etc/mwan/network.json"
func (r configStateResult) TableRows() [][]string {
	return [][]string{
		{
			r.resp.GetConfigHash(),
			strconv.FormatInt(r.resp.GetLastChangeEpoch(), 10),
			r.resp.GetConfigManifest(),
		},
	}
}

// TableHeaders returns column names for system-info output.
//
// Columns report hostname, uptime, load average, and memory and disk byte
// usage.
//
// Example:
//
//	Output: hostname,uptime_seconds,load_average,memory_used_bytes,memory_total_bytes,disk_used_bytes,disk_total_bytes
func (r systemInfoResult) TableHeaders() []string {
	return []string{
		"hostname",
		"uptime_seconds",
		"load_average",
		"memory_used_bytes",
		"memory_total_bytes",
		"disk_used_bytes",
		"disk_total_bytes",
	}
}

// TableRows returns a single delimited row with host resource usage.
//
// Values match the fields of GetSystemInfoResponse.
//
// Example:
//
//	Output: gw-primary,86400,0.12 0.10 0.08,1024,4096,2048,8192
func (r systemInfoResult) TableRows() [][]string {
	return [][]string{
		{
			r.resp.GetHostname(),
			strconv.FormatInt(r.resp.GetUptimeSeconds(), 10),
			r.resp.GetLoadAverage(),
			strconv.FormatInt(r.resp.GetMemoryUsedBytes(), 10),
			strconv.FormatInt(r.resp.GetMemoryTotalBytes(), 10),
			strconv.FormatInt(r.resp.GetDiskUsedBytes(), 10),
			strconv.FormatInt(r.resp.GetDiskTotalBytes(), 10),
		},
	}
}

// TableHeaders returns column names for local build version metadata.
//
// Columns report version, commit, dirty flag, and build timestamp.
//
// Example:
//
//	Output: version,commit,dirty,build_time
func (r versionResult) TableHeaders() []string {
	return []string{"version", "commit", "dirty", "build_time"}
}

// TableRows returns a single delimited row with local build metadata.
//
// Values match the fields of version.Metadata.
//
// Example:
//
//	Output: dev,unknown,false,unknown
func (r versionResult) TableRows() [][]string {
	return [][]string{
		{
			r.meta.Version,
			r.meta.Commit,
			r.meta.Dirty,
			r.meta.BuildTime,
		},
	}
}
