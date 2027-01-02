//! Unified port traits and shared pure domain models for `mwan-monitoring`.

use crate::config::LimitsConfig;
use crate::config::MetricsConfig;
use crate::core::loss::probe::Outcome;
use crate::core::loss::probe::ProbeKind;
use crate::core::loss::report::DailyReportContext;
use crate::core::traffic::accounting::Flow;
use crate::core::traffic::accounting::WanUplink;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::DateTime;
use chrono::Utc;
use core::net::IpAddr;
use ipnet::IpNet;
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

/// Maximum number of LAN client IP-to-MAC bindings retained in a single identity snapshot.
pub const MAX_CLIENT_BINDINGS: usize = 4096;

/// Maximum rendered width in pixels for inline images in the `send-email` stylesheet.
pub const IMAGE_WIDTH: u64 = 760;

/// Combined raw byte budget across all inline images and file attachments.
pub const MAX_ATTACHMENT_BYTES: u64 = 8 * 1024 * 1024;

/// Base RRD sampling interval in seconds.
pub const STEP_SECS: u64 = 60;

/// RRD data source heartbeat in seconds.
pub const HEARTBEAT_SECS: u64 = 120;

/// Consolidation archives: `(steps_per_row, row_count)`.
/// Covers 7 days at 1m, 60h at 5m, 77.5 days at 1h, and ~6.25 years at 1d.
pub const ARCHIVES: &[(u32, u32)] = &[(1, 10080), (5, 720), (60, 1860), (1440, 2284)];

/// Active WAN provider metadata exposed by a `WanSource`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub name: String,
    pub interface_name: String,
    pub tier: i32,
    pub weight: i32,
    pub link_up: bool,
    pub ipv4_healthy: bool,
    pub ipv6_healthy: bool,
    pub ipv4_eligible: bool,
    pub ipv6_eligible: bool,
    pub delegated_prefix: String,
}

/// Forwarding status reported for an address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForwardingState {
    Unknown,
    Up,
    Down,
}

/// IPv4 and IPv6 forwarding state reported by the gateway daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardingSnapshot {
    pub ipv4: ForwardingState,
    pub ipv6: ForwardingState,
}

/// Status of one BGP peer session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpPeerSnapshot {
    pub address: String,
    pub afi: String,
    pub session_state: String,
    pub established: bool,
    pub up_since_epoch: i64,
}

/// Aggregate BGP announcement and peer status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpSnapshot {
    pub announcing: bool,
    pub all_established: bool,
    pub announcing_ipv4: bool,
    pub announcing_ipv6: bool,
    pub peers: Vec<BgpPeerSnapshot>,
}

/// Single Open vSwitch flow rule summary and counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvsRuleSnapshot {
    pub name: String,
    pub definition: String,
    pub forwarding: String,
    pub packets: Option<u64>,
    pub offloaded_packets: Option<u64>,
}

/// Open vSwitch bridge and flow rule status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvsSnapshot {
    pub configured: bool,
    pub bridge: String,
    pub rules: Vec<OvsRuleSnapshot>,
}

/// Hardware offload and switch card counters reported by the gateway daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardMetricsSnapshot {
    pub configured: bool,
    pub available: bool,
    pub bridge: String,
    pub interval_millis: u32,
    pub collected_at_epoch: i64,
    pub sample_sequence: u64,
    pub chip_internal_oob_total: u64,
    pub chip_internal_oob_per_sec: u64,
    pub hairpin_oob_total: u64,
    pub dp_flows_total: u64,
    pub dp_flows_offloaded: u64,
    pub dp_flows_software: u64,
    pub sw_packets_per_sec: u64,
    pub chip_share_percent: u32,
    pub stuck_drop_flows: u32,
    pub conntrack_total: u64,
    pub conntrack_ipv6_destinations: u32,
    pub learned_table6_entries: u64,
    pub rev_flow_table_per_sec: u64,
    pub table0_refreshes_per_min: u64,
    pub ovs_pid: u32,
    pub ovs_restarts: u64,
    pub ovs_uptime_seconds: u64,
    pub temperature_millicelsius: Option<i32>,
    pub active_alerts: Vec<String>,
}

/// Host resource and uptime summary reported by the gateway daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemInfoSnapshot {
    pub hostname: String,
    pub uptime_seconds: i64,
    pub load_average: String,
    pub memory_used_bytes: i64,
    pub memory_total_bytes: i64,
    pub disk_used_bytes: i64,
    pub disk_total_bytes: i64,
}

/// Complete point-in-time gateway telemetry snapshot from a `TelemetrySource`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonSnapshot {
    pub collected_at: DateTime<Utc>,
    pub role: String,
    pub dataplane: String,
    pub forwarding: ForwardingSnapshot,
    pub providers: Vec<ProviderInfo>,
    pub bgp: Option<BgpSnapshot>,
    pub ovs: Option<OvsSnapshot>,
    pub card_metrics: Option<CardMetricsSnapshot>,
    pub system_info: Option<SystemInfoSnapshot>,
    pub failed_units: Vec<String>,
}

/// Worker cgroup subgroup isolating CPU and memory budgets by task role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Subgroup {
    LossWatch,
    Reports,
    Traffic,
}

impl Subgroup {
    /// Return the cgroup subdirectory name for this worker role.
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::LossWatch => "loss-watch",
            Self::Reports => "reports",
            Self::Traffic => "traffic",
        }
    }
}

/// Mapping from a LAN client IP address to its MAC address and optional hostname.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientBinding {
    pub address: IpAddr,
    pub mac: String,
    pub hostname: String,
}

/// Point-in-time LAN topology and client identity table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientIdentitySnapshot {
    pub at: DateTime<Utc>,
    pub prefixes: Vec<IpNet>,
    pub router: Vec<IpAddr>,
    pub bindings: Vec<ClientBinding>,
}

/// Structured content block accepted by `application/vnd.send-email+json`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "Kind", rename_all = "lowercase")]
pub enum Block {
    Text {
        #[serde(rename = "Text")]
        text: String,
    },
    Table {
        #[serde(rename = "Table")]
        table: Table,
    },
    Html {
        #[serde(rename = "HTML")]
        html: String,
        #[serde(rename = "Text")]
        text: String,
    },
}

/// Tabular report block rendered by `send-email`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct Table {
    pub caption: String,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

/// Validate a safe attachment filename without path separators.
pub fn validate_attachment_name(name: &str) -> Result<&str> {
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid attachment name"
    );
    Ok(name)
}

impl Block {
    /// Construct a plain-text paragraph block.
    pub fn text(s: &str) -> Self {
        Self::Text { text: s.to_owned() }
    }

    /// Construct a structured table block.
    pub fn table(caption: &str, headers: &[&str], rows: Vec<Vec<String>>) -> Self {
        Self::Table {
            table: Table {
                caption: caption.to_owned(),
                headers: headers.iter().map(|header| (*header).to_owned()).collect(),
                rows,
            },
        }
    }

    /// Construct an inline PNG `<img>` HTML block referencing `cid:<filename>`.
    pub fn sized_image_named(
        filename: &str,
        alt: &str,
        (width, height): (u32, u32),
    ) -> Result<Self> {
        ensure!(width > 0 && height > 0, "empty inline image");
        let scaled_height = u64::from(height) * IMAGE_WIDTH / u64::from(width);
        let name = validate_attachment_name(filename)?;
        ensure!(
            name.ends_with(".png") && !alt.trim().is_empty(),
            "invalid inline image"
        );
        let label = alt
            .replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        Ok(Self::Html {
            html: format!(
                r#"<img src="cid:{name}" width="{IMAGE_WIDTH}" height="{scaled_height}" alt="{label}" style="display:block;width:100%;max-width:{IMAGE_WIDTH}px;height:auto;margin:12px 0">"#
            ),
            text: alt.to_owned(),
        })
    }

    /// Construct an inline PNG `<img>` HTML block referencing `cid:<filename>` from a path.
    pub fn sized_image(path: &Path, alt: &str, dims: (u32, u32)) -> Result<Self> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("missing attachment name")?;
        Self::sized_image_named(name, alt, dims)
    }
}

/// In-memory binary attachment generated by pure report rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentBytes {
    pub filename: String,
    pub mime_type: String,
    pub data: Vec<u8>,
}

/// Rendered email subject, structured blocks, and in-memory binary attachments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedEmailBytes {
    pub subject: String,
    pub blocks: Vec<Block>,
    pub attachments: Vec<AttachmentBytes>,
}

/// Rendered email subject, structured content blocks, and materialized file paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedEmail {
    pub subject: String,
    pub blocks: Vec<Block>,
    pub files: Vec<PathBuf>,
}

/// Time-aligned RRD series with ABI-normalized UTC timestamps.
#[derive(Debug, Clone, PartialEq)]
pub struct Series {
    pub timestamps: Vec<i64>,
    pub values: Vec<Option<f64>>,
}

/// One-minute metrics written to `wan-<sanitized-name>.rrd`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WanSample {
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    pub gw4_loss: Option<f64>,
    pub gw6_loss: Option<f64>,
    pub ext4_loss: Option<f64>,
    pub ext6_loss: Option<f64>,
    pub gw4_rtt: Option<f64>,
    pub gw6_rtt: Option<f64>,
    pub ext4_rtt: Option<f64>,
    pub ext6_rtt: Option<f64>,
    pub drops: Option<f64>,
}

/// One-minute dynamic-core host metrics written to `host-cpu.rrd`.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostSample {
    pub overall_cpu: Option<f64>,
    pub core_cpu: Vec<Option<f64>>,
    pub mem_used: Option<f64>,
}

/// One-minute detailed host CPU, thread, and memory breakdown written to `host-system.rrd`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RrdSystemSample {
    pub user: Option<f64>,
    pub nice: Option<f64>,
    pub system: Option<f64>,
    pub interrupt: Option<f64>,
    pub threads: Option<f64>,
    pub mem_active: Option<f64>,
    pub mem_inactive: Option<f64>,
    pub mem_free: Option<f64>,
    pub mem_cached: Option<f64>,
    pub mem_unreclaimable: Option<f64>,
}

/// One-minute DNS metrics written to `dns.rrd`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DnsSample {
    pub fail_pct: Option<f64>,
    pub udp_drops: Option<f64>,
    pub send_errors: Option<f64>,
}

/// One-minute gateway daemon metrics written to `mwan-daemon.rrd`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DaemonSample {
    pub dp_flows_offloaded: Option<f64>,
    pub dp_flows_software: Option<f64>,
    pub sw_pps: Option<f64>,
    pub chip_share_pct: Option<f64>,
    pub temp_c: Option<f64>,
    pub bgp_established: Option<f64>,
}

impl DaemonSample {
    /// Extract RRD-storable daemon metrics from a `DaemonSnapshot`.
    pub fn from_snapshot(snapshot: &DaemonSnapshot) -> Self {
        let card = snapshot
            .card_metrics
            .as_ref()
            .filter(|metrics| metrics.available);
        let bgp_established = snapshot
            .bgp
            .as_ref()
            .map(|bgp| bgp.peers.iter().filter(|peer| peer.established).count() as f64);
        Self {
            dp_flows_offloaded: card.map(|metrics| metrics.dp_flows_offloaded as f64),
            dp_flows_software: card.map(|metrics| metrics.dp_flows_software as f64),
            sw_pps: card.map(|metrics| metrics.sw_packets_per_sec as f64),
            chip_share_pct: card.map(|metrics| f64::from(metrics.chip_share_percent)),
            temp_c: card
                .and_then(|metrics| metrics.temperature_millicelsius)
                .map(|mc| f64::from(mc) / 1000.0),
            bgp_established,
        }
    }
}

/// One per-target ICMP probe summary exported over OTLP.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpProbeMetric {
    pub wan: String,
    pub target: String,
    pub ip_family: String,
    pub internal: bool,
    pub loss_ratio: Option<f64>,
    pub rtt_avg_ms: Option<f64>,
    pub rtt_min_ms: Option<f64>,
    pub rtt_max_ms: Option<f64>,
    pub sent: u32,
    pub lost: u32,
    pub not_sent: u32,
    pub failed: u32,
}

/// One verified per-device traffic byte total exported over OTLP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpDeviceTrafficMetric {
    pub wan: String,
    pub device_mac: String,
    pub hostname: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// One completed minute's monitoring metrics ready for OTLP/HTTP JSON export.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OtlpMinuteBatch {
    pub timestamp_secs: i64,
    pub hostname: String,
    pub probes: Vec<OtlpProbeMetric>,
    pub wans: BTreeMap<String, WanSample>,
    pub host: Option<HostSample>,
    pub system: Option<RrdSystemSample>,
    pub dns: Option<DnsSample>,
    pub dns_attempts: u32,
    pub dns_failures: u32,
    pub conntrack_count: Option<u64>,
    pub softnet_drops: Option<u64>,
    pub device_traffic: Vec<OtlpDeviceTrafficMetric>,
}

fn kv_str(key: &str, value: &str) -> serde_json::Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

fn kv_bool(key: &str, value: bool) -> serde_json::Value {
    json!({ "key": key, "value": { "boolValue": value } })
}

fn gauge_f64(
    name: &str,
    unit: &str,
    time_unix_nano: String,
    value: f64,
    attributes: Vec<serde_json::Value>,
) -> serde_json::Value {
    json!({
        "name": name,
        "unit": unit,
        "gauge": {
            "dataPoints": [{
                "timeUnixNano": time_unix_nano,
                "asDouble": value,
                "attributes": attributes,
            }]
        }
    })
}

fn gauge_i64(
    name: &str,
    unit: &str,
    time_unix_nano: String,
    value: i64,
    attributes: Vec<serde_json::Value>,
) -> serde_json::Value {
    json!({
        "name": name,
        "unit": unit,
        "gauge": {
            "dataPoints": [{
                "timeUnixNano": time_unix_nano,
                "asInt": value.to_string(),
                "attributes": attributes,
            }]
        }
    })
}

/// Serialize `batch` into an OTLP/HTTP JSON `ExportMetricsServiceRequest` document.
pub fn build_otlp_payload(cfg: &MetricsConfig, batch: &OtlpMinuteBatch) -> serde_json::Value {
    let service_name = cfg
        .service_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mwan-monitoring");
    let time_ns = (batch.timestamp_secs.max(0) as u128 * 1_000_000_000).to_string();
    let mut metrics = Vec::new();

    for probe in &batch.probes {
        let attrs = vec![
            kv_str("wan", &probe.wan),
            kv_str("target", &probe.target),
            kv_str("ip_family", &probe.ip_family),
            kv_bool("internal", probe.internal),
        ];
        if let Some(loss) = probe.loss_ratio {
            metrics.push(gauge_f64(
                "mwan.probe.loss_ratio",
                "1",
                time_ns.clone(),
                loss,
                attrs.clone(),
            ));
        }
        if let Some(avg) = probe.rtt_avg_ms {
            metrics.push(gauge_f64(
                "mwan.probe.rtt_avg_ms",
                "ms",
                time_ns.clone(),
                avg,
                attrs.clone(),
            ));
        }
        if let Some(min) = probe.rtt_min_ms {
            metrics.push(gauge_f64(
                "mwan.probe.rtt_min_ms",
                "ms",
                time_ns.clone(),
                min,
                attrs.clone(),
            ));
        }
        if let Some(max) = probe.rtt_max_ms {
            metrics.push(gauge_f64(
                "mwan.probe.rtt_max_ms",
                "ms",
                time_ns.clone(),
                max,
                attrs.clone(),
            ));
        }
        metrics.push(gauge_i64(
            "mwan.probe.sent",
            "{probe}",
            time_ns.clone(),
            i64::from(probe.sent),
            attrs.clone(),
        ));
        metrics.push(gauge_i64(
            "mwan.probe.lost",
            "{probe}",
            time_ns.clone(),
            i64::from(probe.lost),
            attrs.clone(),
        ));
        metrics.push(gauge_i64(
            "mwan.probe.not_sent",
            "{probe}",
            time_ns.clone(),
            i64::from(probe.not_sent),
            attrs.clone(),
        ));
        metrics.push(gauge_i64(
            "mwan.probe.failed",
            "{probe}",
            time_ns.clone(),
            i64::from(probe.failed),
            attrs,
        ));
    }

    if let Some(dns) = &batch.dns {
        metrics.push(gauge_i64(
            "mwan.dns.attempts",
            "{query}",
            time_ns.clone(),
            i64::from(batch.dns_attempts),
            Vec::new(),
        ));
        metrics.push(gauge_i64(
            "mwan.dns.failures",
            "{query}",
            time_ns.clone(),
            i64::from(batch.dns_failures),
            Vec::new(),
        ));
        if let Some(udp_drops) = dns.udp_drops {
            metrics.push(gauge_f64(
                "mwan.dns.udp_drops",
                "{packet}",
                time_ns.clone(),
                udp_drops,
                Vec::new(),
            ));
        }
        if let Some(send_errors) = dns.send_errors {
            metrics.push(gauge_f64(
                "mwan.dns.send_errors",
                "{error}",
                time_ns.clone(),
                send_errors,
                Vec::new(),
            ));
        }
    }

    for (wan, sample) in &batch.wans {
        let attrs = vec![kv_str("wan", wan)];
        if let Some(rx) = sample.rx_bps {
            metrics.push(gauge_f64(
                "mwan.wan.rx_bps",
                "bit/s",
                time_ns.clone(),
                rx,
                attrs.clone(),
            ));
        }
        if let Some(tx) = sample.tx_bps {
            metrics.push(gauge_f64(
                "mwan.wan.tx_bps",
                "bit/s",
                time_ns.clone(),
                tx,
                attrs.clone(),
            ));
        }
        if let Some(drops) = sample.drops {
            metrics.push(gauge_f64(
                "mwan.wan.interface_drops",
                "{packet}",
                time_ns.clone(),
                drops,
                attrs,
            ));
        }
    }

    if let Some(host) = &batch.host {
        if let Some(cpu) = host.overall_cpu {
            metrics.push(gauge_f64(
                "mwan.host.cpu_pct",
                "%",
                time_ns.clone(),
                cpu,
                Vec::new(),
            ));
        }
        for (idx, val) in host.core_cpu.iter().enumerate() {
            if let Some(pct) = val {
                metrics.push(gauge_f64(
                    "mwan.host.cpu_core_pct",
                    "%",
                    time_ns.clone(),
                    *pct,
                    vec![kv_str("core", &format!("cpu{idx}"))],
                ));
            }
        }
        if let Some(mem) = host.mem_used {
            metrics.push(gauge_f64(
                "mwan.host.mem_used_pct",
                "%",
                time_ns.clone(),
                mem,
                Vec::new(),
            ));
        }
    }

    if let Some(sys) = &batch.system {
        for (name, unit, value) in [
            ("mwan.host.cpu_user_pct", "%", sys.user),
            ("mwan.host.cpu_nice_pct", "%", sys.nice),
            ("mwan.host.cpu_system_pct", "%", sys.system),
            ("mwan.host.cpu_interrupt_pct", "%", sys.interrupt),
            ("mwan.host.threads", "{thread}", sys.threads),
            ("mwan.host.mem_active_pct", "%", sys.mem_active),
            ("mwan.host.mem_inactive_pct", "%", sys.mem_inactive),
            ("mwan.host.mem_free_pct", "%", sys.mem_free),
            ("mwan.host.mem_cached_pct", "%", sys.mem_cached),
            (
                "mwan.host.mem_unreclaimable_pct",
                "%",
                sys.mem_unreclaimable,
            ),
        ] {
            if let Some(val) = value {
                metrics.push(gauge_f64(name, unit, time_ns.clone(), val, Vec::new()));
            }
        }
    }

    if let Some(ct) = batch.conntrack_count {
        metrics.push(gauge_i64(
            "mwan.host.conntrack_count",
            "{entry}",
            time_ns.clone(),
            i64::try_from(ct).unwrap_or(i64::MAX),
            Vec::new(),
        ));
    }
    if let Some(softnet) = batch.softnet_drops {
        metrics.push(gauge_i64(
            "mwan.host.softnet_drops",
            "{packet}",
            time_ns.clone(),
            i64::try_from(softnet).unwrap_or(i64::MAX),
            Vec::new(),
        ));
    }

    if cfg.export_device_traffic {
        for dev in &batch.device_traffic {
            let attrs = vec![
                kv_str("wan", &dev.wan),
                kv_str("device_mac", &dev.device_mac),
                kv_str("hostname", &dev.hostname),
            ];
            metrics.push(gauge_i64(
                "mwan.traffic.device_rx_bytes",
                "By",
                time_ns.clone(),
                i64::try_from(dev.rx_bytes).unwrap_or(i64::MAX),
                attrs.clone(),
            ));
            metrics.push(gauge_i64(
                "mwan.traffic.device_tx_bytes",
                "By",
                time_ns.clone(),
                i64::try_from(dev.tx_bytes).unwrap_or(i64::MAX),
                attrs,
            ));
        }
    }

    let mut resource_attrs = vec![kv_str("service.name", service_name)];
    if !batch.hostname.is_empty() {
        resource_attrs.push(kv_str("host.name", &batch.hostname));
    }

    json!({
        "resourceMetrics": [{
            "resource": { "attributes": resource_attrs },
            "scopeMetrics": [{
                "scope": { "name": "goodkind.io/mwan/monitoring" },
                "metrics": metrics,
            }]
        }]
    })
}

/// Resolve the full `/v1/metrics` URL from `endpoint` and `insecure`.
pub fn otlp_metrics_url(endpoint: &str, insecure: bool) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let base = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else if insecure {
        format!("http://{trimmed}")
    } else {
        format!("https://{trimmed}")
    };
    if base.ends_with("/v1/metrics") {
        base
    } else {
        format!("{base}/v1/metrics")
    }
}

/// Single echo probe request passed to a `ProbeTransport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeRequest {
    pub wan: String,
    pub interface_name: String,
    pub target_label: String,
    pub destination: IpAddr,
    pub kind: ProbeKind,
    pub sequence: u64,
    pub timeout: Duration,
}

/// Clock source supplying UTC wall-clock time and monotonic seconds.
pub trait Clock: Send + Sync {
    fn now_utc(&self) -> DateTime<Utc>;
    fn monotonic_secs(&self) -> Result<u64>;
}

/// Host runtime environment facts needed by monitoring workers.
pub trait PlatformEnv: Send + Sync {
    fn hostname(&self) -> String;
    fn boot_id(&self) -> String;
    fn core_count(&self) -> usize;
}

/// Source of active WAN provider definitions and interface mappings.
pub trait WanSource: Send {
    fn providers(&mut self) -> Result<Vec<ProviderInfo>>;
}

/// Source of gateway daemon telemetry snapshots.
pub trait TelemetrySource: Send {
    fn poll_telemetry(&mut self) -> Result<Option<DaemonSnapshot>>;
}

/// Combined gateway daemon client providing both WAN provider status and telemetry.
pub trait DaemonMetricsClient: Send {
    fn providers(&mut self) -> Result<Vec<ProviderInfo>>;
    fn poll_telemetry(&mut self) -> Result<Option<DaemonSnapshot>>;
}

/// Manager for process and thread cgroup v2 resource confinement.
pub trait CgroupManager: Send + Sync {
    fn confine(&self, limit_bytes: u64) -> Result<()>;
    fn join(&self, subgroup: Subgroup, limits: &LimitsConfig) -> Result<()>;
    fn limit_thread(&self, name: &str, cpu_max: &str) -> Result<()>;
}

/// No-op cgroup manager used when `platform.cgroup_mode = "none"`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCgroupManager;

impl CgroupManager for NoopCgroupManager {
    fn confine(&self, _limit_bytes: u64) -> Result<()> {
        Ok(())
    }

    fn join(&self, _subgroup: Subgroup, _limits: &LimitsConfig) -> Result<()> {
        Ok(())
    }

    fn limit_thread(&self, _name: &str, _cpu_max: &str) -> Result<()> {
        Ok(())
    }
}

/// Source of LAN prefixes, router addresses, and client IP-to-MAC bindings.
pub trait ClientIdentitySource: Send + Sync {
    fn read(&self, now: DateTime<Utc>) -> Result<ClientIdentitySnapshot>;
}

/// Active ICMP echo and DNS probe transport.
pub trait ProbeTransport: Send {
    fn send_echo(&mut self, request: &ProbeRequest) -> Result<Outcome>;
    fn resolve_dns(&mut self, name: &str, timeout: Duration) -> Result<(bool, bool)>;
}

/// Kernel conntrack flow and WAN uplink counter reader.
pub trait NetfilterCounters: Send {
    fn read_wan_uplinks(
        &mut self,
        providers: &[ProviderInfo],
    ) -> Result<HashMap<String, WanUplink>>;
    fn poll_flows(&mut self) -> Result<Vec<Flow>>;
}

/// Time-series history storage port implemented by RRD backends and in-memory fakes.
pub trait HistoryStore: Send + Sync {
    fn record_wan(&self, wan: &str, timestamp: i64, sample: &WanSample) -> Result<()>;
    fn record_host(&self, timestamp: i64, sample: &HostSample) -> Result<()>;
    fn record_system(&self, timestamp: i64, sample: &RrdSystemSample) -> Result<()>;
    fn record_dns(&self, timestamp: i64, sample: &DnsSample) -> Result<()>;
    fn record_daemon(&self, timestamp: i64, sample: &DaemonSample) -> Result<()>;

    fn fetch_wan(
        &self,
        wan: &str,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<Option<BTreeMap<String, Series>>>;
    fn fetch_host(
        &self,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<Option<BTreeMap<String, Series>>>;
    fn fetch_system(
        &self,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<Option<BTreeMap<String, Series>>>;
    fn fetch_dns(
        &self,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<Option<BTreeMap<String, Series>>>;
    fn fetch_daemon(
        &self,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<Option<BTreeMap<String, Series>>>;
}

/// Outbound mail delivery port.
pub trait MailSender: Send + Sync {
    fn send_message(
        &self,
        to_override: Option<&str>,
        subject: &str,
        blocks: &[Block],
        files: &[PathBuf],
    ) -> Result<()>;
}

/// OTLP metrics export port.
pub trait OtlpExporter: Send + Sync {
    fn export_minute(&self, batch: &OtlpMinuteBatch) -> Result<()>;
}

/// Extension hooks allowing embedded callers to customize or extend daily summary emails.
pub trait ReportHooks {
    /// Optionally replace the entire daily report composition with a custom builder.
    fn compose_daily(&self, _ctx: &DailyReportContext<'_>) -> Option<Result<PreparedEmailBytes>> {
        None
    }

    /// Optionally append host-specific blocks after the configured `daily_report.sections`.
    fn extra_daily_blocks(&self, _ctx: &DailyReportContext<'_>) -> Result<Vec<Block>> {
        Ok(Vec::new())
    }
}

/// Default empty `ReportHooks` implementation used by standalone `mwan-monitoring`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultReportHooks;

impl ReportHooks for DefaultReportHooks {}

#[cfg(test)]
pub mod test_fakes {
    use super::*;
    use std::sync::Mutex;

    type SeriesExtractor<T> = (&'static str, fn(&T) -> Option<f64>);

    /// Pure in-memory `HistoryStore` fake for deterministic unit tests.
    #[derive(Debug, Default)]
    pub struct InMemoryHistoryStore {
        wans: Mutex<BTreeMap<String, Vec<(i64, WanSample)>>>,
        host: Mutex<Vec<(i64, HostSample)>>,
        system: Mutex<Vec<(i64, RrdSystemSample)>>,
        dns: Mutex<Vec<(i64, DnsSample)>>,
        daemon: Mutex<Vec<(i64, DaemonSample)>>,
    }

    impl InMemoryHistoryStore {
        pub fn new() -> Self {
            Self::default()
        }

        fn build_series<T>(
            rows: &[(i64, T)],
            start: i64,
            end: i64,
            specs: &[SeriesExtractor<T>],
        ) -> BTreeMap<String, Series> {
            let filtered: Vec<&(i64, T)> = rows
                .iter()
                .filter(|(ts, _)| *ts >= start && *ts <= end)
                .collect();
            let timestamps: Vec<i64> = filtered.iter().map(|(ts, _)| *ts).collect();
            let mut out = BTreeMap::new();
            for &(name, extract) in specs {
                let values = filtered.iter().map(|(_, item)| extract(item)).collect();
                out.insert(
                    name.to_owned(),
                    Series {
                        timestamps: timestamps.clone(),
                        values,
                    },
                );
            }
            out
        }
    }

    impl HistoryStore for InMemoryHistoryStore {
        fn record_wan(&self, wan: &str, timestamp: i64, sample: &WanSample) -> Result<()> {
            let mut guard = self
                .wans
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned wans lock"))?;
            guard
                .entry(wan.to_owned())
                .or_default()
                .push((timestamp, *sample));
            Ok(())
        }

        fn record_host(&self, timestamp: i64, sample: &HostSample) -> Result<()> {
            let mut guard = self
                .host
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned host lock"))?;
            guard.push((timestamp, sample.clone()));
            Ok(())
        }

        fn record_system(&self, timestamp: i64, sample: &RrdSystemSample) -> Result<()> {
            let mut guard = self
                .system
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned system lock"))?;
            guard.push((timestamp, *sample));
            Ok(())
        }

        fn record_dns(&self, timestamp: i64, sample: &DnsSample) -> Result<()> {
            let mut guard = self
                .dns
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned dns lock"))?;
            guard.push((timestamp, *sample));
            Ok(())
        }

        fn record_daemon(&self, timestamp: i64, sample: &DaemonSample) -> Result<()> {
            let mut guard = self
                .daemon
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned daemon lock"))?;
            guard.push((timestamp, *sample));
            Ok(())
        }

        fn fetch_wan(
            &self,
            wan: &str,
            _cf: &str,
            start: i64,
            end: i64,
            _step: u64,
        ) -> Result<Option<BTreeMap<String, Series>>> {
            let guard = self
                .wans
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned wans lock"))?;
            let Some(rows) = guard.get(wan) else {
                return Ok(None);
            };
            Ok(Some(Self::build_series(
                rows,
                start,
                end,
                &[
                    ("rx_bps", |s| s.rx_bps),
                    ("tx_bps", |s| s.tx_bps),
                    ("gw4_loss", |s| s.gw4_loss),
                    ("gw6_loss", |s| s.gw6_loss),
                    ("ext4_loss", |s| s.ext4_loss),
                    ("ext6_loss", |s| s.ext6_loss),
                    ("gw4_rtt", |s| s.gw4_rtt),
                    ("gw6_rtt", |s| s.gw6_rtt),
                    ("ext4_rtt", |s| s.ext4_rtt),
                    ("ext6_rtt", |s| s.ext6_rtt),
                    ("drops", |s| s.drops),
                ],
            )))
        }

        fn fetch_host(
            &self,
            _cf: &str,
            start: i64,
            end: i64,
            _step: u64,
        ) -> Result<Option<BTreeMap<String, Series>>> {
            let guard = self
                .host
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned host lock"))?;
            if guard.is_empty() {
                return Ok(None);
            }
            let filtered: Vec<&(i64, HostSample)> = guard
                .iter()
                .filter(|(ts, _)| *ts >= start && *ts <= end)
                .collect();
            let timestamps: Vec<i64> = filtered.iter().map(|(ts, _)| *ts).collect();
            let max_cores = filtered
                .iter()
                .map(|(_, s)| s.core_cpu.len())
                .max()
                .unwrap_or(0);
            let mut out = BTreeMap::new();
            out.insert(
                "overall_cpu".to_owned(),
                Series {
                    timestamps: timestamps.clone(),
                    values: filtered.iter().map(|(_, s)| s.overall_cpu).collect(),
                },
            );
            for core in 0..max_cores {
                out.insert(
                    format!("cpu{core}"),
                    Series {
                        timestamps: timestamps.clone(),
                        values: filtered
                            .iter()
                            .map(|(_, s)| s.core_cpu.get(core).copied().flatten())
                            .collect(),
                    },
                );
            }
            out.insert(
                "mem_used".to_owned(),
                Series {
                    timestamps,
                    values: filtered.iter().map(|(_, s)| s.mem_used).collect(),
                },
            );
            Ok(Some(out))
        }

        fn fetch_system(
            &self,
            _cf: &str,
            start: i64,
            end: i64,
            _step: u64,
        ) -> Result<Option<BTreeMap<String, Series>>> {
            let guard = self
                .system
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned system lock"))?;
            if guard.is_empty() {
                return Ok(None);
            }
            Ok(Some(Self::build_series(
                &guard,
                start,
                end,
                &[
                    ("user", |s| s.user),
                    ("nice", |s| s.nice),
                    ("system", |s| s.system),
                    ("interrupt", |s| s.interrupt),
                    ("threads", |s| s.threads),
                    ("mem_active", |s| s.mem_active),
                    ("mem_inactive", |s| s.mem_inactive),
                    ("mem_free", |s| s.mem_free),
                    ("mem_cached", |s| s.mem_cached),
                    ("mem_unreclaimable", |s| s.mem_unreclaimable),
                ],
            )))
        }

        fn fetch_dns(
            &self,
            _cf: &str,
            start: i64,
            end: i64,
            _step: u64,
        ) -> Result<Option<BTreeMap<String, Series>>> {
            let guard = self
                .dns
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned dns lock"))?;
            if guard.is_empty() {
                return Ok(None);
            }
            Ok(Some(Self::build_series(
                &guard,
                start,
                end,
                &[
                    ("fail_pct", |s| s.fail_pct),
                    ("udp_drops", |s| s.udp_drops),
                    ("send_errors", |s| s.send_errors),
                ],
            )))
        }

        fn fetch_daemon(
            &self,
            _cf: &str,
            start: i64,
            end: i64,
            _step: u64,
        ) -> Result<Option<BTreeMap<String, Series>>> {
            let guard = self
                .daemon
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned daemon lock"))?;
            if guard.is_empty() {
                return Ok(None);
            }
            Ok(Some(Self::build_series(
                &guard,
                start,
                end,
                &[
                    ("dp_flows_offloaded", |s| s.dp_flows_offloaded),
                    ("dp_flows_software", |s| s.dp_flows_software),
                    ("sw_pps", |s| s.sw_pps),
                    ("chip_share_pct", |s| s.chip_share_pct),
                    ("temp_c", |s| s.temp_c),
                    ("bgp_established", |s| s.bgp_established),
                ],
            )))
        }
    }
}
