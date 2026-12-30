//! Central TOML configuration loader and validator for `mwan-monitoring`.

use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use serde::Deserialize;
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::path::Path;
use std::path::PathBuf;

/// Environment variable overriding the default monitoring configuration path.
pub const CONFIG_ENV_VAR: &str = "MWAN_MONITORING_CONFIG";

/// Default filesystem path for the monitoring TOML configuration.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/mwan/monitoring.toml";

/// Top-level monitoring configuration loaded from a single TOML document.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub platform: PlatformConfig,
    pub source: SourceConfig,
    pub storage: StorageConfig,
    pub probe: ProbeConfig,
    pub traffic: TrafficConfig,
    pub alerts: AlertsConfig,
    pub mail: MailConfig,
    pub limits: LimitsConfig,
    #[serde(default)]
    pub daily_report: DailyReportConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
}

/// Platform backend selectors for cgroup confinement and client identity resolution.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformConfig {
    pub cgroup_mode: CgroupMode,
    pub identity_mode: IdentityMode,
}

/// Supported cgroup managers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CgroupMode {
    Systemd,
    Procd,
    None,
}

/// Supported client identity sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityMode {
    Netlink,
    Dnsmasq,
}

/// WAN provider and daemon telemetry source settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub mode: SourceMode,
    pub socket_path: Option<PathBuf>,
    pub tcp_addr: Option<String>,
    pub poll_interval_secs: u64,
    #[serde(default)]
    pub wans: Vec<StaticWanConfig>,
}

/// Supported WAN and telemetry source modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum SourceMode {
    #[serde(rename = "mwan-daemon")]
    MwanDaemon,
    #[serde(rename = "static")]
    Static,
}

/// Static WAN interface definition used when `source.mode = "static"`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticWanConfig {
    pub name: String,
    pub interface: Option<String>,
}

/// Persistent and runtime storage directory paths.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub rrd_dir: PathBuf,
    /// Optional directory for rotating minute journals (`loss-minute-*.jsonl`).
    /// Defaults to `state_dir` when omitted.
    #[serde(default)]
    pub journal_dir: Option<PathBuf>,
    /// Optional directory for traffic history (`traffic-raw.hours/`).
    /// Defaults to `state_dir` when omitted.
    #[serde(default)]
    pub traffic_dir: Option<PathBuf>,
    /// Optional directory for temporary report PNGs and staging files.
    /// Defaults to `runtime_dir` when omitted.
    #[serde(default)]
    pub work_dir: Option<PathBuf>,
    /// Minimum seconds between persistent state checkpoints when not writing directly on every minute.
    #[serde(default = "default_checkpoint_interval_secs")]
    pub checkpoint_interval_secs: u64,
}

const fn default_checkpoint_interval_secs() -> u64 {
    900
}

impl StorageConfig {
    /// Return the directory for rotating minute journals.
    pub fn journal_dir(&self) -> &Path {
        self.journal_dir.as_deref().unwrap_or(&self.state_dir)
    }

    /// Return the directory for traffic attribution history.
    pub fn traffic_dir(&self) -> &Path {
        self.traffic_dir.as_deref().unwrap_or(&self.state_dir)
    }

    /// Return the directory for temporary report PNGs and work files.
    pub fn work_dir(&self) -> &Path {
        self.work_dir.as_deref().unwrap_or(&self.runtime_dir)
    }
}

/// Selectable, composable sections for the daily summary email.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DailySection {
    PingStrip,
    IncidentSummary,
    MonitoringGaps,
    CpuThreads,
    MemoryBreakdown,
    DataUsageChart,
    DataUsageTable,
    WanThroughput,
    LatencyChart,
    PacketLossChart,
    CpuRamChart,
    DeviceTrafficChart,
    TopTalkers,
    TopDestinations,
    MinuteSummary,
    RouterCounters,
    MwanOffload,
    MwanTelemetry,
}

/// Table layout for the daily data usage summary block.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageTableStyle {
    /// One row per WAN with columns for 24h, 7d, 30d, and month-to-date.
    #[default]
    PerWan,
    /// One row per time period (`Last 24 hours`, `Last 7 days`, `Last 30 days`, `Month to date`).
    PerPeriod,
}

/// Declarative composition and labeling options for the daily summary email.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DailyReportConfig {
    /// Optional host label prefixed to host-level chart titles (for example, `BerylAX`).
    #[serde(default)]
    pub host_label: Option<String>,
    /// Optional subject prefix before the formatted date (for example, `berylax daily network summary`).
    #[serde(default)]
    pub subject_prefix: Option<String>,
    /// Table layout for the data usage summary section.
    #[serde(default)]
    pub usage_table_style: UsageTableStyle,
    /// Ordered list of generic sections included in the daily summary email.
    #[serde(default = "default_daily_sections")]
    pub sections: Vec<DailySection>,
}

/// Default upgraded daily summary section order for standalone `mwan-monitoring` hosts.
pub fn default_daily_sections() -> Vec<DailySection> {
    vec![
        DailySection::PingStrip,
        DailySection::IncidentSummary,
        DailySection::MonitoringGaps,
        DailySection::CpuThreads,
        DailySection::MemoryBreakdown,
        DailySection::DataUsageChart,
        DailySection::DataUsageTable,
        DailySection::WanThroughput,
        DailySection::DeviceTrafficChart,
        DailySection::TopTalkers,
        DailySection::TopDestinations,
        DailySection::MinuteSummary,
        DailySection::RouterCounters,
        DailySection::MwanOffload,
        DailySection::MwanTelemetry,
    ]
}

impl Default for DailyReportConfig {
    fn default() -> Self {
        Self {
            host_label: None,
            subject_prefix: None,
            usage_table_style: UsageTableStyle::PerWan,
            sections: default_daily_sections(),
        }
    }
}

/// Active latency and reachability probe configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeConfig {
    pub targets: Vec<ProbeTargetConfig>,
    pub dns_name: String,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub slow_ms: u64,
}

/// Individual probe target entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeTargetConfig {
    pub label: String,
    pub kind: ProbeTargetKind,
    pub v4: Option<String>,
    pub v6: Option<String>,
}

/// Role classification for a probe target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeTargetKind {
    Gateway,
    External,
    Internal,
}

/// Traffic accounting and client identity settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficConfig {
    pub enabled: bool,
    #[serde(default)]
    pub internal_interfaces: Vec<String>,
    pub sample_interval_secs: u64,
    pub max_link_mbps: u64,
    pub offload_delay_secs: u64,
    pub dhcp_leases_path: Option<PathBuf>,
}

/// Optional OTLP/HTTP metrics export configuration matching `mwan-daemon`'s `[metrics]` table.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// OTLP/HTTP base endpoint (for example `http://127.0.0.1:4318`). Empty or omitted disables export.
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// Allow plaintext `http://` OTLP endpoints when true.
    #[serde(default)]
    pub otlp_insecure: bool,
    /// Optional `service.name` resource attribute (defaults to `"mwan-monitoring"`).
    #[serde(default)]
    pub service_name: Option<String>,
    /// Emit verified per-device traffic byte metrics to OTLP when true.
    #[serde(default)]
    pub export_device_traffic: bool,
}

impl MetricsConfig {
    /// Return the trimmed OTLP endpoint when export is enabled.
    pub fn active_otlp_endpoint(&self) -> Option<&str> {
        self.otlp_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

/// Outage detection and daily summary schedule settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsConfig {
    pub boot_grace_secs: u64,
    pub window_mins: usize,
    pub recover_secs: u64,
    #[serde(default = "default_daily_summary_hour")]
    pub daily_summary_hour: u8,
    pub timezone: String,
}

const fn default_daily_summary_hour() -> u8 {
    20
}

/// Mail delivery tool and credential file paths.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailConfig {
    pub sendmail_path: PathBuf,
    pub api_key_file: PathBuf,
    pub recipients_file: PathBuf,
    pub caller: String,
}

/// Cgroup memory and CPU limits for monitoring workers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    pub monitor_mib: u64,
    pub health_mib: u64,
    pub report_mib: u64,
    pub health_cpu_max: String,
    pub report_cpu_max: String,
    pub address_cpu_max: String,
    pub traffic_cpu_max: String,
}

impl LimitsConfig {
    /// Convert the process-wide memory limit from MiB to bytes.
    pub fn monitor_bytes(&self) -> u64 {
        self.monitor_mib.saturating_mul(1024 * 1024)
    }

    /// Convert the health worker memory limit from MiB to bytes.
    pub fn health_bytes(&self) -> u64 {
        self.health_mib.saturating_mul(1024 * 1024)
    }

    /// Convert the report worker memory limit from MiB to bytes.
    pub fn report_bytes(&self) -> u64 {
        self.report_mib.saturating_mul(1024 * 1024)
    }
}

impl Config {
    /// Load and validate a monitoring configuration file from `path`.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("read monitoring config {}", path.display()))?;
        Self::parse_str(&raw).with_context(|| format!("invalid config in {}", path.display()))
    }

    /// Load configuration from `MWAN_MONITORING_CONFIG` or `/etc/mwan/monitoring.toml`.
    pub fn load_default() -> Result<Self> {
        let path = match env::var_os(CONFIG_ENV_VAR) {
            Some(value) => {
                ensure!(
                    !value.is_empty(),
                    "{CONFIG_ENV_VAR} is set to an empty path"
                );
                PathBuf::from(value)
            }
            None => PathBuf::from(DEFAULT_CONFIG_PATH),
        };
        Self::load(&path)
    }

    /// Parse and validate a TOML configuration document from memory.
    pub fn parse_str(input: &str) -> Result<Self> {
        let config: Self = toml::from_str(input).context("parse TOML configuration")?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        self.validate_source()?;
        self.validate_storage()?;
        self.validate_probe()?;
        self.validate_traffic()?;
        self.validate_alerts()?;
        self.validate_mail()?;
        self.validate_limits()?;
        Ok(())
    }

    fn validate_source(&self) -> Result<()> {
        ensure!(
            self.source.poll_interval_secs > 0,
            "source.poll_interval_secs must be greater than zero"
        );
        match self.source.mode {
            SourceMode::MwanDaemon => {
                #[cfg(not(feature = "grpc"))]
                {
                    bail!(
                        "source.mode = \"mwan-daemon\" requires building mwan-monitoring with the grpc feature"
                    );
                }

                #[cfg(feature = "grpc")]
                {
                    let has_socket = self
                        .source
                        .socket_path
                        .as_ref()
                        .is_some_and(|path| !path.as_os_str().is_empty());
                    let has_tcp = self
                        .source
                        .tcp_addr
                        .as_deref()
                        .is_some_and(|addr| !addr.trim().is_empty());
                    ensure!(
                        has_socket || has_tcp,
                        "source.mode = \"mwan-daemon\" requires source.socket_path or source.tcp_addr"
                    );
                }
            }
            SourceMode::Static => {
                ensure!(
                    !self.source.wans.is_empty(),
                    "source.mode = \"static\" requires at least one entry in source.wans"
                );
                for (index, wan) in self.source.wans.iter().enumerate() {
                    ensure!(
                        !wan.name.trim().is_empty(),
                        "source.wans[{index}].name must not be empty"
                    );
                    let iface = wan.interface.as_deref().unwrap_or("").trim();
                    ensure!(
                        !iface.is_empty(),
                        "source.wans[{index}].interface must be set and non-empty for static WANs"
                    );
                }
            }
        }
        Ok(())
    }

    fn validate_storage(&self) -> Result<()> {
        ensure!(
            !self.storage.state_dir.as_os_str().is_empty(),
            "storage.state_dir must not be empty"
        );
        ensure!(
            !self.storage.runtime_dir.as_os_str().is_empty(),
            "storage.runtime_dir must not be empty"
        );
        ensure!(
            !self.storage.rrd_dir.as_os_str().is_empty(),
            "storage.rrd_dir must not be empty"
        );
        Ok(())
    }

    fn validate_probe(&self) -> Result<()> {
        ensure!(
            !self.probe.targets.is_empty(),
            "probe.targets must contain at least one target"
        );
        for (index, target) in self.probe.targets.iter().enumerate() {
            ensure!(
                !target.label.trim().is_empty(),
                "probe.targets[{index}].label must not be empty"
            );
            let has_v4 = match target.v4.as_deref() {
                Some(addr) => {
                    addr.parse::<Ipv4Addr>().with_context(|| {
                        format!("probe.targets[{index}].v4 is not a valid IPv4 address: {addr}")
                    })?;
                    true
                }
                None => false,
            };
            let has_v6 = match target.v6.as_deref() {
                Some(addr) => {
                    addr.parse::<Ipv6Addr>().with_context(|| {
                        format!("probe.targets[{index}].v6 is not a valid IPv6 address: {addr}")
                    })?;
                    true
                }
                None => false,
            };
            ensure!(
                has_v4 || has_v6 || target.kind == ProbeTargetKind::Gateway,
                "probe.targets[{index}] must configure v4, v6, or both"
            );
        }
        ensure!(
            !self.probe.dns_name.trim().is_empty(),
            "probe.dns_name must not be empty"
        );
        ensure!(
            self.probe.interval_ms > 0,
            "probe.interval_ms must be greater than zero"
        );
        ensure!(
            self.probe.timeout_ms > 0,
            "probe.timeout_ms must be greater than zero"
        );
        ensure!(
            self.probe.slow_ms > 0,
            "probe.slow_ms must be greater than zero"
        );
        Ok(())
    }

    fn validate_traffic(&self) -> Result<()> {
        ensure!(
            (1..=60).contains(&self.traffic.sample_interval_secs),
            "traffic.sample_interval_secs must be between 1 and 60"
        );
        ensure!(
            self.traffic.max_link_mbps > 0,
            "traffic.max_link_mbps must be greater than zero"
        );
        ensure!(
            self.traffic.offload_delay_secs > 0,
            "traffic.offload_delay_secs must be greater than zero"
        );
        if self.traffic.enabled {
            ensure!(
                !self.traffic.internal_interfaces.is_empty(),
                "traffic.internal_interfaces must not be empty when traffic.enabled is true"
            );
            for (index, iface) in self.traffic.internal_interfaces.iter().enumerate() {
                ensure!(
                    !iface.trim().is_empty(),
                    "traffic.internal_interfaces[{index}] must not be empty"
                );
            }
        }
        if self.platform.identity_mode == IdentityMode::Dnsmasq {
            let has_leases = self
                .traffic
                .dhcp_leases_path
                .as_ref()
                .is_some_and(|path| !path.as_os_str().is_empty());
            ensure!(
                has_leases,
                "platform.identity_mode = \"dnsmasq\" requires traffic.dhcp_leases_path"
            );
        }
        Ok(())
    }

    fn validate_alerts(&self) -> Result<()> {
        ensure!(
            self.alerts.window_mins > 0,
            "alerts.window_mins must be greater than zero"
        );
        ensure!(
            self.alerts.recover_secs > 0,
            "alerts.recover_secs must be greater than zero"
        );
        ensure!(
            self.alerts.daily_summary_hour < 24,
            "alerts.daily_summary_hour must be in 0..24"
        );
        ensure!(
            !self.alerts.timezone.trim().is_empty(),
            "alerts.timezone must not be empty"
        );
        Ok(())
    }

    fn validate_mail(&self) -> Result<()> {
        ensure!(
            !self.mail.sendmail_path.as_os_str().is_empty(),
            "mail.sendmail_path must not be empty"
        );
        ensure!(
            !self.mail.api_key_file.as_os_str().is_empty(),
            "mail.api_key_file must not be empty"
        );
        ensure!(
            !self.mail.recipients_file.as_os_str().is_empty(),
            "mail.recipients_file must not be empty"
        );
        ensure!(
            !self.mail.caller.trim().is_empty(),
            "mail.caller must not be empty"
        );
        Ok(())
    }

    fn validate_limits(&self) -> Result<()> {
        ensure!(
            self.limits.monitor_mib > 0,
            "limits.monitor_mib must be greater than zero"
        );
        ensure!(
            self.limits.health_mib > 0,
            "limits.health_mib must be greater than zero"
        );
        ensure!(
            self.limits.report_mib > 0,
            "limits.report_mib must be greater than zero"
        );
        validate_cpu_max("limits.health_cpu_max", &self.limits.health_cpu_max)?;
        validate_cpu_max("limits.report_cpu_max", &self.limits.report_cpu_max)?;
        validate_cpu_max("limits.address_cpu_max", &self.limits.address_cpu_max)?;
        validate_cpu_max("limits.traffic_cpu_max", &self.limits.traffic_cpu_max)?;
        Ok(())
    }
}

fn validate_cpu_max(field: &str, value: &str) -> Result<()> {
    let mut parts = value.split_ascii_whitespace();
    let (Some(quota), Some(period), None) = (parts.next(), parts.next(), parts.next()) else {
        bail!("{field} must have the format \"<quota|max> <period>\", got \"{value}\"");
    };
    if quota != "max" {
        let parsed: u64 = quota
            .parse()
            .with_context(|| format!("{field} quota is not a positive integer: {quota}"))?;
        ensure!(parsed > 0, "{field} quota must be greater than zero");
    }
    let period_val: u64 = period
        .parse()
        .with_context(|| format!("{field} period is not a positive integer: {period}"))?;
    ensure!(period_val > 0, "{field} period must be greater than zero");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MWAN_FIXTURE: &str = r#"
[platform]
cgroup_mode = "systemd"
identity_mode = "netlink"

[source]
mode = "mwan-daemon"
socket_path = "/run/mwan/daemon.sock"
poll_interval_secs = 5

[storage]
state_dir = "/var/lib/mwan-monitoring"
runtime_dir = "/run/mwan-monitoring"
rrd_dir = "/var/lib/mwan-monitoring/rrd"

[probe]
dns_name = "one.one.one.one"
interval_ms = 1000
timeout_ms = 800
slow_ms = 250

[[probe.targets]]
label = "cloudflare"
kind = "external"
v4 = "1.1.1.1"
v6 = "2606:4700:4700::1111"

[traffic]
enabled = true
internal_interfaces = ["lan0", "vlan10"]
sample_interval_secs = 5
max_link_mbps = 10000
offload_delay_secs = 30

[alerts]
boot_grace_secs = 120
window_mins = 5
recover_secs = 60
daily_summary_hour = 8
timezone = "America/Los_Angeles"

[mail]
sendmail_path = "/usr/local/bin/sendmail"
api_key_file = "/etc/mwan/smtp2go.key"
recipients_file = "/etc/mwan/recipients.txt"
caller = "mwan-monitoring"

[limits]
monitor_mib = 128
health_mib = 32
report_mib = 48
health_cpu_max = "10000 50000"
report_cpu_max = "5000 50000"
address_cpu_max = "5000 50000"
traffic_cpu_max = "10000 50000"
"#;

    const OPENWRT_FIXTURE: &str = r#"
[platform]
cgroup_mode = "procd"
identity_mode = "dnsmasq"

[source]
mode = "static"
poll_interval_secs = 5

[[source.wans]]
name = "sonic"
interface = "eth0"

[storage]
state_dir = "/etc/mwan-monitoring"
runtime_dir = "/tmp/mwan-monitoring"
rrd_dir = "/etc/mwan-monitoring/rrd"

[probe]
dns_name = "dns.quad9.net"
interval_ms = 1000
timeout_ms = 900
slow_ms = 200

[[probe.targets]]
label = "opendns"
kind = "external"
v4 = "208.67.222.222"

[traffic]
enabled = true
internal_interfaces = ["eth1"]
sample_interval_secs = 5
max_link_mbps = 1000
offload_delay_secs = 15
dhcp_leases_path = "/tmp/dhcp.leases"

[alerts]
boot_grace_secs = 90
window_mins = 5
recover_secs = 45
daily_summary_hour = 7
timezone = "America/Los_Angeles"

[mail]
sendmail_path = "/usr/local/bin/sendmail"
api_key_file = "/etc/mwan-monitoring/smtp2go.key"
recipients_file = "/etc/mwan-monitoring/recipients"
caller = "openwrt"

[limits]
monitor_mib = 96
health_mib = 32
report_mib = 48
health_cpu_max = "10000 50000"
report_cpu_max = "5000 50000"
address_cpu_max = "5000 50000"
traffic_cpu_max = "10000 50000"
"#;

    #[cfg(feature = "grpc")]
    #[test]
    fn load_valid_mwan_fixture() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("mwan.toml");
        fs::write(&path, MWAN_FIXTURE)?;

        let cfg = Config::load(&path)?;
        assert_eq!(cfg.platform.cgroup_mode, CgroupMode::Systemd);
        assert_eq!(cfg.platform.identity_mode, IdentityMode::Netlink);
        assert_eq!(cfg.source.mode, SourceMode::MwanDaemon);
        assert_eq!(
            cfg.source.socket_path,
            Some(PathBuf::from("/run/mwan/daemon.sock"))
        );
        assert_eq!(cfg.limits.monitor_bytes(), 128 * 1024 * 1024);
        assert_eq!(cfg.limits.health_bytes(), 32 * 1024 * 1024);
        assert_eq!(cfg.limits.report_bytes(), 48 * 1024 * 1024);
        Ok(())
    }

    #[cfg(not(feature = "grpc"))]
    #[test]
    fn reject_mwan_daemon_without_grpc_feature() {
        let err = Config::parse_str(MWAN_FIXTURE).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("grpc"),
            "expected grpc feature error, got: {message}"
        );
    }

    #[test]
    fn load_valid_openwrt_fixture() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("openwrt.toml");
        fs::write(&path, OPENWRT_FIXTURE)?;

        let cfg = Config::load(&path)?;
        assert_eq!(cfg.platform.cgroup_mode, CgroupMode::Procd);
        assert_eq!(cfg.platform.identity_mode, IdentityMode::Dnsmasq);
        assert_eq!(cfg.source.mode, SourceMode::Static);
        assert_eq!(cfg.source.wans.len(), 1);
        assert_eq!(cfg.source.wans[0].name, "sonic");
        assert_eq!(cfg.source.wans[0].interface.as_deref(), Some("eth0"));
        assert_eq!(
            cfg.traffic.dhcp_leases_path,
            Some(PathBuf::from("/tmp/dhcp.leases"))
        );
        Ok(())
    }

    #[test]
    fn reject_missing_required_sections_and_fields() {
        let missing_mail = OPENWRT_FIXTURE.split("[mail]").next().unwrap();
        assert!(Config::parse_str(missing_mail).is_err());

        let missing_leases = OPENWRT_FIXTURE.replace("dhcp_leases_path = \"/tmp/dhcp.leases\"", "");
        let err = Config::parse_str(&missing_leases).unwrap_err();
        assert!(format!("{err:#}").contains("dhcp_leases_path"));
    }

    #[test]
    fn reject_zero_intervals_and_rates() {
        let zero_poll = OPENWRT_FIXTURE.replace("poll_interval_secs = 5", "poll_interval_secs = 0");
        assert!(Config::parse_str(&zero_poll).is_err());

        let zero_timeout = OPENWRT_FIXTURE.replace("timeout_ms = 900", "timeout_ms = 0");
        assert!(Config::parse_str(&zero_timeout).is_err());

        let zero_rate = OPENWRT_FIXTURE.replace("max_link_mbps = 1000", "max_link_mbps = 0");
        assert!(Config::parse_str(&zero_rate).is_err());

        let zero_sample =
            OPENWRT_FIXTURE.replace("sample_interval_secs = 5", "sample_interval_secs = 0");
        assert!(Config::parse_str(&zero_sample).is_err());

        let long_sample =
            OPENWRT_FIXTURE.replace("sample_interval_secs = 5", "sample_interval_secs = 61");
        assert!(Config::parse_str(&long_sample).is_err());

        let min_sample =
            OPENWRT_FIXTURE.replace("sample_interval_secs = 5", "sample_interval_secs = 1");
        assert_eq!(
            Config::parse_str(&min_sample)
                .unwrap()
                .traffic
                .sample_interval_secs,
            1
        );

        let max_sample =
            OPENWRT_FIXTURE.replace("sample_interval_secs = 5", "sample_interval_secs = 60");
        assert_eq!(
            Config::parse_str(&max_sample)
                .unwrap()
                .traffic
                .sample_interval_secs,
            60
        );

        let zero_cpu = OPENWRT_FIXTURE.replace(
            "health_cpu_max = \"10000 50000\"",
            "health_cpu_max = \"0 50000\"",
        );
        assert!(Config::parse_str(&zero_cpu).is_err());

        let zero_traffic_cpu = OPENWRT_FIXTURE.replace(
            "traffic_cpu_max = \"10000 50000\"",
            "traffic_cpu_max = \"0 50000\"",
        );
        assert!(Config::parse_str(&zero_traffic_cpu).is_err());
    }

    #[cfg(feature = "grpc")]
    #[test]
    fn reject_mwan_daemon_without_endpoint() {
        let no_endpoint = MWAN_FIXTURE.replace("socket_path = \"/run/mwan/daemon.sock\"", "");
        let err = Config::parse_str(&no_endpoint).unwrap_err();
        assert!(format!("{err:#}").contains("socket_path or source.tcp_addr"));
    }

    #[cfg(feature = "grpc")]
    #[test]
    fn parse_bf2_ovs_example_config() -> Result<()> {
        let raw = include_str!("../examples/monitoring.bf2-ovs.toml.example");
        let cfg = Config::parse_str(raw)?;
        assert_eq!(cfg.platform.cgroup_mode, CgroupMode::Systemd);
        assert_eq!(cfg.platform.identity_mode, IdentityMode::Netlink);
        assert_eq!(cfg.source.mode, SourceMode::MwanDaemon);
        Ok(())
    }

    #[test]
    fn parse_debian_example_config() -> Result<()> {
        let raw = include_str!("../examples/monitoring.debian.toml.example");
        let cfg = Config::parse_str(raw)?;
        assert_eq!(cfg.platform.cgroup_mode, CgroupMode::Systemd);
        assert_eq!(cfg.platform.identity_mode, IdentityMode::Netlink);
        assert_eq!(cfg.source.mode, SourceMode::Static);
        assert_eq!(cfg.source.wans.len(), 2);
        Ok(())
    }

    #[test]
    fn parse_openwrt_example_config() -> Result<()> {
        let raw = include_str!("../examples/monitoring.openwrt.toml.example");
        let cfg = Config::parse_str(raw)?;
        assert_eq!(cfg.platform.cgroup_mode, CgroupMode::Procd);
        assert_eq!(cfg.platform.identity_mode, IdentityMode::Dnsmasq);
        assert_eq!(cfg.source.mode, SourceMode::Static);
        assert_eq!(cfg.source.wans.len(), 1);
        Ok(())
    }
}
