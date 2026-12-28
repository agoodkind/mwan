//! Platform trait boundaries and shared data models for `mwan-monitoring`.

pub mod debian;
#[cfg(feature = "grpc")]
pub mod mwan;
pub mod openwrt;

use crate::config::LimitsConfig;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::DateTime;
use chrono::Utc;
use ipnet::IpNet;
use serde::Deserialize;
use serde::Serialize;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

/// Maximum number of LAN client IP-to-MAC bindings retained in a single identity snapshot.
pub const MAX_CLIENT_BINDINGS: usize = 4096;

/// OOM score adjustment applied to monitoring workers so the kernel terminates monitoring first.
pub const WORKER_OOM_SCORE_ADJ: &str = "1000";

/// Default Linux cgroup v2 mount point.
pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Default Linux path for reading the current process's cgroup membership.
pub const PROC_SELF_CGROUP: &str = "/proc/self/cgroup";

/// Default Linux path for setting the current process's OOM killer priority.
pub const PROC_SELF_OOM_SCORE_ADJ: &str = "/proc/self/oom_score_adj";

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

/// Source of active WAN provider definitions and interface mappings.
pub trait WanSource: Send {
    fn providers(&mut self) -> Result<Vec<ProviderInfo>>;
}

/// Source of gateway daemon telemetry snapshots.
pub trait TelemetrySource: Send {
    fn poll_telemetry(&mut self) -> Result<Option<DaemonSnapshot>>;
}

/// Manager for process and thread cgroup v2 resource confinement.
pub trait CgroupManager: Send + Sync {
    fn confine(&self, limit_bytes: u64) -> Result<()>;
    fn join(&self, subgroup: Subgroup, limits: &LimitsConfig) -> Result<()>;
    fn limit_thread(&self, name: &str, cpu_max: &str) -> Result<()>;
}

/// Source of LAN prefixes, router addresses, and client IP-to-MAC bindings.
pub trait ClientIdentitySource: Send + Sync {
    fn read(&self, now: DateTime<Utc>) -> Result<ClientIdentitySnapshot>;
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

/// Raw interface address and neighbor rows read from Linux Netlink tables.
#[derive(Debug, Default, Clone)]
pub(crate) struct RawNetlinkTables {
    pub addresses: Vec<(IpAddr, u8)>,
    pub neighbors: Vec<(IpAddr, String)>,
}

/// Read raw interface addresses and neighbor rows for the given internal interfaces.
#[cfg(target_os = "linux")]
pub(crate) fn read_raw_netlink_tables(interfaces: &[String]) -> Result<RawNetlinkTables> {
    let mut tables = RawNetlinkTables::default();
    for iface in interfaces {
        for net in crate::net::iface_addrs(iface)? {
            tables.addresses.push((net.addr(), net.prefix_len()));
        }
        tables.neighbors.extend(crate::net::iface_neighbors(iface)?);
    }
    Ok(tables)
}

/// Read raw interface addresses and neighbor rows for the given internal interfaces.
#[cfg(not(target_os = "linux"))]
pub(crate) fn read_raw_netlink_tables(_interfaces: &[String]) -> Result<RawNetlinkTables> {
    Ok(RawNetlinkTables::default())
}

/// Convert `(ip, prefix_len)` pairs into sorted, deduplicated network prefixes and router IPs.
pub(crate) fn collect_prefixes_and_router(
    addresses: &[(IpAddr, u8)],
) -> Result<(Vec<IpNet>, Vec<IpAddr>)> {
    let mut prefixes = Vec::with_capacity(addresses.len());
    let mut router = Vec::with_capacity(addresses.len());
    for &(ip, prefix_len) in addresses {
        prefixes.push(IpNet::new(ip, prefix_len)?.trunc());
        router.push(ip);
    }
    router.sort_unstable();
    router.dedup();
    prefixes.sort_unstable();
    prefixes.dedup();
    Ok((prefixes, router))
}

/// Validate a colon-separated 6-octet IEEE 802 MAC address string.
pub(crate) fn valid_mac(mac: &str) -> bool {
    mac.len() == 17
        && mac
            .split(':')
            .all(|octet| octet.len() == 2 && octet.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Write a cgroup control file and verify that the kernel applied the exact value.
pub(crate) fn write_cgroup_budget(group: &Path, file: &str, value: &str) -> Result<()> {
    let path = group.join(file);
    fs::write(&path, value).with_context(|| format!("set {}", path.display()))?;
    let actual =
        fs::read_to_string(&path).with_context(|| format!("read back {}", path.display()))?;
    ensure!(
        actual.trim() == value,
        "kernel did not apply {} (wrote {value}, read {})",
        path.display(),
        actual.trim()
    );
    Ok(())
}

/// Validate a single cgroup child directory name against path traversal.
pub(crate) fn validate_cgroup_component(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name != "." && name != ".." && !name.contains('/'),
        "invalid cgroup component \"{name}\""
    );
    Ok(())
}

/// Resolve the cgroup v2 relative path (`0::<path>`) from `/proc/self/cgroup` content.
pub(crate) fn parse_cgroup_v2_path(membership: &str) -> Result<&str> {
    membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .context("missing cgroup v2 membership line (0::)")
}

/// Return the configured CPU and optional memory limit for a worker subgroup.
pub(crate) fn subgroup_limits(subgroup: Subgroup, limits: &LimitsConfig) -> (&str, Option<u64>) {
    match subgroup {
        Subgroup::LossWatch => (&limits.health_cpu_max, Some(limits.health_bytes())),
        Subgroup::Reports => (&limits.report_cpu_max, Some(limits.report_bytes())),
        Subgroup::Traffic => (&limits.traffic_cpu_max, None),
    }
}

/// Configure a threaded child cgroup under `parent` and move the calling thread into it.
pub(crate) fn apply_thread_limit(parent: &Path, name: &str, cpu_max: &str) -> Result<()> {
    validate_cgroup_component(name)?;
    let thread_group = parent.join(name);
    fs::create_dir_all(&thread_group)
        .with_context(|| format!("create thread cgroup {}", thread_group.display()))?;

    let type_path = thread_group.join("cgroup.type");
    let current_type = match fs::read_to_string(&type_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err).with_context(|| format!("read {}", type_path.display())),
    };
    if current_type.trim() != "threaded" {
        fs::write(&type_path, "threaded")
            .with_context(|| format!("enable threaded mode in {}", type_path.display()))?;
    }

    fs::write(parent.join("cgroup.subtree_control"), "+cpu").with_context(|| {
        format!(
            "enable CPU controller in {}",
            parent.join("cgroup.subtree_control").display()
        )
    })?;
    write_cgroup_budget(&thread_group, "cpu.max", cpu_max)?;
    // Writing cgroup.procs would move the entire process instead of only the current thread.
    fs::write(thread_group.join("cgroup.threads"), "0")
        .with_context(|| format!("move current thread into {}", thread_group.display()))?;
    Ok(())
}
