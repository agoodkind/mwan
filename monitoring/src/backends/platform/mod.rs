//! Platform-specific cgroup, identity, and WAN provider backend implementations.

pub mod debian;
#[cfg(feature = "grpc")]
pub mod mwan;
pub mod openwrt;

use crate::config::LimitsConfig;
use crate::core::hooks::Subgroup;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use ipnet::IpNet;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

/// OOM score adjustment applied to monitoring workers for highest kernel OOM-kill priority.
pub const WORKER_OOM_SCORE_ADJ: &str = "1000";

/// Default Linux cgroup v2 mount point.
pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Default Linux path for reading the current process's cgroup membership.
pub const PROC_SELF_CGROUP: &str = "/proc/self/cgroup";

/// Default Linux path for setting the current process's OOM killer priority.
pub const PROC_SELF_OOM_SCORE_ADJ: &str = "/proc/self/oom_score_adj";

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
        for net in crate::backends::net::iface_addrs(iface)? {
            tables.addresses.push((net.addr(), net.prefix_len()));
        }
        tables
            .neighbors
            .extend(crate::backends::net::iface_neighbors(iface)?);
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
