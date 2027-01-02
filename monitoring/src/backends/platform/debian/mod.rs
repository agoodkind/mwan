//! Debian Linux platform backends for systemd cgroups and Netlink client identity.

use crate::backends::platform::DEFAULT_CGROUP_ROOT;
use crate::backends::platform::PROC_SELF_CGROUP;
use crate::backends::platform::PROC_SELF_OOM_SCORE_ADJ;
use crate::backends::platform::WORKER_OOM_SCORE_ADJ;
use crate::backends::platform::apply_thread_limit;
use crate::backends::platform::collect_prefixes_and_router;
use crate::backends::platform::parse_cgroup_v2_path;
use crate::backends::platform::read_raw_netlink_tables;
use crate::backends::platform::subgroup_limits;
use crate::backends::platform::valid_mac;
use crate::backends::platform::validate_cgroup_component;
use crate::backends::platform::write_cgroup_budget;
use crate::config::LimitsConfig;
use crate::core::hooks::CgroupManager;
use crate::core::hooks::ClientBinding;
use crate::core::hooks::ClientIdentitySnapshot;
use crate::core::hooks::ClientIdentitySource;
use crate::core::hooks::MAX_CLIENT_BINDINGS;
use crate::core::hooks::Subgroup;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::DateTime;
use chrono::Utc;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

/// Cgroup v2 manager operating inside a delegated systemd service cgroup.
#[derive(Debug, Clone)]
pub struct SystemdCgroupManager {
    root: PathBuf,
    membership: String,
    oom_score_adj_path: PathBuf,
}

impl SystemdCgroupManager {
    /// Create a manager from the current process's `/proc/self/cgroup` membership.
    pub fn new() -> Result<Self> {
        let membership = fs::read_to_string(PROC_SELF_CGROUP)
            .with_context(|| format!("read {PROC_SELF_CGROUP}"))?;
        Ok(Self {
            root: PathBuf::from(DEFAULT_CGROUP_ROOT),
            membership,
            oom_score_adj_path: PathBuf::from(PROC_SELF_OOM_SCORE_ADJ),
        })
    }

    /// Create a manager rooted at `root` using synthetic `/proc/self/cgroup` content for tests.
    pub fn with_root(root: PathBuf, membership: impl Into<String>) -> Self {
        let oom_score_adj_path = root.join("oom_score_adj");
        Self {
            root,
            membership: membership.into(),
            oom_score_adj_path,
        }
    }

    fn service_cgroup_dir(&self) -> Result<PathBuf> {
        let own = parse_cgroup_v2_path(&self.membership)?;
        let trimmed = own.trim_start_matches('/');
        ensure!(
            !trimmed.is_empty(),
            "systemd process runs in the root cgroup without a delegated service unit"
        );
        let mut path = self.root.clone();
        for component in trimmed.split('/') {
            validate_cgroup_component(component)?;
            path.push(component);
        }
        Ok(path)
    }

    fn set_oom_score_adj(&self) -> Result<()> {
        fs::write(&self.oom_score_adj_path, WORKER_OOM_SCORE_ADJ).with_context(|| {
            format!(
                "set OOM score adjustment in {}",
                self.oom_score_adj_path.display()
            )
        })
    }
}

impl CgroupManager for SystemdCgroupManager {
    fn confine(&self, limit_bytes: u64) -> Result<()> {
        let service_dir = self.service_cgroup_dir()?;
        fs::create_dir_all(&service_dir)
            .with_context(|| format!("ensure systemd cgroup {}", service_dir.display()))?;
        write_cgroup_budget(&service_dir, "memory.max", &limit_bytes.to_string())?;
        write_cgroup_budget(&service_dir, "memory.oom.group", "1")?;
        self.set_oom_score_adj()?;
        Ok(())
    }

    fn join(&self, subgroup: Subgroup, limits: &LimitsConfig) -> Result<()> {
        let service_dir = self.service_cgroup_dir()?;
        fs::create_dir_all(&service_dir)
            .with_context(|| format!("ensure systemd cgroup {}", service_dir.display()))?;

        let group = service_dir.join(subgroup.dir_name());
        fs::create_dir_all(&group)
            .with_context(|| format!("create subgroup {}", group.display()))?;

        // Move the calling process out of service_dir before writing subtree_control so
        // Linux cgroup v2's No Internal Processes rule does not reject the write with EBUSY.
        fs::write(group.join("cgroup.procs"), "0")
            .with_context(|| format!("join subgroup {}", group.display()))?;

        fs::write(service_dir.join("cgroup.subtree_control"), "+cpu +memory").with_context(
            || {
                format!(
                    "enable CPU and memory controllers in {}",
                    service_dir.display()
                )
            },
        )?;

        let (cpu_max, memory_bytes) = subgroup_limits(subgroup, limits);
        write_cgroup_budget(&group, "cpu.max", cpu_max)?;
        if let Some(bytes) = memory_bytes {
            write_cgroup_budget(&group, "memory.max", &bytes.to_string())?;
            write_cgroup_budget(&group, "memory.oom.group", "1")?;
        }

        self.set_oom_score_adj()?;
        Ok(())
    }

    fn limit_thread(&self, name: &str, cpu_max: &str) -> Result<()> {
        let service_dir = self.service_cgroup_dir()?;
        let health_dir = service_dir.join(Subgroup::LossWatch.dir_name());
        apply_thread_limit(&health_dir, name, cpu_max)
    }
}

/// Client identity source backed by Linux Netlink neighbor and address tables.
#[derive(Debug, Clone)]
pub struct NetlinkIdentitySource {
    interfaces: Vec<String>,
}

impl NetlinkIdentitySource {
    /// Create a Netlink identity source covering the given internal LAN interfaces.
    pub fn new(interfaces: Vec<String>) -> Self {
        Self { interfaces }
    }

    /// Return the configured internal interface names queried by this source.
    pub fn interfaces(&self) -> &[String] {
        &self.interfaces
    }

    /// Normalize, validate, deduplicate, and sort raw `(ip, mac)` neighbor pairs.
    pub fn parse_neighbors(entries: &[(IpAddr, String)]) -> Result<Vec<ClientBinding>> {
        let mut by_ip = HashMap::new();
        for (address, mac) in entries {
            if valid_mac(mac) {
                by_ip.insert(*address, mac.to_ascii_lowercase());
            }
        }
        ensure!(
            by_ip.len() <= MAX_CLIENT_BINDINGS,
            "LAN identity table exceeds {MAX_CLIENT_BINDINGS} entries"
        );
        let mut bindings: Vec<ClientBinding> = by_ip
            .into_iter()
            .map(|(address, mac)| ClientBinding {
                address,
                mac,
                hostname: String::new(),
            })
            .collect();
        bindings.sort_unstable_by_key(|binding| binding.address);
        Ok(bindings)
    }

    /// Build a complete `ClientIdentitySnapshot` from raw interface addresses and neighbor rows.
    pub fn build_snapshot(
        now: DateTime<Utc>,
        addresses: &[(IpAddr, u8)],
        neighbors: &[(IpAddr, String)],
    ) -> Result<ClientIdentitySnapshot> {
        let bindings = Self::parse_neighbors(neighbors)?;
        let (prefixes, router) = collect_prefixes_and_router(addresses)?;
        Ok(ClientIdentitySnapshot {
            at: now,
            prefixes,
            router,
            bindings,
        })
    }
}

impl ClientIdentitySource for NetlinkIdentitySource {
    fn read(&self, now: DateTime<Utc>) -> Result<ClientIdentitySnapshot> {
        let tables = read_raw_netlink_tables(&self.interfaces)?;
        Self::build_snapshot(now, &tables.addresses, &tables.neighbors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;

    fn sample_limits() -> LimitsConfig {
        LimitsConfig {
            monitor_mib: 128,
            health_mib: 32,
            report_mib: 48,
            health_cpu_max: "10000 50000".to_owned(),
            report_cpu_max: "5000 50000".to_owned(),
            address_cpu_max: "5000 50000".to_owned(),
            traffic_cpu_max: "12000 50000".to_owned(),
        }
    }

    #[test]
    fn systemd_cgroup_confine_join_and_limit_thread() -> Result<()> {
        let root = tempfile::tempdir()?;
        let membership = "0::/system.slice/mwan-monitoring.service\n";
        let manager = SystemdCgroupManager::with_root(root.path().to_path_buf(), membership);
        let service_dir = root.path().join("system.slice/mwan-monitoring.service");
        let limits = sample_limits();

        manager.confine(limits.monitor_bytes())?;
        assert_eq!(
            fs::read_to_string(service_dir.join("memory.max"))?,
            (128_u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            fs::read_to_string(service_dir.join("memory.oom.group"))?,
            "1"
        );
        assert_eq!(
            fs::read_to_string(root.path().join("oom_score_adj"))?,
            "1000"
        );

        manager.join(Subgroup::LossWatch, &limits)?;
        assert_eq!(
            fs::read_to_string(service_dir.join("cgroup.subtree_control"))?,
            "+cpu +memory"
        );
        let loss_watch = service_dir.join("loss-watch");
        assert_eq!(
            fs::read_to_string(loss_watch.join("cpu.max"))?,
            "10000 50000"
        );
        assert_eq!(
            fs::read_to_string(loss_watch.join("memory.max"))?,
            (32_u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            fs::read_to_string(loss_watch.join("memory.oom.group"))?,
            "1"
        );
        assert_eq!(fs::read_to_string(loss_watch.join("cgroup.procs"))?, "0");

        manager.join(Subgroup::Reports, &limits)?;
        let reports = service_dir.join("reports");
        assert_eq!(fs::read_to_string(reports.join("cpu.max"))?, "5000 50000");
        assert_eq!(
            fs::read_to_string(reports.join("memory.max"))?,
            (48_u64 * 1024 * 1024).to_string()
        );
        assert_eq!(fs::read_to_string(reports.join("memory.oom.group"))?, "1");

        manager.join(Subgroup::Traffic, &limits)?;
        let traffic = service_dir.join("traffic");
        assert_eq!(fs::read_to_string(traffic.join("cpu.max"))?, "12000 50000");
        assert!(!traffic.join("memory.max").exists());

        manager.limit_thread("public-ip", &limits.address_cpu_max)?;
        let thread_dir = loss_watch.join("public-ip");
        assert_eq!(
            fs::read_to_string(thread_dir.join("cgroup.type"))?,
            "threaded"
        );
        assert_eq!(
            fs::read_to_string(loss_watch.join("cgroup.subtree_control"))?,
            "+cpu"
        );
        assert_eq!(
            fs::read_to_string(thread_dir.join("cpu.max"))?,
            "5000 50000"
        );
        assert_eq!(fs::read_to_string(thread_dir.join("cgroup.threads"))?, "0");

        Ok(())
    }

    #[test]
    fn systemd_cgroup_rejects_invalid_membership_and_thread_names() -> Result<()> {
        let root = tempfile::tempdir()?;
        let bad_traversal =
            SystemdCgroupManager::with_root(root.path().to_path_buf(), "0::/system.slice/..\n");
        assert!(bad_traversal.confine(1024).is_err());

        let missing_v2 =
            SystemdCgroupManager::with_root(root.path().to_path_buf(), "1:name=systemd:/\n");
        assert!(missing_v2.confine(1024).is_err());

        let valid = SystemdCgroupManager::with_root(
            root.path().to_path_buf(),
            "0::/system.slice/mwan-monitoring.service\n",
        );
        assert!(valid.limit_thread("../escape", "5000 50000").is_err());
        Ok(())
    }

    #[test]
    fn netlink_identity_parses_and_sorts_neighbors() -> Result<()> {
        let now = Utc::now();
        let addresses = vec![
            (IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1)), 24),
            (
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1)),
                64,
            ),
        ];
        let neighbors = vec![
            (
                IpAddr::V4(Ipv4Addr::new(192, 168, 10, 20)),
                "AA:BB:CC:DD:EE:02".to_owned(),
            ),
            (
                IpAddr::V4(Ipv4Addr::new(192, 168, 10, 10)),
                "aa:bb:cc:dd:ee:01".to_owned(),
            ),
            (
                IpAddr::V4(Ipv4Addr::new(192, 168, 10, 30)),
                "not-a-mac".to_owned(),
            ),
        ];

        let snapshot = NetlinkIdentitySource::build_snapshot(now, &addresses, &neighbors)?;
        assert_eq!(snapshot.at, now);
        assert_eq!(snapshot.prefixes.len(), 2);
        assert_eq!(snapshot.router.len(), 2);
        assert_eq!(snapshot.bindings.len(), 2);
        assert_eq!(
            snapshot.bindings[0],
            ClientBinding {
                address: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 10)),
                mac: "aa:bb:cc:dd:ee:01".to_owned(),
                hostname: String::new(),
            }
        );
        assert_eq!(
            snapshot.bindings[1],
            ClientBinding {
                address: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 20)),
                mac: "aa:bb:cc:dd:ee:02".to_owned(),
                hostname: String::new(),
            }
        );
        Ok(())
    }
}
