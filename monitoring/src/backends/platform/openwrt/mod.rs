//! OpenWrt platform backends for static WANs, procd cgroups, and dnsmasq client identity.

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
use crate::config::StaticWanConfig;
use crate::core::hooks::CgroupManager;
use crate::core::hooks::ClientBinding;
use crate::core::hooks::ClientIdentitySnapshot;
use crate::core::hooks::ClientIdentitySource;
use crate::core::hooks::MAX_CLIENT_BINDINGS;
use crate::core::hooks::ProviderInfo;
use crate::core::hooks::Subgroup;
use crate::core::hooks::WanSource;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::DateTime;
use chrono::Utc;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

const PROCD_SERVICES_DIR: &str = "services";

/// Static WAN provider source configured directly from `[source.wans]`.
#[derive(Debug, Clone)]
pub struct StaticWanSource {
    wans: Vec<StaticWanConfig>,
}

impl StaticWanSource {
    /// Create a static WAN source from validated `[source.wans]` entries.
    pub fn new(wans: Vec<StaticWanConfig>) -> Self {
        Self { wans }
    }
}

impl WanSource for StaticWanSource {
    fn providers(&mut self) -> Result<Vec<ProviderInfo>> {
        let mut providers = Vec::with_capacity(self.wans.len());
        for wan in &self.wans {
            let interface_name = wan
                .interface
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .with_context(|| {
                    format!(
                        "static WAN \"{}\" does not specify an interface name",
                        wan.name
                    )
                })?
                .to_owned();
            providers.push(ProviderInfo {
                name: wan.name.clone(),
                interface_name,
                tier: 1,
                weight: 1,
                link_up: true,
                ipv4_healthy: true,
                ipv6_healthy: true,
                ipv4_eligible: true,
                ipv6_eligible: true,
                delegated_prefix: String::new(),
            });
        }
        Ok(providers)
    }
}

/// Cgroup v2 manager for OpenWrt procd services under `/sys/fs/cgroup/services/<service>`.
#[derive(Debug, Clone)]
pub struct ProcdCgroupManager {
    root: PathBuf,
    membership: String,
    oom_score_adj_path: PathBuf,
}

impl ProcdCgroupManager {
    /// Create a procd cgroup manager from the current process's `/proc/self/cgroup`.
    pub fn new() -> Result<Self> {
        let membership = fs::read_to_string(PROC_SELF_CGROUP)
            .with_context(|| format!("read {PROC_SELF_CGROUP}"))?;
        Ok(Self {
            root: PathBuf::from(DEFAULT_CGROUP_ROOT),
            membership,
            oom_score_adj_path: PathBuf::from(PROC_SELF_OOM_SCORE_ADJ),
        })
    }

    /// Create a procd cgroup manager rooted at `root` with synthetic membership for tests.
    pub fn with_root(root: PathBuf, membership: impl Into<String>) -> Self {
        let oom_score_adj_path = root.join("oom_score_adj");
        Self {
            root,
            membership: membership.into(),
            oom_score_adj_path,
        }
    }

    /// Resolve `/services/<service>/<instance>` into `<root>/services/<service>`.
    ///
    /// Returns `Ok(None)` when the process runs outside a procd service cgroup.
    fn service_dir(&self) -> Result<Option<PathBuf>> {
        let own = parse_cgroup_v2_path(&self.membership)?;
        let mut parts = own.trim_start_matches('/').split('/');
        let (Some(PROCD_SERVICES_DIR), Some(service)) = (parts.next(), parts.next()) else {
            return Ok(None);
        };
        validate_cgroup_component(service)
            .with_context(|| format!("invalid procd service group {own}"))?;
        Ok(Some(self.root.join(PROCD_SERVICES_DIR).join(service)))
    }

    fn require_service_dir(&self) -> Result<PathBuf> {
        self.service_dir()?
            .context("process runs outside a procd /services/<service> cgroup")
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

impl CgroupManager for ProcdCgroupManager {
    fn confine(&self, limit_bytes: u64) -> Result<()> {
        if let Some(service_dir) = self.service_dir()? {
            let services_dir = self.root.join(PROCD_SERVICES_DIR);
            fs::create_dir_all(&service_dir)
                .with_context(|| format!("ensure procd cgroup {}", service_dir.display()))?;
            // A cgroup receives a controller only after every ancestor enables it.
            for dir in [&self.root, &services_dir] {
                let control = dir.join("cgroup.subtree_control");
                fs::write(&control, "+memory").with_context(|| {
                    format!("enable the memory controller in {}", control.display())
                })?;
            }
            write_cgroup_budget(&service_dir, "memory.max", &limit_bytes.to_string())?;
            write_cgroup_budget(&service_dir, "memory.oom.group", "1")?;
        }
        self.set_oom_score_adj()?;
        Ok(())
    }

    fn join(&self, subgroup: Subgroup, limits: &LimitsConfig) -> Result<()> {
        let service_dir = self.require_service_dir()?;
        let services_dir = self.root.join(PROCD_SERVICES_DIR);
        fs::create_dir_all(&service_dir)
            .with_context(|| format!("ensure procd cgroup {}", service_dir.display()))?;

        for parent in [&self.root, &services_dir, &service_dir] {
            let control = parent.join("cgroup.subtree_control");
            fs::write(&control, "+cpu +memory").with_context(|| {
                format!("enable CPU and memory controllers in {}", control.display())
            })?;
        }

        let group = service_dir.join(subgroup.dir_name());
        fs::create_dir_all(&group)
            .with_context(|| format!("create subgroup {}", group.display()))?;

        let (cpu_max, memory_bytes) = subgroup_limits(subgroup, limits);
        write_cgroup_budget(&group, "cpu.max", cpu_max)?;
        if let Some(bytes) = memory_bytes {
            write_cgroup_budget(&group, "memory.max", &bytes.to_string())?;
            write_cgroup_budget(&group, "memory.oom.group", "1")?;
        }

        fs::write(group.join("cgroup.procs"), "0")
            .with_context(|| format!("join subgroup {}", group.display()))?;
        self.set_oom_score_adj()?;
        Ok(())
    }

    fn limit_thread(&self, name: &str, cpu_max: &str) -> Result<()> {
        let service_dir = self.require_service_dir()?;
        let health_dir = service_dir.join(Subgroup::LossWatch.dir_name());
        apply_thread_limit(&health_dir, name, cpu_max)
    }
}

/// Client identity source merging dnsmasq DHCP leases with Netlink neighbor bindings.
#[derive(Debug, Clone)]
pub struct DnsmasqIdentitySource {
    leases_path: PathBuf,
    internal_interfaces: Vec<String>,
}

impl DnsmasqIdentitySource {
    /// Create a dnsmasq identity source reading leases from `leases_path`.
    pub fn new(leases_path: PathBuf, internal_interfaces: Vec<String>) -> Self {
        Self {
            leases_path,
            internal_interfaces,
        }
    }

    /// Parse dnsmasq lease rows (`<expiry> <mac> <ip> <hostname>`) into IP-to-MAC and MAC-to-hostname maps.
    pub fn parse_leases(content: &str) -> (HashMap<IpAddr, String>, HashMap<String, String>) {
        let mut bindings = HashMap::new();
        let mut hostnames = HashMap::new();
        for line in content.lines() {
            let mut fields = line.split_ascii_whitespace().skip(1);
            if let (Some(mac), Some(addr), Some(name)) =
                (fields.next(), fields.next(), fields.next())
                && let Ok(addr) = addr.parse::<IpAddr>()
                && valid_mac(mac)
            {
                let mac = mac.to_ascii_lowercase();
                if name != "*" {
                    hostnames.insert(mac.clone(), name.to_owned());
                }
                bindings.insert(addr, mac);
            }
        }
        (bindings, hostnames)
    }

    /// Merge lease file entries with Netlink interface addresses and neighbor bindings.
    pub fn read_with_tables(
        &self,
        now: DateTime<Utc>,
        addresses: &[(IpAddr, u8)],
        neighbors: &[(IpAddr, String)],
    ) -> Result<ClientIdentitySnapshot> {
        let content = match fs::read_to_string(&self.leases_path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("read dnsmasq leases {}", self.leases_path.display())
                });
            }
        };
        let (mut bindings, hostnames) = Self::parse_leases(&content);
        for (address, mac) in neighbors {
            if valid_mac(mac) {
                bindings.insert(*address, mac.to_ascii_lowercase());
            }
        }
        ensure!(
            bindings.len() <= MAX_CLIENT_BINDINGS,
            "LAN identity table exceeds {MAX_CLIENT_BINDINGS} entries"
        );

        let mut rows: Vec<ClientBinding> = bindings
            .into_iter()
            .map(|(address, mac)| {
                let hostname = hostnames.get(&mac).cloned().unwrap_or_default();
                ClientBinding {
                    address,
                    mac,
                    hostname,
                }
            })
            .collect();
        rows.sort_unstable_by_key(|binding| binding.address);

        let (prefixes, router) = collect_prefixes_and_router(addresses)?;

        Ok(ClientIdentitySnapshot {
            at: now,
            prefixes,
            router,
            bindings: rows,
        })
    }
}

impl ClientIdentitySource for DnsmasqIdentitySource {
    fn read(&self, now: DateTime<Utc>) -> Result<ClientIdentitySnapshot> {
        let tables = read_raw_netlink_tables(&self.internal_interfaces)?;
        self.read_with_tables(now, &tables.addresses, &tables.neighbors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_limits() -> LimitsConfig {
        LimitsConfig {
            monitor_mib: 96,
            health_mib: 32,
            report_mib: 48,
            health_cpu_max: "10000 50000".to_owned(),
            report_cpu_max: "5000 50000".to_owned(),
            address_cpu_max: "5000 50000".to_owned(),
            traffic_cpu_max: "12000 50000".to_owned(),
        }
    }

    #[test]
    fn procd_cgroup_confine_join_and_limit_thread() -> Result<()> {
        let root = tempfile::tempdir()?;
        let membership = "0::/services/mwan-monitoring/instance1\n";
        let manager = ProcdCgroupManager::with_root(root.path().to_path_buf(), membership);
        let service_dir = root.path().join("services/mwan-monitoring");
        let limits = sample_limits();

        manager.confine(limits.monitor_bytes())?;
        assert_eq!(
            fs::read_to_string(root.path().join("cgroup.subtree_control"))?,
            "+memory"
        );
        assert_eq!(
            fs::read_to_string(root.path().join("services/cgroup.subtree_control"))?,
            "+memory"
        );
        assert_eq!(
            fs::read_to_string(service_dir.join("memory.max"))?,
            (96_u64 * 1024 * 1024).to_string()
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
        assert_eq!(fs::read_to_string(loss_watch.join("cgroup.procs"))?, "0");

        manager.join(Subgroup::Traffic, &limits)?;
        let traffic = service_dir.join("traffic");
        assert_eq!(fs::read_to_string(traffic.join("cpu.max"))?, "12000 50000");
        assert!(!traffic.join("memory.max").exists());
        assert_eq!(fs::read_to_string(traffic.join("cgroup.procs"))?, "0");

        manager.limit_thread("public-ip", &limits.address_cpu_max)?;
        let thread_dir = loss_watch.join("public-ip");
        assert_eq!(
            fs::read_to_string(thread_dir.join("cgroup.type"))?,
            "threaded"
        );
        assert_eq!(
            fs::read_to_string(thread_dir.join("cpu.max"))?,
            "5000 50000"
        );
        assert_eq!(fs::read_to_string(thread_dir.join("cgroup.threads"))?, "0");

        Ok(())
    }

    #[test]
    fn procd_cgroup_handles_non_service_and_rejects_traversal() -> Result<()> {
        let root = tempfile::tempdir()?;
        let outside =
            ProcdCgroupManager::with_root(root.path().to_path_buf(), "0::/user.slice/shell\n");
        outside.confine(1024)?;
        assert_eq!(
            fs::read_to_string(root.path().join("oom_score_adj"))?,
            "1000"
        );

        let traversal =
            ProcdCgroupManager::with_root(root.path().to_path_buf(), "0::/services/..\n");
        assert!(traversal.confine(1024).is_err());
        Ok(())
    }

    #[test]
    fn static_wan_source_returns_configured_providers() -> Result<()> {
        let mut source = StaticWanSource::new(vec![
            StaticWanConfig {
                name: "sonic".to_owned(),
                interface: Some("eth0".to_owned()),
            },
            StaticWanConfig {
                name: "backup".to_owned(),
                interface: Some("eth2".to_owned()),
            },
        ]);
        let providers = source.providers()?;
        assert_eq!(providers.len(), 2);
        assert_eq!(providers[0].name, "sonic");
        assert_eq!(providers[0].interface_name, "eth0");
        assert!(providers[0].link_up);
        assert_eq!(providers[1].name, "backup");
        assert_eq!(providers[1].interface_name, "eth2");
        Ok(())
    }

    #[test]
    fn dnsmasq_identity_parses_leases_skips_invalid_and_merges_neighbors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let leases_path = dir.path().join("dhcp.leases");
        let leases = "\
1700003600 AA:BB:CC:DD:EE:01 192.168.1.10 laptop 01:aa:bb:cc:dd:ee:01
1700003600 aa:bb:cc:dd:ee:02 192.168.1.11 * 01:aa:bb:cc:dd:ee:02
malformed line with too few fields
1700003600 zz:bb:cc:dd:ee:03 192.168.1.12 badmac *
1700003600 aa:bb:cc:dd:ee:04 not-an-ip badip *
";
        fs::write(&leases_path, leases)?;

        let source = DnsmasqIdentitySource::new(leases_path, vec!["eth1".to_owned()]);
        let now = Utc::now();
        let addresses = vec![(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 24)];
        let neighbors = vec![(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            "AA:BB:CC:DD:EE:01".to_owned(),
        )];

        let snapshot = source.read_with_tables(now, &addresses, &neighbors)?;
        assert_eq!(snapshot.bindings.len(), 3);
        assert_eq!(
            snapshot.bindings[0],
            ClientBinding {
                address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                mac: "aa:bb:cc:dd:ee:01".to_owned(),
                hostname: "laptop".to_owned(),
            }
        );
        assert_eq!(
            snapshot.bindings[1],
            ClientBinding {
                address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11)),
                mac: "aa:bb:cc:dd:ee:02".to_owned(),
                hostname: String::new(),
            }
        );
        assert_eq!(
            snapshot.bindings[2],
            ClientBinding {
                address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                mac: "aa:bb:cc:dd:ee:01".to_owned(),
                hostname: "laptop".to_owned(),
            }
        );
        Ok(())
    }

    #[test]
    fn dnsmasq_identity_handles_missing_lease_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = DnsmasqIdentitySource::new(dir.path().join("missing.leases"), Vec::new());
        let snapshot = source.read(Utc::now())?;
        assert!(snapshot.bindings.is_empty());
        Ok(())
    }
}
