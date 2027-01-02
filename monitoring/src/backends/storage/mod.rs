//! Filesystem persistence, procfs sampling, HTTP enrichment, and report worker backends.

pub mod delivery;
pub mod files;
pub mod journal;
pub mod traffic_collector;
pub mod traffic_history;
pub mod traffic_restart;
pub mod worker;

use crate::core::hooks::PreparedEmail;
use crate::core::hooks::PreparedEmailBytes;
use crate::core::loss::history::ProcStatSnapshot;
use crate::core::loss::history::SystemSample;
use crate::core::loss::history::parse_conntrack_count;
use crate::core::loss::history::parse_proc_loadavg_with_threads;
use crate::core::loss::history::parse_proc_meminfo_detailed;
use crate::core::loss::history::parse_proc_net_dev;
use crate::core::loss::history::parse_proc_softnet_stat;
use crate::core::loss::history::parse_proc_stat;
use crate::core::loss::usage::UsageStore;
use crate::core::traffic::reports::TrafficEnricher;
use crate::core::traffic::reports::is_locally_administered_mac;
use anyhow::Context;
use anyhow::Result;
use chrono::DateTime;
use chrono::Utc;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::io::Read as _;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "http-enrichment")]
use std::time::Duration as StdDuration;
#[cfg(feature = "http-enrichment")]
use std::time::Instant;

/// Maximum retained capacity for the reusable procfs read buffer.
const MAX_READ_BUFFER_BYTES: usize = 16 * 1024;

/// Load a `UsageStore` from `path`, or return an empty store if `path` does not exist.
pub fn load_usage_store(path: &Path, default_timezone: &str) -> Result<UsageStore> {
    if !path.try_exists()? {
        return UsageStore::new(default_timezone);
    }
    let bytes = fs::read(path).with_context(|| format!("read usage history {}", path.display()))?;
    UsageStore::from_json_bytes(&bytes, default_timezone)
}

/// Atomically serialize and replace `path` with the current `UsageStore` state.
pub fn save_usage_store(store: &UsageStore, path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("create usage directory {}", parent.display()))?;

    let bytes = store.to_json_bytes()?;
    let mut staging = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create staging file in {}", parent.display()))?;
    std::io::Write::write_all(staging.as_file_mut(), &bytes)?;
    staging.as_file().sync_all()?;
    staging
        .persist(path)
        .map_err(|err| err.error)
        .with_context(|| format!("persist usage history {}", path.display()))?;
    fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("sync directory {}", parent.display()))?;
    Ok(())
}

/// Materialize in-memory rendered email attachments into `work_dir` for `send-email`.
pub fn materialize_email(email: PreparedEmailBytes, work_dir: &Path) -> Result<PreparedEmail> {
    fs::create_dir_all(work_dir)
        .with_context(|| format!("create report work dir {}", work_dir.display()))?;
    let mut files = Vec::with_capacity(email.attachments.len());
    for attachment in email.attachments {
        let path = work_dir.join(&attachment.filename);
        fs::write(&path, &attachment.data)
            .with_context(|| format!("write report attachment {}", path.display()))?;
        files.push(path);
    }
    Ok(PreparedEmail {
        subject: email.subject,
        blocks: email.blocks,
        files,
    })
}

/// Stateful 1 Hz host metric sampler reading Linux procfs and optional `ethtool` counters.
#[derive(Debug, Clone)]
pub struct Sampler {
    proc_root: PathBuf,
    prev_stat: Option<ProcStatSnapshot>,
    buffer: String,
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

impl Sampler {
    /// Create a sampler reading from `/proc`.
    pub fn new() -> Self {
        Self::with_proc_root(PathBuf::from("/proc"))
    }

    /// Create a sampler reading procfs files relative to `proc_root`.
    pub fn with_proc_root(proc_root: PathBuf) -> Self {
        Self {
            proc_root,
            prev_stat: None,
            buffer: String::new(),
        }
    }

    /// Collect one `SystemSample` at `at` for the given monitored WAN interface names.
    pub fn sample(
        &mut self,
        at: DateTime<Utc>,
        monitored_interfaces: &[String],
    ) -> Result<SystemSample> {
        let stat_path = self.proc_root.join("stat");
        let stat = parse_proc_stat(self.read_file(&stat_path)?)?;

        let (
            overall_cpu_pct,
            core_cpu_pct,
            (cpu_user_pct, cpu_nice_pct, cpu_system_pct, cpu_interrupt_pct),
        ) = match &self.prev_stat {
            Some(prev) => {
                let overall = stat.overall.busy_pct(prev.overall).unwrap_or(0.0);
                let breakdown = stat
                    .overall
                    .breakdown_pct(prev.overall)
                    .unwrap_or((0.0, 0.0, 0.0, 0.0));
                let cores = stat
                    .cores
                    .iter()
                    .enumerate()
                    .map(|(idx, &ticks)| {
                        prev.cores
                            .get(idx)
                            .and_then(|&old| ticks.busy_pct(old))
                            .unwrap_or(0.0)
                    })
                    .collect();
                (overall, cores, breakdown)
            }
            None => (0.0, vec![0.0; stat.cores.len()], (0.0, 0.0, 0.0, 0.0)),
        };
        self.prev_stat = Some(stat);

        let meminfo_path = self.proc_root.join("meminfo");
        let mem = parse_proc_meminfo_detailed(self.read_file(&meminfo_path)?)?;

        let loadavg_path = self.proc_root.join("loadavg");
        let (load_1m, threads) = parse_proc_loadavg_with_threads(self.read_file(&loadavg_path)?)?;

        let net_dev_path = self.proc_root.join("net/dev");
        let interfaces = parse_proc_net_dev(self.read_file(&net_dev_path)?, monitored_interfaces)?;

        let softnet_path = self.proc_root.join("net/softnet_stat");
        let softnet_drops = match self.read_optional_file(&softnet_path)? {
            Some(text) => parse_proc_softnet_stat(text)?,
            None => 0,
        };

        let conntrack_path = self.proc_root.join("sys/net/netfilter/nf_conntrack_count");
        let conntrack_count = match self.read_optional_file(&conntrack_path)? {
            Some(text) => parse_conntrack_count(text)?,
            None => 0,
        };

        Ok(SystemSample {
            at,
            overall_cpu_pct,
            core_cpu_pct,
            cpu_user_pct,
            cpu_nice_pct,
            cpu_system_pct,
            cpu_interrupt_pct,
            threads,
            mem_used_pct: mem.used_pct,
            mem_available_bytes: mem.available_bytes,
            mem_active_pct: mem.active_pct,
            mem_inactive_pct: mem.inactive_pct,
            mem_free_pct: mem.free_pct,
            mem_cached_pct: mem.cached_pct,
            mem_unreclaimable_pct: mem.unreclaimable_pct,
            load_1m,
            interfaces,
            softnet_drops,
            conntrack_count,
        })
    }

    /// Read optional `SIOCETHTOOL` driver counters for `iface` on Linux.
    pub fn ethtool_stats(iface: &str) -> Result<BTreeMap<String, u64>> {
        #[cfg(target_os = "linux")]
        {
            monitoring_ffi::ethtool::stats(iface)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = iface;
            Ok(BTreeMap::new())
        }
    }

    fn read_file(&mut self, path: &Path) -> Result<&str> {
        if self.buffer.capacity() > MAX_READ_BUFFER_BYTES {
            self.buffer = String::new();
        }
        self.buffer.clear();
        fs::File::open(path)
            .and_then(|mut file| file.read_to_string(&mut self.buffer))
            .with_context(|| format!("reading {}", path.display()))?;
        Ok(&self.buffer)
    }

    fn read_optional_file(&mut self, path: &Path) -> Result<Option<&str>> {
        if self.buffer.capacity() > MAX_READ_BUFFER_BYTES {
            self.buffer = String::new();
        }
        self.buffer.clear();
        match fs::File::open(path) {
            Ok(mut file) => {
                file.read_to_string(&mut self.buffer)
                    .with_context(|| format!("reading {}", path.display()))?;
                Ok(Some(&self.buffer))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err).with_context(|| format!("reading {}", path.display())),
        }
    }
}

fn reverse_dns(ip: IpAddr) -> Option<String> {
    let flags = libc::NI_NAMEREQD | libc::NI_NUMERICSERV;
    let (name, _) = dns_lookup::getnameinfo(&SocketAddr::new(ip, 0), flags).ok()?;
    Some(name.trim_end_matches('.').to_owned())
}

/// Reverse-DNS-only enricher that performs no external HTTP requests.
#[derive(Debug, Default, Clone, Copy)]
pub struct DnsOnlyEnricher;

impl TrafficEnricher for DnsOnlyEnricher {
    fn enrich_mac_vendor(&self, mac: &str) -> String {
        if is_locally_administered_mac(mac) {
            "Locally administered MAC".to_owned()
        } else {
            "Unknown".to_owned()
        }
    }

    fn enrich_local_hostname(&self, ip: IpAddr) -> Option<String> {
        reverse_dns(ip)
    }

    fn enrich_destination(&self, ip: IpAddr) -> (String, String) {
        let ptr = reverse_dns(ip).unwrap_or_else(|| "Unknown".to_owned());
        (ptr, "Unknown".to_owned())
    }
}

#[cfg(feature = "http-enrichment")]
mod http_enrich {
    use super::*;
    use crate::core::traffic::reports::is_valid_mac;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use std::collections::HashMap;
    use std::fs::File;
    use std::io::BufReader;
    use std::io::Read;
    use std::sync::Arc;
    use std::sync::LazyLock;
    use std::sync::Mutex;
    use std::sync::OnceLock;
    use ureq::tls::Certificate;
    use ureq::tls::RootCerts;
    use ureq::tls::TlsConfig;

    const CA_BUNDLE_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";
    const MAX_CACHE_ENTRIES: usize = 512;
    const CACHE_TTL: StdDuration = StdDuration::from_secs(86_400);
    const VENDOR_LIMIT_BYTES: u64 = 256;
    const ASN_LIMIT_BYTES: u64 = 16_384;
    const REQUEST_TIMEOUT: StdDuration = StdDuration::from_secs(3);
    const DEFAULT_ENRICH_BUDGET: StdDuration = StdDuration::from_secs(10);

    fn build_agent() -> Option<ureq::Agent> {
        let bundle = File::open(Path::new(CA_BUNDLE_PATH)).ok()?;
        let mut roots = Vec::new();
        for cert in CertificateDer::pem_reader_iter(BufReader::new(bundle)) {
            if let Ok(der) = cert {
                roots.push(Certificate::from_der(&der).to_owned());
            }
        }
        if roots.is_empty() {
            return None;
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::Specific(Arc::new(roots)))
            .unversioned_rustls_crypto_provider(provider)
            .build();
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .timeout_connect(Some(REQUEST_TIMEOUT))
            .timeout_global(Some(REQUEST_TIMEOUT))
            .tls_config(tls)
            .build();
        Some(config.into())
    }

    static AGENT: OnceLock<Option<ureq::Agent>> = OnceLock::new();

    #[derive(Clone, Hash, Eq, PartialEq)]
    enum CacheKey {
        Vendor(String),
        Dest(IpAddr),
    }

    #[derive(Default)]
    struct EnrichCache {
        entries: HashMap<CacheKey, (Instant, (String, String))>,
        next_vendor_at: Option<Instant>,
    }

    impl EnrichCache {
        fn get(&self, key: &CacheKey, now: Instant) -> Option<(String, String)> {
            self.entries
                .get(key)
                .filter(|(exp, _)| now < *exp)
                .map(|(_, v)| v.clone())
        }

        fn insert(&mut self, key: CacheKey, val: (String, String), now: Instant) {
            if self.entries.len() >= MAX_CACHE_ENTRIES {
                self.entries.retain(|_, (exp, _)| *exp > now);
                if self.entries.len() >= MAX_CACHE_ENTRIES {
                    self.entries.clear();
                }
            }
            self.entries.insert(key, (now + CACHE_TTL, val));
        }
    }

    static CACHE: LazyLock<Mutex<EnrichCache>> = LazyLock::new(Mutex::default);

    fn http_get_limited(url: &str, max_bytes: u64) -> Option<Vec<u8>> {
        let agent = AGENT.get_or_init(build_agent).as_ref()?;
        let mut response = agent.get(url).call().ok()?;
        let mut out = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(max_bytes)
            .read_to_end(&mut out)
            .ok()?;
        Some(out)
    }

    /// Cached, deadline-bounded HTTP enricher for MAC vendors and destination ASN/network names.
    #[derive(Debug)]
    pub struct HttpEnricher {
        budget: StdDuration,
        deadline: OnceLock<Instant>,
    }

    impl Default for HttpEnricher {
        fn default() -> Self {
            Self::with_deadline(DEFAULT_ENRICH_BUDGET)
        }
    }

    impl HttpEnricher {
        /// Create an enricher that starts its `budget` deadline on the first lookup.
        pub fn with_deadline(budget: StdDuration) -> Self {
            Self {
                budget,
                deadline: OnceLock::new(),
            }
        }

        fn deadline(&self) -> Instant {
            *self.deadline.get_or_init(|| Instant::now() + self.budget)
        }
    }

    impl TrafficEnricher for HttpEnricher {
        fn enrich_mac_vendor(&self, mac: &str) -> String {
            if !is_valid_mac(mac) {
                return "Unknown".to_owned();
            }
            if is_locally_administered_mac(mac) {
                return "Locally administered MAC".to_owned();
            }
            let oui = mac[..8].to_ascii_uppercase();
            let key = CacheKey::Vendor(oui.clone());
            let now = Instant::now();
            if let Ok(cache) = CACHE.lock()
                && let Some((vendor, _)) = cache.get(&key, now)
            {
                return vendor;
            }
            let deadline = self.deadline();
            if Instant::now() >= deadline {
                return "Unknown".to_owned();
            }
            let wait_until = CACHE
                .lock()
                .ok()
                .map(|mut c| {
                    let target = c.next_vendor_at.unwrap_or(now).max(now);
                    c.next_vendor_at = Some(target + StdDuration::from_secs(1));
                    target
                })
                .unwrap_or(now);
            if wait_until > Instant::now() {
                if wait_until >= deadline {
                    return "Unknown".to_owned();
                }
                std::thread::sleep(wait_until.saturating_duration_since(Instant::now()));
            }
            let vendor = http_get_limited(
                &format!("https://api.macvendors.com/{oui}"),
                VENDOR_LIMIT_BYTES,
            )
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Unknown".to_owned());
            if let Ok(mut cache) = CACHE.lock() {
                cache.insert(key, (vendor.clone(), String::new()), Instant::now());
            }
            vendor
        }

        fn enrich_local_hostname(&self, ip: IpAddr) -> Option<String> {
            if Instant::now() >= self.deadline() {
                return None;
            }
            reverse_dns(ip)
        }

        fn enrich_destination(&self, ip: IpAddr) -> (String, String) {
            let key = CacheKey::Dest(ip);
            let now = Instant::now();
            if let Ok(cache) = CACHE.lock()
                && let Some(cached) = cache.get(&key, now)
            {
                return cached;
            }
            let deadline = self.deadline();
            if Instant::now() >= deadline {
                return ("Unknown".to_owned(), "Unknown".to_owned());
            }
            let ptr = reverse_dns(ip).unwrap_or_else(|| "Unknown".to_owned());
            let is_private = match ip {
                IpAddr::V4(v4) => v4.is_private(),
                IpAddr::V6(v6) => v6.is_unique_local(),
            };
            let org = if is_private || Instant::now() >= deadline {
                "Unknown".to_owned()
            } else {
                http_get_limited(
                    &format!("https://ipwho.is/{ip}?fields=success,connection"),
                    ASN_LIMIT_BYTES,
                )
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .filter(|data| data["success"] == true)
                .and_then(|data| {
                    let info = &data["connection"];
                    let name = info["org"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .or_else(|| info["isp"].as_str().filter(|s| !s.is_empty()))?;
                    Some(if let Some(asn) = info["asn"].as_u64().filter(|&n| n > 0) {
                        format!("{name} (AS{asn})")
                    } else {
                        name.to_owned()
                    })
                })
                .unwrap_or_else(|| "Unknown".to_owned())
            };
            let result = (ptr, org);
            if let Ok(mut cache) = CACHE.lock() {
                cache.insert(key, result.clone(), Instant::now());
            }
            result
        }
    }
}

#[cfg(feature = "http-enrichment")]
pub use http_enrich::HttpEnricher;

/// Return the default traffic metadata enricher for the enabled Cargo features.
pub fn default_enricher() -> Box<dyn TrafficEnricher> {
    #[cfg(feature = "http-enrichment")]
    {
        Box::new(HttpEnricher::default())
    }
    #[cfg(not(feature = "http-enrichment"))]
    {
        Box::new(DnsOnlyEnricher)
    }
}
