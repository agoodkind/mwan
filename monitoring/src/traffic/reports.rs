//! Per-WAN top talker, top destination, and verification coverage aggregation.

use super::coverage::Span;
use super::coverage::WanBucket;
use super::coverage::merge_spans;
use super::history;
use super::history::ScanItem;
use crate::platform::ClientBinding;
use crate::platform::ClientIdentitySnapshot;
use chrono::DateTime;
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::net::SocketAddr;
#[cfg(feature = "http-enrichment")]
use std::time::Duration as StdDuration;
#[cfg(feature = "http-enrichment")]
use std::time::Instant;

/// Maximum number of top remote destinations retained per client summary.
const TOP_DESTINATIONS: usize = 5;

/// Maximum number of top destinations retained per device in the grouped device report.
const DEVICE_TOP_DESTINATIONS: usize = 3;

/// Maximum number of local IP addresses displayed per MAC-grouped device.
const MAX_DEVICE_ADDRESSES: usize = 3;

/// Maximum `(wan, client, destination)` entries held in memory per ranking pass (~4 MiB).
const DESTINATION_BATCH_LIMIT: usize = 32_768;

/// Aggregated traffic bytes for one remote destination IP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationTotal {
    pub address: IpAddr,
    pub hostname: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Aggregated traffic summary for one LAN client on a single WAN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSummary {
    pub ip: IpAddr,
    pub mac: String,
    pub hostname: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub top_destinations: Vec<DestinationTotal>,
}

/// Totals of the stored intervals that one rejection reason removed from a report window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedTotals {
    pub duration_ns: i64,
    /// Bytes that the WAN interface counted in these intervals.
    pub wan_rx_bytes: u64,
    pub wan_tx_bytes: u64,
    /// Bytes that connection tracking attributed to clients before the rejection.
    pub client_rx_bytes: u64,
    pub client_tx_bytes: u64,
}

/// Measured coverage of one WAN's client attribution over a report window.
///
/// Sampled time is the time with stored intervals. Verified time is the sampled time
/// in which the client byte counts passed the check against the WAN interface counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub window_ns: i64,
    pub sampled_ns: i64,
    pub verified_ns: i64,
    /// Bytes that the WAN interface counted in the sampled time.
    pub wan_rx_bytes: u64,
    pub wan_tx_bytes: u64,
    /// Bytes of all clients in the verified time, including clients below the top ranks.
    pub verified_rx_bytes: u64,
    pub verified_tx_bytes: u64,
    /// Rejected intervals by reason.
    pub rejected: BTreeMap<String, RejectedTotals>,
    /// True when the report could not read part of the stored traffic history.
    pub history_unreadable: bool,
}

impl Coverage {
    /// Return the part of the window without stored intervals.
    pub fn unsampled_ns(&self) -> i64 {
        self.window_ns.saturating_sub(self.sampled_ns).max(0)
    }
}

/// Ranked top talkers and measured coverage for a single WAN over a report window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanTopTalkers {
    pub wan: String,
    pub coverage: Coverage,
    pub clients: Vec<ClientSummary>,
}

/// Enriched remote destination total for one MAC-grouped LAN device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDestinationTotal {
    pub address: IpAddr,
    pub reverse_dns: String,
    pub network: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// MAC-grouped LAN device traffic summary and bidirectional rate series.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub key: String,
    pub hostname: String,
    pub mac: String,
    pub addresses: Vec<IpAddr>,
    pub mac_vendor: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub top_destinations: Vec<DeviceDestinationTotal>,
    pub down_mbps: Vec<Option<f64>>,
    pub up_mbps: Vec<Option<f64>>,
}

/// MAC-grouped top devices, destinations, coverage, and bidirectional chart series for one WAN.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WanDeviceTraffic {
    pub wan: String,
    pub coverage: Coverage,
    pub devices: Vec<DeviceSummary>,
    pub other_down_mbps: Vec<Option<f64>>,
    pub other_up_mbps: Vec<Option<f64>>,
    pub total_down_mbps: Vec<Option<f64>>,
    pub total_up_mbps: Vec<Option<f64>>,
    pub step_secs: i64,
}

/// Metadata lookup provider for MAC vendors, local hostnames, reverse DNS, and destination networks.
pub trait TrafficEnricher: Send + Sync {
    /// Resolve a human-readable vendor name for `mac` (or `"Unknown"`).
    fn enrich_mac_vendor(&self, mac: &str) -> String;
    /// Resolve a local hostname for `ip` when DHCP leases did not provide one.
    fn enrich_local_hostname(&self, ip: IpAddr) -> Option<String>;
    /// Resolve `(reverse_dns, network)` for a remote destination `ip`.
    fn enrich_destination(&self, ip: IpAddr) -> (String, String);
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

fn is_valid_mac(mac: &str) -> bool {
    mac.len() == 17
        && mac.split(':').enumerate().all(|(idx, part)| {
            idx < 6 && part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit())
        })
        && mac.split(':').count() == 6
}

fn is_locally_administered_mac(mac: &str) -> bool {
    is_valid_mac(mac) && u8::from_str_radix(&mac[..2], 16).is_ok_and(|octet| octet & 2 != 0)
}

fn reverse_dns(ip: IpAddr) -> Option<String> {
    let flags = libc::NI_NAMEREQD | libc::NI_NUMERICSERV;
    let (name, _) = dns_lookup::getnameinfo(&SocketAddr::new(ip, 0), flags).ok()?;
    Some(name.trim_end_matches('.').to_owned())
}

#[cfg(feature = "http-enrichment")]
mod http_enrich {
    use super::*;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use std::collections::HashMap;
    use std::fs::File;
    use std::io::BufReader;
    use std::io::Read;
    use std::path::Path;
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

#[derive(Default)]
struct ClientAccumulator {
    mac: String,
    hostname: String,
    rx_bytes: u64,
    tx_bytes: u64,
    destinations: BTreeMap<IpAddr, (u64, u64)>,
}

#[derive(Default)]
struct WanAccumulator {
    measured: Coverage,
    sampled: Vec<Span>,
    verified: Vec<Span>,
    clients: BTreeMap<IpAddr, ClientAccumulator>,
}

fn span_ns(span: &Span) -> i64 {
    (span.end - span.start)
        .num_nanoseconds()
        .unwrap_or(i64::MAX)
}

fn merged_ns(mut spans: Vec<Span>) -> i64 {
    merge_spans(&mut spans);
    spans
        .iter()
        .fold(0_i64, |total, span| total.saturating_add(span_ns(span)))
}

fn clip(spans: &[Span], start: DateTime<Utc>, end: DateTime<Utc>) -> Vec<Span> {
    spans
        .iter()
        .filter_map(|span| {
            let clipped = Span {
                start: span.start.max(start),
                end: span.end.min(end),
            };
            (clipped.start < clipped.end).then_some(clipped)
        })
        .collect()
}

/// Return the rejection reason and the client byte totals of a bucket that a report
/// must leave out of the rankings.
fn rejection_of(bucket: &WanBucket, max_link_mbps: u64) -> Option<(String, u64, u64)> {
    if let Some(record) = &bucket.rejection {
        return Some((
            record.reason.clone(),
            record.client_rx_bytes,
            record.client_tx_bytes,
        ));
    }
    let reason = bucket.check_reason(max_link_mbps)?;
    let (client_rx, client_tx) = bucket.attributed_totals();
    Some((reason.describe().to_owned(), client_rx, client_tx))
}

fn find_binding(identity: &ClientIdentitySnapshot, client_ip: IpAddr) -> Option<&ClientBinding> {
    identity
        .bindings
        .iter()
        .find(|binding| binding.address == client_ip)
}

fn total_volume(rx_bytes: u64, tx_bytes: u64) -> u128 {
    u128::from(rx_bytes) + u128::from(tx_bytes)
}

/// Aggregate per-WAN top talkers and per-client top destinations over `[start, end)`.
///
/// Clients are sorted by `rx_bytes + tx_bytes` descending (ties broken by IP ascending)
/// and truncated to `top_n`. Each client's `top_destinations` are sorted by
/// `rx_bytes + tx_bytes` descending (ties broken by destination IP ascending).
pub fn per_wan_top_talkers(
    store: &history::Store,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    top_n: usize,
) -> BTreeMap<String, WanTopTalkers> {
    let mut wans: BTreeMap<String, WanAccumulator> = BTreeMap::new();
    let mut history_unreadable = false;
    let max_link_mbps = store.max_link_mbps();
    let window_ns = (end - start).num_nanoseconds().unwrap_or(i64::MAX).max(0);

    let scan_result = store.scan_range(start, end, &mut |item| {
        match item {
            // The window has no stored intervals for the time that a collector stop lost.
            ScanItem::Gap(_) => {}
            ScanItem::Bucket(stored, identity) => {
                let wan_acc = wans.entry(stored.bucket.wan.clone()).or_default();
                let spans = clip(&stored.bucket.coverage, start, end);
                let measured = &mut wan_acc.measured;
                measured.wan_rx_bytes =
                    measured.wan_rx_bytes.saturating_add(stored.bucket.rx_bytes);
                measured.wan_tx_bytes =
                    measured.wan_tx_bytes.saturating_add(stored.bucket.tx_bytes);
                wan_acc.sampled.extend_from_slice(&spans);

                if let Some((reason, client_rx, client_tx)) =
                    rejection_of(&stored.bucket, max_link_mbps)
                {
                    let totals = measured.rejected.entry(reason).or_default();
                    totals.duration_ns = spans.iter().fold(totals.duration_ns, |total, span| {
                        total.saturating_add(span_ns(span))
                    });
                    totals.wan_rx_bytes =
                        totals.wan_rx_bytes.saturating_add(stored.bucket.rx_bytes);
                    totals.wan_tx_bytes =
                        totals.wan_tx_bytes.saturating_add(stored.bucket.tx_bytes);
                    totals.client_rx_bytes = totals.client_rx_bytes.saturating_add(client_rx);
                    totals.client_tx_bytes = totals.client_tx_bytes.saturating_add(client_tx);
                    return Ok(());
                }
                wan_acc.verified.extend(spans);
                for flow in &stored.bucket.flows {
                    measured.verified_rx_bytes =
                        measured.verified_rx_bytes.saturating_add(flow.rx_bytes);
                    measured.verified_tx_bytes =
                        measured.verified_tx_bytes.saturating_add(flow.tx_bytes);
                    let client = wan_acc.clients.entry(flow.client_ip).or_default();
                    if let Some(binding) =
                        identity.and_then(|snap| find_binding(snap, flow.client_ip))
                    {
                        if client.mac.is_empty() && !binding.mac.is_empty() {
                            client.mac.clone_from(&binding.mac);
                        }
                        if client.hostname.is_empty() && !binding.hostname.is_empty() {
                            client.hostname.clone_from(&binding.hostname);
                        }
                    }
                    client.rx_bytes = client.rx_bytes.saturating_add(flow.rx_bytes);
                    client.tx_bytes = client.tx_bytes.saturating_add(flow.tx_bytes);
                    let dest = client
                        .destinations
                        .entry(flow.destination_ip)
                        .or_insert((0, 0));
                    dest.0 = dest.0.saturating_add(flow.rx_bytes);
                    dest.1 = dest.1.saturating_add(flow.tx_bytes);
                }
            }
        }
        Ok(())
    });

    if let Err(err) = scan_result {
        eprintln!("Failed to scan traffic history for top talkers: {err:#}");
        history_unreadable = true;
    }

    let mut report = BTreeMap::new();
    for (wan, acc) in wans {
        let mut coverage = acc.measured;
        coverage.window_ns = window_ns;
        coverage.sampled_ns = merged_ns(acc.sampled);
        coverage.verified_ns = merged_ns(acc.verified);
        coverage.history_unreadable = history_unreadable;
        let mut clients: Vec<ClientSummary> = acc
            .clients
            .into_iter()
            .map(|(ip, client)| {
                let mut top_destinations: Vec<DestinationTotal> = client
                    .destinations
                    .into_iter()
                    .map(|(address, (rx_bytes, tx_bytes))| DestinationTotal {
                        address,
                        hostname: None,
                        rx_bytes,
                        tx_bytes,
                    })
                    .collect();
                top_destinations.sort_by(|a, b| {
                    total_volume(b.rx_bytes, b.tx_bytes)
                        .cmp(&total_volume(a.rx_bytes, a.tx_bytes))
                        .then_with(|| a.address.cmp(&b.address))
                });
                top_destinations.truncate(TOP_DESTINATIONS);
                ClientSummary {
                    ip,
                    mac: client.mac,
                    hostname: client.hostname,
                    rx_bytes: client.rx_bytes,
                    tx_bytes: client.tx_bytes,
                    top_destinations,
                }
            })
            .collect();
        clients.sort_by(|a, b| {
            total_volume(b.rx_bytes, b.tx_bytes)
                .cmp(&total_volume(a.rx_bytes, a.tx_bytes))
                .then_with(|| a.ip.cmp(&b.ip))
        });
        clients.truncate(top_n);
        report.insert(
            wan.clone(),
            WanTopTalkers {
                wan,
                coverage,
                clients,
            },
        );
    }
    report
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DeviceKey {
    Mac(String),
    Address(IpAddr),
}

impl DeviceKey {
    fn from_binding(binding: Option<&ClientBinding>, ip: IpAddr) -> Self {
        match binding.filter(|b| !b.mac.is_empty()) {
            Some(b) => Self::Mac(b.mac.clone()),
            None => Self::Address(ip),
        }
    }

    fn as_label(&self) -> String {
        match self {
            Self::Mac(mac) => mac.clone(),
            Self::Address(ip) => ip.to_string(),
        }
    }

    fn mac_str(&self) -> &str {
        match self {
            Self::Mac(mac) => mac.as_str(),
            Self::Address(_) => "",
        }
    }
}

fn select_top<K: Ord>(top: &mut Vec<(K, (u64, u64))>, key: K, bytes: (u64, u64), limit: usize) {
    top.push((key, bytes));
    top.sort_unstable_by(|(a, x), (b, y)| {
        total_volume(y.0, y.1)
            .cmp(&total_volume(x.0, x.1))
            .then_with(|| a.cmp(b))
    });
    top.truncate(limit);
}

#[derive(Default)]
struct DevicePass1Wan {
    measured: Coverage,
    sampled: Vec<Span>,
    verified: Vec<Span>,
    totals: BTreeMap<DeviceKey, (u64, u64)>,
    total_slots: Vec<Option<(u64, u64)>>,
    verified_slots: Vec<bool>,
}

#[derive(Default)]
struct WinnerDevice {
    hostname: String,
    addresses: Vec<IpAddr>,
    rx_bytes: u64,
    tx_bytes: u64,
    slots: BTreeMap<usize, (u64, u64)>,
}

/// Aggregate MAC-grouped top devices, destinations, coverage, and 5-minute/hourly traffic slots
/// using bounded-memory multi-pass scanning.
pub fn per_wan_device_traffic(
    store: &history::Store,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    top_n: usize,
    enricher: &dyn TrafficEnricher,
) -> BTreeMap<String, WanDeviceTraffic> {
    let max_link_mbps = store.max_link_mbps();
    let window_secs = (end - start).num_seconds().max(60);
    let window_ns = (end - start).num_nanoseconds().unwrap_or(i64::MAX).max(0);
    let step_secs: i64 = if window_secs > 86_400 { 3600 } else { 300 };
    let slot_count = ((window_secs + step_secs - 1) / step_secs).max(1) as usize;
    let slot_of = |ts: DateTime<Utc>| -> usize {
        let offset = (ts - start).num_seconds().max(0);
        ((offset / step_secs) as usize).min(slot_count.saturating_sub(1))
    };

    let mut pass1: BTreeMap<String, DevicePass1Wan> = BTreeMap::new();
    let mut history_unreadable = false;

    let scan1 = store.scan_range(start, end, &mut |item| {
        if let ScanItem::Bucket(stored, identity) = item {
            let wan_acc =
                pass1
                    .entry(stored.bucket.wan.clone())
                    .or_insert_with(|| DevicePass1Wan {
                        total_slots: vec![None; slot_count],
                        verified_slots: vec![false; slot_count],
                        ..DevicePass1Wan::default()
                    });
            let spans = clip(&stored.bucket.coverage, start, end);
            let measured = &mut wan_acc.measured;
            measured.wan_rx_bytes = measured.wan_rx_bytes.saturating_add(stored.bucket.rx_bytes);
            measured.wan_tx_bytes = measured.wan_tx_bytes.saturating_add(stored.bucket.tx_bytes);
            wan_acc.sampled.extend_from_slice(&spans);

            let slot_idx = slot_of(stored.start);
            let slot_entry = wan_acc.total_slots[slot_idx].get_or_insert((0, 0));
            slot_entry.0 = slot_entry.0.saturating_add(stored.bucket.rx_bytes);
            slot_entry.1 = slot_entry.1.saturating_add(stored.bucket.tx_bytes);

            if let Some((reason, client_rx, client_tx)) =
                rejection_of(&stored.bucket, max_link_mbps)
            {
                let totals = measured.rejected.entry(reason).or_default();
                totals.duration_ns = spans.iter().fold(totals.duration_ns, |total, span| {
                    total.saturating_add(span_ns(span))
                });
                totals.wan_rx_bytes = totals.wan_rx_bytes.saturating_add(stored.bucket.rx_bytes);
                totals.wan_tx_bytes = totals.wan_tx_bytes.saturating_add(stored.bucket.tx_bytes);
                totals.client_rx_bytes = totals.client_rx_bytes.saturating_add(client_rx);
                totals.client_tx_bytes = totals.client_tx_bytes.saturating_add(client_tx);
                return Ok(());
            }

            wan_acc.verified.extend(spans);
            wan_acc.verified_slots[slot_idx] = true;
            for flow in &stored.bucket.flows {
                measured.verified_rx_bytes =
                    measured.verified_rx_bytes.saturating_add(flow.rx_bytes);
                measured.verified_tx_bytes =
                    measured.verified_tx_bytes.saturating_add(flow.tx_bytes);
                let binding = identity.and_then(|snap| find_binding(snap, flow.client_ip));
                let key = DeviceKey::from_binding(binding, flow.client_ip);
                let entry = wan_acc.totals.entry(key).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(flow.rx_bytes);
                entry.1 = entry.1.saturating_add(flow.tx_bytes);
            }
        }
        Ok(())
    });
    if let Err(err) = scan1 {
        eprintln!("Failed to scan traffic history for device traffic: {err:#}");
        history_unreadable = true;
    }

    let mut winners: BTreeMap<(String, DeviceKey), WinnerDevice> = BTreeMap::new();
    for (wan, acc) in &pass1 {
        let mut top = Vec::new();
        for (key, &bytes) in &acc.totals {
            select_top(&mut top, key.clone(), bytes, top_n);
        }
        for (key, (rx_bytes, tx_bytes)) in top {
            winners.insert(
                (wan.clone(), key),
                WinnerDevice {
                    rx_bytes,
                    tx_bytes,
                    ..WinnerDevice::default()
                },
            );
        }
    }

    type DestinationRankMap = BTreeMap<(String, DeviceKey), Vec<(IpAddr, (u64, u64))>>;
    // Bounded-memory passes over destination pairs for ONLY the top devices per WAN.
    let mut destinations: DestinationRankMap = BTreeMap::new();
    if !winners.is_empty() {
        let mut after: Option<(String, DeviceKey, IpAddr)> = None;
        loop {
            let first_pass = after.is_none();
            let mut batch: BTreeMap<(String, DeviceKey, IpAddr), (u64, u64)> = BTreeMap::new();
            let mut more = false;
            let scan_dest = store.scan_range(start, end, &mut |item| {
                let ScanItem::Bucket(stored, identity) = item else {
                    return Ok(());
                };
                if rejection_of(&stored.bucket, max_link_mbps).is_some() {
                    return Ok(());
                }
                let slot_idx = slot_of(stored.start);
                for flow in &stored.bucket.flows {
                    let binding = identity.and_then(|snap| find_binding(snap, flow.client_ip));
                    let dev_key = DeviceKey::from_binding(binding, flow.client_ip);
                    let map_key = (stored.bucket.wan.clone(), dev_key.clone());
                    let Some(winner) = winners.get_mut(&map_key) else {
                        continue;
                    };
                    if first_pass {
                        if let Some(b) = binding
                            && !b.hostname.is_empty()
                            && winner.hostname.is_empty()
                        {
                            winner.hostname.clone_from(&b.hostname);
                        }
                        if winner.addresses.len() < MAX_DEVICE_ADDRESSES
                            && !winner.addresses.contains(&flow.client_ip)
                        {
                            winner.addresses.push(flow.client_ip);
                        }
                        let slot_val = winner.slots.entry(slot_idx).or_insert((0, 0));
                        slot_val.0 = slot_val.0.saturating_add(flow.rx_bytes);
                        slot_val.1 = slot_val.1.saturating_add(flow.tx_bytes);
                    }
                    let dest_key = (stored.bucket.wan.clone(), dev_key, flow.destination_ip);
                    if after.as_ref().is_some_and(|prev| &dest_key <= prev) {
                        continue;
                    }
                    if batch.len() == DESTINATION_BATCH_LIMIT
                        && batch
                            .last_key_value()
                            .is_some_and(|(last, _)| &dest_key > last)
                    {
                        more = true;
                        continue;
                    }
                    let entry = batch.entry(dest_key).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(flow.rx_bytes);
                    entry.1 = entry.1.saturating_add(flow.tx_bytes);
                    if batch.len() > DESTINATION_BATCH_LIMIT {
                        batch.pop_last();
                        more = true;
                    }
                }
                Ok(())
            });
            if let Err(err) = scan_dest {
                eprintln!("Failed to scan destinations for device traffic: {err:#}");
                history_unreadable = true;
                break;
            }
            for ((wan, dev_key, dest_ip), bytes) in batch {
                after = Some((wan.clone(), dev_key.clone(), dest_ip));
                select_top(
                    destinations.entry((wan, dev_key)).or_default(),
                    dest_ip,
                    bytes,
                    DEVICE_TOP_DESTINATIONS,
                );
            }
            if !more {
                break;
            }
        }
    }

    let rate_mbps = |bytes: u64| bytes as f64 * 8.0 / step_secs as f64 / 1_000_000.0;
    let mut report = BTreeMap::new();
    for (wan, acc) in pass1 {
        let mut coverage = acc.measured;
        coverage.window_ns = window_ns;
        coverage.sampled_ns = merged_ns(acc.sampled);
        coverage.verified_ns = merged_ns(acc.verified);
        coverage.history_unreadable = history_unreadable;

        let mut wan_winners: Vec<(DeviceKey, WinnerDevice)> = winners
            .iter()
            .filter(|((w, _), _)| w == &wan)
            .map(|((_, key), dev)| {
                (
                    key.clone(),
                    WinnerDevice {
                        hostname: dev.hostname.clone(),
                        addresses: dev.addresses.clone(),
                        rx_bytes: dev.rx_bytes,
                        tx_bytes: dev.tx_bytes,
                        slots: dev.slots.clone(),
                    },
                )
            })
            .collect();
        wan_winners.sort_by(|(a_key, a), (b_key, b)| {
            total_volume(b.rx_bytes, b.tx_bytes)
                .cmp(&total_volume(a.rx_bytes, a.tx_bytes))
                .then_with(|| a_key.cmp(b_key))
        });

        let mut other_down: Vec<Option<u64>> = acc
            .total_slots
            .iter()
            .map(|s| s.map(|(rx, _)| rx))
            .collect();
        let mut other_up: Vec<Option<u64>> = acc
            .total_slots
            .iter()
            .map(|s| s.map(|(_, tx)| tx))
            .collect();

        let mut devices = Vec::with_capacity(wan_winners.len());
        let mut seen_dest_ips: BTreeSet<IpAddr> = BTreeSet::new();
        for (dev_key, _) in &wan_winners {
            if let Some(dests) = destinations.get(&(wan.clone(), dev_key.clone())) {
                for (ip, _) in dests {
                    seen_dest_ips.insert(*ip);
                }
            }
        }
        let dest_meta: BTreeMap<IpAddr, (String, String)> = seen_dest_ips
            .into_iter()
            .map(|ip| (ip, enricher.enrich_destination(ip)))
            .collect();

        for (dev_key, dev) in wan_winners {
            let mut down_mbps = Vec::with_capacity(slot_count);
            let mut up_mbps = Vec::with_capacity(slot_count);
            for i in 0..slot_count {
                let (rx, tx) = dev.slots.get(&i).copied().unwrap_or((0, 0));
                if let Some(rem) = other_down[i].as_mut() {
                    *rem = rem.saturating_sub(rx);
                }
                if let Some(rem) = other_up[i].as_mut() {
                    *rem = rem.saturating_sub(tx);
                }
                down_mbps.push(acc.verified_slots[i].then(|| rate_mbps(rx)));
                up_mbps.push(acc.verified_slots[i].then(|| rate_mbps(tx)));
            }

            let hostname = if !dev.hostname.is_empty() {
                dev.hostname
            } else {
                dev.addresses
                    .first()
                    .and_then(|ip| enricher.enrich_local_hostname(*ip))
                    .unwrap_or_default()
            };
            let mac = dev_key.mac_str().to_owned();
            let mac_vendor = enricher.enrich_mac_vendor(&mac);
            let top_destinations = destinations
                .get(&(wan.clone(), dev_key.clone()))
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|(address, (rx_bytes, tx_bytes))| {
                    let (reverse_dns, network) = dest_meta
                        .get(&address)
                        .cloned()
                        .unwrap_or_else(|| ("Unknown".to_owned(), "Unknown".to_owned()));
                    DeviceDestinationTotal {
                        address,
                        reverse_dns,
                        network,
                        rx_bytes,
                        tx_bytes,
                    }
                })
                .collect();

            devices.push(DeviceSummary {
                key: dev_key.as_label(),
                hostname,
                mac,
                addresses: dev.addresses,
                mac_vendor,
                rx_bytes: dev.rx_bytes,
                tx_bytes: dev.tx_bytes,
                top_destinations,
                down_mbps,
                up_mbps,
            });
        }

        let other_down_mbps = other_down.into_iter().map(|v| v.map(rate_mbps)).collect();
        let other_up_mbps = other_up.into_iter().map(|v| v.map(rate_mbps)).collect();
        let total_down_mbps = acc
            .total_slots
            .iter()
            .map(|s| s.map(|(rx, _)| rate_mbps(rx)))
            .collect();
        let total_up_mbps = acc
            .total_slots
            .iter()
            .map(|s| s.map(|(_, tx)| rate_mbps(tx)))
            .collect();

        report.insert(
            wan.clone(),
            WanDeviceTraffic {
                wan,
                coverage,
                devices,
                other_down_mbps,
                other_up_mbps,
                total_down_mbps,
                total_up_mbps,
                step_secs,
            },
        );
    }
    report
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::ATTRIBUTION_SOURCE;
    use crate::traffic::FlowDelta;
    use crate::traffic::Time;
    use crate::traffic::coverage::CLIENTS_EXCEED_WAN;
    use crate::traffic::coverage::Span;
    use crate::traffic::coverage::WanBucket;
    use anyhow::Context;
    use anyhow::Result;
    use chrono::Duration;
    use ipnet::IpNet;
    use std::net::Ipv4Addr;

    #[test]
    fn per_wan_top_talkers_ranks_clients_and_destinations_across_dual_wans() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state_dir = root.path().join("state");
        let runtime_dir = root.path().join("run");
        let base = Time::from_timestamp(1_735_300_800, 0).context("base timestamp")?;

        let client_a = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let client_b = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        let dest_small = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let dest_large = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

        let identity = ClientIdentitySnapshot {
            at: base,
            prefixes: vec![IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24)?],
            router: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
            bindings: vec![
                ClientBinding {
                    address: client_a,
                    mac: "aa:bb:cc:dd:ee:01".to_owned(),
                    hostname: "alpha".to_owned(),
                },
                ClientBinding {
                    address: client_b,
                    mac: "aa:bb:cc:dd:ee:02".to_owned(),
                    hostname: "beta".to_owned(),
                },
            ],
        };

        let mut store = history::Store::open(&state_dir, &runtime_dir, 1_000)?;
        let span = Span {
            start: base,
            end: base + Duration::seconds(5),
        };

        let mut wans = BTreeMap::new();
        // WAN 1: complete with two clients and two destinations for the top client.
        wans.insert(
            "wan1".to_owned(),
            WanBucket {
                wan: "wan1".to_owned(),
                attribution_source: ATTRIBUTION_SOURCE.to_owned(),
                complete: true,
                rx_bytes: 90_000,
                tx_bytes: 40_000,
                flows: vec![
                    FlowDelta {
                        client_ip: client_a,
                        destination_ip: dest_small,
                        protocol: 6,
                        rx_bytes: 20_000,
                        tx_bytes: 5_000,
                    },
                    FlowDelta {
                        client_ip: client_b,
                        destination_ip: dest_small,
                        protocol: 6,
                        rx_bytes: 10_000,
                        tx_bytes: 5_000,
                    },
                    FlowDelta {
                        client_ip: client_b,
                        destination_ip: dest_large,
                        protocol: 6,
                        rx_bytes: 60_000,
                        tx_bytes: 30_000,
                    },
                ],
                coverage: vec![span],
                check_coverage: vec![span],
                rx_limit: 90_000,
                tx_limit: 40_000,
                rejection: None,
            },
        );
        // WAN 2: incomplete bucket (interface bytes retained, flows uncorroborated).
        let mut wan2_bucket = WanBucket {
            wan: "wan2".to_owned(),
            attribution_source: ATTRIBUTION_SOURCE.to_owned(),
            complete: true,
            rx_bytes: 500_000,
            tx_bytes: 200_000,
            flows: vec![FlowDelta {
                client_ip: client_a,
                destination_ip: dest_small,
                protocol: 6,
                rx_bytes: 900_000,
                tx_bytes: 100_000,
            }],
            coverage: vec![span],
            check_coverage: vec![span],
            rx_limit: 500_000,
            tx_limit: 200_000,
            rejection: None,
        };
        wan2_bucket.mark_incomplete(CLIENTS_EXCEED_WAN);
        assert_eq!(wan2_bucket.flows.len(), 1);
        wans.insert("wan2".to_owned(), wan2_bucket);

        store.record_interval(base, base + Duration::seconds(5), &identity, wans)?;
        store.flush_minutes(base + Duration::seconds(65), false, true)?;

        let mut wan2_stored_flows = 0usize;
        store.scan_range(base, base + Duration::hours(1), &mut |item| {
            if let ScanItem::Bucket(stored, _) = item
                && stored.bucket.wan == "wan2"
            {
                wan2_stored_flows += stored.bucket.flows.len();
            }
            Ok(())
        })?;
        assert_eq!(wan2_stored_flows, 1);

        let report = per_wan_top_talkers(&store, base, base + Duration::hours(1), 5);
        assert_eq!(report.len(), 2);

        let five_seconds_ns = 5_000_000_000;
        let wan1 = report.get("wan1").context("missing wan1 report")?;
        assert!(wan1.coverage.rejected.is_empty());
        assert_eq!(wan1.coverage.unsampled_ns(), 719 * five_seconds_ns);
        assert_eq!(wan1.coverage.window_ns, 720 * five_seconds_ns);
        assert_eq!(wan1.coverage.sampled_ns, five_seconds_ns);
        assert_eq!(wan1.coverage.verified_ns, five_seconds_ns);
        assert_eq!(wan1.coverage.wan_rx_bytes, 90_000);
        assert_eq!(wan1.coverage.verified_rx_bytes, 90_000);
        assert_eq!(wan1.coverage.verified_tx_bytes, 40_000);
        assert_eq!(wan1.clients.len(), 2);
        // client_b total = 105_000 > client_a total = 25_000
        assert_eq!(wan1.clients[0].ip, client_b);
        assert_eq!(wan1.clients[0].hostname, "beta");
        assert_eq!(wan1.clients[0].mac, "aa:bb:cc:dd:ee:02");
        assert_eq!(wan1.clients[0].rx_bytes, 70_000);
        assert_eq!(wan1.clients[0].tx_bytes, 35_000);
        assert_eq!(wan1.clients[0].top_destinations.len(), 2);
        assert_eq!(wan1.clients[0].top_destinations[0].address, dest_large);
        assert_eq!(wan1.clients[0].top_destinations[0].rx_bytes, 60_000);
        assert_eq!(wan1.clients[0].top_destinations[1].address, dest_small);
        assert_eq!(wan1.clients[0].top_destinations[1].rx_bytes, 10_000);

        assert_eq!(wan1.clients[1].ip, client_a);
        assert_eq!(wan1.clients[1].rx_bytes, 20_000);
        assert_eq!(wan1.clients[1].tx_bytes, 5_000);

        let wan2 = report.get("wan2").context("missing wan2 report")?;
        assert!(wan2.clients.is_empty());
        assert_eq!(wan2.coverage.sampled_ns, five_seconds_ns);
        assert_eq!(wan2.coverage.verified_ns, 0);
        assert_eq!(wan2.coverage.wan_rx_bytes, 500_000);
        assert_eq!(
            wan2.coverage.rejected.get(CLIENTS_EXCEED_WAN),
            Some(&RejectedTotals {
                duration_ns: five_seconds_ns,
                wan_rx_bytes: 500_000,
                wan_tx_bytes: 200_000,
                client_rx_bytes: 900_000,
                client_tx_bytes: 100_000,
            })
        );
        Ok(())
    }

    struct StubEnricher;

    impl TrafficEnricher for StubEnricher {
        fn enrich_mac_vendor(&self, mac: &str) -> String {
            if mac.starts_with("c4:f7:c1") {
                "Apple, Inc.".to_owned()
            } else {
                "Locally administered MAC".to_owned()
            }
        }

        fn enrich_local_hostname(&self, _ip: IpAddr) -> Option<String> {
            None
        }

        fn enrich_destination(&self, ip: IpAddr) -> (String, String) {
            (format!("ptr-{ip}"), "Example Net (AS65000)".to_owned())
        }
    }

    #[test]
    fn per_wan_device_traffic_groups_ipv4_and_ipv6_by_mac_and_enriches() -> Result<()> {
        use std::net::Ipv6Addr;
        let root = tempfile::tempdir()?;
        let state_dir = root.path().join("state");
        let runtime_dir = root.path().join("run");
        let base = Time::from_timestamp(1_735_300_800, 0).context("base timestamp")?;
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 230, 0, 41));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x5a8, 0x4296, 0x1f00, 0, 0, 0, 41));
        let dest = IpAddr::V4(Ipv4Addr::new(17, 253, 5, 150));

        let identity = ClientIdentitySnapshot {
            at: base,
            prefixes: vec![IpNet::new(IpAddr::V4(Ipv4Addr::new(10, 230, 0, 0)), 24)?],
            router: vec![IpAddr::V4(Ipv4Addr::new(10, 230, 0, 1))],
            bindings: vec![
                ClientBinding {
                    address: v4,
                    mac: "c4:f7:c1:11:36:ba".to_owned(),
                    hostname: "LivingRmAppleTV".to_owned(),
                },
                ClientBinding {
                    address: v6,
                    mac: "c4:f7:c1:11:36:ba".to_owned(),
                    hostname: "LivingRmAppleTV".to_owned(),
                },
            ],
        };

        let mut store = history::Store::open(&state_dir, &runtime_dir, 1_000)?;
        let span = Span {
            start: base,
            end: base + Duration::seconds(5),
        };
        let mut wans = BTreeMap::new();
        wans.insert(
            "sonic".to_owned(),
            WanBucket {
                wan: "sonic".to_owned(),
                attribution_source: ATTRIBUTION_SOURCE.to_owned(),
                complete: true,
                rx_bytes: 150_000,
                tx_bytes: 30_000,
                flows: vec![
                    FlowDelta {
                        client_ip: v4,
                        destination_ip: dest,
                        protocol: 6,
                        rx_bytes: 100_000,
                        tx_bytes: 20_000,
                    },
                    FlowDelta {
                        client_ip: v6,
                        destination_ip: dest,
                        protocol: 6,
                        rx_bytes: 50_000,
                        tx_bytes: 10_000,
                    },
                ],
                coverage: vec![span],
                check_coverage: vec![span],
                rx_limit: 150_000,
                tx_limit: 30_000,
                rejection: None,
            },
        );
        store.record_interval(base, base + Duration::seconds(5), &identity, wans)?;
        store.flush_minutes(base + Duration::seconds(65), false, true)?;

        let report =
            per_wan_device_traffic(&store, base, base + Duration::hours(1), 5, &StubEnricher);
        let sonic = report.get("sonic").context("missing sonic device report")?;
        assert_eq!(sonic.devices.len(), 1);
        let dev = &sonic.devices[0];
        assert_eq!(dev.hostname, "LivingRmAppleTV");
        assert_eq!(dev.mac, "c4:f7:c1:11:36:ba");
        assert_eq!(dev.mac_vendor, "Apple, Inc.");
        assert_eq!(dev.addresses.len(), 2);
        assert_eq!(dev.rx_bytes, 150_000);
        assert_eq!(dev.tx_bytes, 30_000);
        assert_eq!(dev.top_destinations.len(), 1);
        assert_eq!(dev.top_destinations[0].reverse_dns, "ptr-17.253.5.150");
        assert_eq!(dev.top_destinations[0].network, "Example Net (AS65000)");
        Ok(())
    }
}
