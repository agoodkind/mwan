//! Per-WAN top talker and top destination traffic report aggregation.

use super::history;
use super::history::ScanItem;
use crate::platform::ClientBinding;
use crate::platform::ClientIdentitySnapshot;
use chrono::DateTime;
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Maximum number of top remote destinations retained per client summary.
const TOP_DESTINATIONS: usize = 5;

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

/// Ranked top talkers and completeness status for a single WAN over a report window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanTopTalkers {
    pub wan: String,
    pub complete: bool,
    pub clients: Vec<ClientSummary>,
}

#[derive(Default)]
struct ClientAccumulator {
    mac: String,
    hostname: String,
    rx_bytes: u64,
    tx_bytes: u64,
    destinations: BTreeMap<IpAddr, (u64, u64)>,
}

struct WanAccumulator {
    complete: bool,
    clients: BTreeMap<IpAddr, ClientAccumulator>,
}

impl Default for WanAccumulator {
    fn default() -> Self {
        Self {
            complete: true,
            clients: BTreeMap::new(),
        }
    }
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
    let mut had_gap = false;
    let max_link_mbps = store.max_link_mbps();

    let scan_result = store.scan_range(start, end, &mut |item| {
        match item {
            ScanItem::Gap(_) => {
                had_gap = true;
            }
            ScanItem::Bucket(stored, identity) => {
                let wan_acc = wans.entry(stored.bucket.wan.clone()).or_default();
                if !stored.bucket.complete || !stored.bucket.check(max_link_mbps) {
                    wan_acc.complete = false;
                    return Ok(());
                }
                for flow in &stored.bucket.flows {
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
        had_gap = true;
    }

    let mut report = BTreeMap::new();
    for (wan, acc) in wans {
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
                complete: acc.complete && !had_gap,
                clients,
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
            },
        );
        // WAN 2: incomplete bucket (interface bytes retained, flows uncorroborated).
        let mut wan2_bucket = WanBucket {
            wan: "wan2".to_owned(),
            attribution_source: ATTRIBUTION_SOURCE.to_owned(),
            complete: true,
            rx_bytes: 500_000,
            tx_bytes: 200_000,
            flows: vec![],
            coverage: vec![span],
            check_coverage: vec![span],
            rx_limit: 500_000,
            tx_limit: 200_000,
        };
        wan2_bucket.mark_incomplete();
        wans.insert("wan2".to_owned(), wan2_bucket);

        store.record_interval(base, base + Duration::seconds(5), &identity, wans)?;
        store.flush_minutes(base + Duration::seconds(65), false, true)?;

        let report = per_wan_top_talkers(&store, base, base + Duration::hours(1), 5);
        assert_eq!(report.len(), 2);

        let wan1 = report.get("wan1").context("missing wan1 report")?;
        assert!(wan1.complete);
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
        assert!(!wan2.complete);
        assert!(wan2.clients.is_empty());
        Ok(())
    }
}
