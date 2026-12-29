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
}
