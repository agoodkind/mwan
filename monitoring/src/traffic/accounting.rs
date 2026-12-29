//! Multi-WAN conntrack flow accounting, restart counter preservation, and per-WAN corroboration.

use super::ATTRIBUTION_SOURCE;
use super::FlowDelta;
use super::Pair;
use super::Time;
use super::client_direction;
use super::coverage::CLIENTS_EXCEED_WAN;
use super::coverage::Span;
use super::coverage::WanBucket;
use super::coverage::byte_limit;
use crate::config::TrafficConfig;
use crate::platform::ClientIdentitySnapshot;
use crate::platform::ProviderInfo;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::Duration;
use ipnet::IpNet;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::net::IpAddr;

const MAX_FLOWS: usize = 65_536;
const MAX_PENDING: usize = 65_536;
const MAX_REORDERED: usize = 2048;
const MAX_CLOSED: usize = 16_384;

/// Rejection text when the collector did not read counters for the WAN's own interface.
const MISSING_UPLINK_COUNTERS: &str = "WAN interface counters are missing";

/// Rejection text when the interval does not end after it starts.
const EMPTY_INTERVAL: &str = "interval has no duration";

/// Rejection text when the WAN interface counted more bytes than the link rate permits.
const UPLINK_EXCEEDS_LINK_RATE: &str = "WAN interface bytes exceed the link rate";

/// Single conntrack flow observation parsed from netfilter messages.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Flow {
    #[serde(flatten)]
    pub pair: Pair,
    pub key: String,
    pub source_port: u16,
    pub destination_port: u16,
    pub reply_source_port: u16,
    pub reply_destination_port: u16,
    pub id: u32,
    pub zone: u16,
    pub source_zone: u16,
    pub reply_zone: u16,
    pub status: u32,
    pub mark: u32,
    pub tcp_state: u8,
    pub tcp_original_flags: u16,
    pub tcp_reply_flags: u16,
    pub icmp_id: u16,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub uploaded: u64,
    pub downloaded: u64,
    pub original_packets: u64,
    pub reply_packets: u64,
    pub baseline: bool,
    pub destroyed: bool,
    pub new: bool,
}

/// Unique connection identity combining the kernel conntrack ID and full 5-tuple/zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowKey {
    pub id: u32,
    pub zones: [u16; 3],
    pub protocol: u8,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub ports: [u16; 2],
    pub icmp: (u16, u8, u8),
}

// Hash on the kernel ID and ports while equality checks the full tuple on ID reuse.
impl std::hash::Hash for FlowKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u32(self.id);
        state.write_u16(self.ports[0]);
        state.write_u16(self.ports[1]);
    }
}

impl Flow {
    /// Construct a zeroed flow for `pair`.
    pub fn empty(pair: Pair) -> Self {
        Self {
            pair,
            key: String::new(),
            source_port: 0,
            destination_port: 0,
            reply_source_port: 0,
            reply_destination_port: 0,
            id: 0,
            zone: 0,
            source_zone: 0,
            reply_zone: 0,
            status: 0,
            mark: 0,
            tcp_state: 0,
            tcp_original_flags: 0,
            tcp_reply_flags: 0,
            icmp_id: 0,
            icmp_type: 0,
            icmp_code: 0,
            uploaded: 0,
            downloaded: 0,
            original_packets: 0,
            reply_packets: 0,
            baseline: false,
            destroyed: false,
            new: false,
        }
    }

    /// Return the `FlowKey` identifying this connection generation.
    pub fn flow_key(&self) -> FlowKey {
        FlowKey {
            id: self.id,
            zones: [self.zone, self.source_zone, self.reply_zone],
            protocol: self.pair.protocol,
            source: self.pair.source,
            destination: self.pair.destination,
            ports: [self.source_port, self.destination_port],
            icmp: (self.icmp_id, self.icmp_type, self.icmp_code),
        }
    }

    fn metadata(&self) -> (u32, u32, u8, u16, u16) {
        (
            self.status,
            self.mark,
            self.tcp_state,
            self.tcp_original_flags,
            self.tcp_reply_flags,
        )
    }
}

/// Active connection counter snapshot persisted across collector restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterSnapshot {
    pub key: FlowKey,
    pub reply: [IpAddr; 2],
    pub mark: u32,
    pub bytes: [u64; 2],
    pub packets: [u64; 2],
    #[serde(skip)]
    pub baseline: bool,
}

/// Interface byte counters for one WAN uplink (cumulative `/proc/net/dev` or interval delta).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanUplink {
    pub iface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl WanUplink {
    /// Compute the non-negative `(rx_bytes, tx_bytes)` delta since `previous` on the same interface.
    pub fn delta(&self, previous: &Self) -> Option<(u64, u64)> {
        if self.iface != previous.iface {
            return None;
        }
        Some((
            self.rx_bytes.checked_sub(previous.rx_bytes)?,
            self.tx_bytes.checked_sub(previous.tx_bytes)?,
        ))
    }
}

/// Routing and address metadata used to attribute conntrack flows to one WAN provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanContext {
    pub name: String,
    pub iface: String,
    pub addresses: Vec<IpAddr>,
    pub delegated_prefix: Option<IpNet>,
    pub fwmark: Option<u32>,
}

impl WanContext {
    /// Build a `WanContext` from `ProviderInfo` and its interface IP addresses.
    pub fn from_provider(provider: &ProviderInfo, addresses: Vec<IpAddr>) -> Self {
        let delegated_prefix = provider
            .delegated_prefix
            .trim()
            .parse::<IpNet>()
            .ok()
            .map(|net| net.trunc());
        Self {
            name: provider.name.clone(),
            iface: provider.interface_name.clone(),
            addresses,
            delegated_prefix,
            fwmark: None,
        }
    }
}

/// Rolling allowance of recent WAN bytes not yet reflected in kernel conntrack counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unmatched {
    pub entries: VecDeque<(Time, [u64; 2])>,
}

impl Unmatched {
    /// Clear all retained unattributed WAN byte allowances.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Keep the `wan` `[rx, tx]` bytes of a rejected interval as allowance.
    ///
    /// A rejected interval does not credit a client with any of its bytes. Connection
    /// tracking can still report hardware-forwarded bytes of that interval later.
    pub fn keep_rejected(&mut self, now: Time, wan: [u64; 2], offload_delay: Duration) {
        self.entries
            .retain(|&(at, _)| at <= now && now - at <= offload_delay);
        self.entries.push_back((now, wan));
    }

    /// Validate attributed `client_totals` `[rx, tx]` against interval `wan` `[rx, tx]`
    /// and rolling `offload_delay` allowance.
    ///
    /// Returns `Ok([rx_limit, tx_limit])` when recent WAN traffic explains `client_totals`,
    /// or `Err(recent_allowance)` when client bytes exceed recent WAN bytes.
    pub fn validate(
        &mut self,
        client_totals: [u64; 2],
        now: Time,
        wan: [u64; 2],
        offload_delay: Duration,
    ) -> std::result::Result<[u64; 2], [u128; 2]> {
        self.entries
            .retain(|&(at, _)| at <= now && now - at <= offload_delay);
        let recent = [0, 1].map(|side| {
            self.entries
                .iter()
                .map(|(_, bytes)| u128::from(bytes[side]))
                .sum::<u128>()
        });
        // Client bytes use the oldest WAN bytes first. Connection tracking reports
        // hardware-forwarded bytes after the interface counted them. During a steady
        // transfer the newest WAN bytes therefore stay unmatched until the next report,
        // and they are still present when the last late report of the transfer arrives.
        self.entries.push_back((now, wan));
        let explained = [0, 1]
            .into_iter()
            .all(|side| u128::from(client_totals[side]) <= recent[side] + u128::from(wan[side]));
        if !explained {
            return Err(recent);
        }
        let mut needed = client_totals;
        for (_, bytes) in &mut self.entries {
            for side in [0, 1] {
                let used = needed[side].min(bytes[side]);
                bytes[side] -= used;
                needed[side] -= used;
            }
        }
        Ok([0, 1].map(|side| wan[side].max(client_totals[side])))
    }
}

/// Return the time in which a connection's counter increase must fit the link rate.
///
/// The kernel adds the bytes of a hardware-forwarded connection to connection tracking
/// in steps. One reading can therefore contain traffic that the hardware forwarded up to
/// `counter_delay` before the previous reading.
fn rate_window(elapsed: Duration, counter_delay: Duration) -> Duration {
    if elapsed < Duration::zero() {
        elapsed
    } else {
        elapsed + counter_delay
    }
}

/// Per-flow plausibility check: valid IPv4/IPv6 packet size and within `max_link_mbps`.
pub fn plausible(bytes: u64, packets: u64, elapsed: Duration, max_link_mbps: u64) -> bool {
    elapsed >= Duration::zero()
        && bytes <= byte_limit(elapsed.num_milliseconds() as u64, max_link_mbps)
        && bytes >= packets.saturating_mul(20)
        && bytes <= packets.saturating_mul(65_535)
}

struct Previous {
    reply: [IpAddr; 2],
    baseline: bool,
    bytes: [u64; 2],
    packets: [u64; 2],
    metadata: (u32, u32, u8, u16, u16),
    at: Time,
    tainted: bool,
}

/// Accumulated flow deltas and active connection snapshots for one collection interval.
#[derive(Default, Debug)]
pub struct Pending {
    pub connections: Vec<CounterSnapshot>,
    pub pairs: HashMap<(Pair, u32), [u64; 2]>,
    pub rejection: Option<&'static str>,
    samples: usize,
}

impl Pending {
    /// Record an interval-wide accounting rejection reason.
    pub fn reject(&mut self, reason: &'static str) {
        self.rejection.get_or_insert(reason);
    }

    fn add(&mut self, pair: Pair, mark: u32, delta: [u64; 2]) {
        if delta == [0, 0] {
            return;
        }
        if self.samples >= MAX_PENDING {
            self.reject("pending traffic evidence exceeds accounting limit");
            return;
        }
        self.samples += 1;
        let count = self.pairs.entry((pair, mark)).or_default();
        for (total, increase) in count.iter_mut().zip(delta) {
            let Some(updated) = total.checked_add(increase) else {
                self.reject("traffic byte totals overflow");
                return;
            };
            *total = updated;
        }
    }

    /// Recover per-connection byte deltas across a restart for baseline flows present in `saved`.
    ///
    /// Returns `Ok(true)` when at least one baseline connection matched `saved`.
    pub fn recover(
        &mut self,
        saved: Vec<CounterSnapshot>,
        elapsed: Duration,
        max_link_mbps: u64,
    ) -> Result<bool> {
        ensure!(saved.len() <= MAX_FLOWS, "too many saved connections");
        let mut prior = HashMap::with_capacity(saved.len());
        for counter in saved {
            ensure!(
                prior
                    .insert(counter.key, (counter.reply, counter.bytes, counter.packets))
                    .is_none(),
                "duplicate saved connection"
            );
        }
        let mut matched = false;
        for index in 0..self.connections.len() {
            let row = self.connections[index];
            // A NEW event already contributed its bytes in the first dump.
            if !row.baseline {
                continue;
            }
            let Some((reply, old_bytes, old_packets)) = prior.remove(&row.key) else {
                continue;
            };
            if row.reply != reply {
                continue;
            }
            let mut delta = [0u64; 2];
            for (side, bytes) in delta.iter_mut().enumerate() {
                *bytes = row.bytes[side]
                    .checked_sub(old_bytes[side])
                    .context("connection byte counter reset")?;
                let packets = row.packets[side]
                    .checked_sub(old_packets[side])
                    .context("connection packet counter reset")?;
                ensure!(
                    plausible(*bytes, packets, elapsed, max_link_mbps),
                    "implausible connection counters after restart"
                );
            }
            matched = true;
            self.add(
                Pair {
                    protocol: row.key.protocol,
                    source: row.key.source,
                    destination: row.key.destination,
                    reply_source: row.reply[0],
                    reply_destination: row.reply[1],
                },
                row.mark,
                delta,
            );
        }
        Ok(matched)
    }
}

/// Multi-WAN conntrack accounting engine with independent per-WAN corroboration.
pub struct MultiWanAccounting {
    max_link_mbps: u64,
    offload_delay: Duration,
    previous: HashMap<FlowKey, Previous>,
    oldest: Option<Time>,
    awaiting_new: HashMap<FlowKey, (Flow, Time)>,
    closed: HashSet<FlowKey>,
    prior_closed: HashSet<FlowKey>,
    pending: Pending,
    unmatched: HashMap<String, Unmatched>,
}

impl MultiWanAccounting {
    /// Create a multi-WAN accounting engine using `config` rate and offload delay settings.
    pub fn new(config: &TrafficConfig) -> Self {
        Self {
            max_link_mbps: config.max_link_mbps,
            offload_delay: Duration::seconds(config.offload_delay_secs as i64),
            previous: HashMap::new(),
            oldest: None,
            awaiting_new: HashMap::new(),
            closed: HashSet::new(),
            prior_closed: HashSet::new(),
            pending: Pending::default(),
            unmatched: HashMap::new(),
        }
    }

    /// Return the configured maximum link speed in Mbps.
    pub fn max_link_mbps(&self) -> u64 {
        self.max_link_mbps
    }

    /// Return the configured hardware offload counter delay window.
    pub fn offload_delay(&self) -> Duration {
        self.offload_delay
    }

    /// Observe one conntrack dump or multicast event at timestamp `at`.
    pub fn observe(&mut self, flow: Flow, at: Time, first: bool) {
        let key = flow.flow_key();
        if self.oldest.is_none_or(|oldest| at < oldest) {
            self.oldest = Some(at);
        }
        if !flow.new
            && !flow.destroyed
            && let Some(old) = self.previous.get_mut(&key)
        {
            if !flow.baseline
                && old.bytes == [flow.uploaded, flow.downloaded]
                && old.packets == [flow.original_packets, flow.reply_packets]
                && old.metadata == flow.metadata()
            {
                if flow.id == 0 {
                    self.pending
                        .reject("missing conntrack generation identifier");
                }
                old.at = at;
                return;
            }
            Self::update(
                &mut self.pending,
                old,
                flow,
                at,
                self.max_link_mbps,
                self.offload_delay,
            );
            return;
        }
        if flow.new {
            self.closed.remove(&key);
            self.prior_closed.remove(&key);
        } else if self.closed.contains(&key) || self.prior_closed.contains(&key) {
            return;
        }
        if let Some((snapshot, observed)) = self.awaiting_new.remove(&key) {
            if flow.new {
                self.accept(key, flow, observed, first);
                self.accept(key, snapshot, at, first);
                return;
            }
            self.accept(key, snapshot, observed, false);
        } else if !first && !flow.new && !flow.destroyed && self.awaiting_new.len() < MAX_REORDERED
        {
            self.awaiting_new.insert(key, (flow, at));
            return;
        }
        let destroyed = flow.destroyed;
        self.accept(key, flow, at, first);
        if destroyed {
            self.previous.remove(&key);
            if self.closed.len() < MAX_CLOSED {
                self.closed.insert(key);
            } else {
                self.pending
                    .reject("too many closed flows in one conntrack interval");
            }
        }
    }

    fn accept(&mut self, key: FlowKey, mut flow: Flow, at: Time, first: bool) {
        let full = self.previous.len() >= MAX_FLOWS;
        let old = match self.previous.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                if !flow.new {
                    flow.baseline = true;
                    if !first {
                        self.pending.reject("missing conntrack counter baseline");
                    }
                }
                if full {
                    if flow.id == 0 {
                        self.pending
                            .reject("missing conntrack generation identifier");
                    }
                    self.pending
                        .reject("conntrack flow state exceeds accounting limit");
                    return;
                }
                entry.insert(Previous {
                    reply: [flow.pair.reply_source, flow.pair.reply_destination],
                    baseline: false,
                    bytes: [0; 2],
                    packets: [0; 2],
                    metadata: flow.metadata(),
                    at,
                    tainted: false,
                })
            }
        };
        Self::update(
            &mut self.pending,
            old,
            flow,
            at,
            self.max_link_mbps,
            self.offload_delay,
        );
    }

    fn update(
        pending: &mut Pending,
        old: &mut Previous,
        mut flow: Flow,
        at: Time,
        max_link_mbps: u64,
        counter_delay: Duration,
    ) {
        let start = old.at;
        old.at = at;
        if flow.id == 0 {
            pending.reject("missing conntrack generation identifier");
        }
        let bytes = [flow.uploaded, flow.downloaded];
        let packets = [flow.original_packets, flow.reply_packets];
        let metadata = flow.metadata();
        let mut delta = bytes;
        let mut count = packets;
        let mut tainted = old.tainted;
        if bytes[0] < old.bytes[0] || bytes[1] < old.bytes[1] {
            if !old.tainted {
                if flow.destroyed {
                    pending.reject("destroyed flow had stale counters");
                }
                return;
            }
            flow.baseline = true;
            tainted = false;
            pending.reject("conntrack counter reset");
        }
        if !flow.baseline {
            if packets[0] < old.packets[0] || packets[1] < old.packets[1] {
                old.tainted = true;
                pending.reject("conntrack packet counters decreased");
                return;
            }
            for side in 0..2 {
                delta[side] -= old.bytes[side];
                count[side] -= old.packets[side];
            }
        }
        if flow.baseline {
            delta = [0, 0];
            count = [0, 0];
        }
        let elapsed = rate_window(at - start, counter_delay);
        if plausible(delta[0], count[0], elapsed, max_link_mbps)
            && plausible(delta[1], count[1], elapsed, max_link_mbps)
        {
            pending.add(flow.pair, flow.mark, delta);
        } else {
            pending.reject("implausible conntrack byte or packet increments");
            tainted = true;
        }
        *old = Previous {
            reply: [flow.pair.reply_source, flow.pair.reply_destination],
            baseline: flow.baseline,
            bytes,
            packets,
            metadata,
            at,
            tainted,
        };
    }

    /// Finish the current conntrack dump interval and export active connection snapshots.
    pub fn finish_dump(&mut self, start: Time, at: Time) -> Pending {
        let mut data = self.finish(at);
        for (&key, state) in &self.previous {
            if state.at >= start && state.at <= at && !state.tainted && key.id != 0 {
                data.connections.push(CounterSnapshot {
                    key,
                    reply: state.reply,
                    mark: state.metadata.1,
                    bytes: state.bytes,
                    packets: state.packets,
                    baseline: state.baseline,
                });
            }
        }
        data
    }

    /// Finish the current interval without exporting connection snapshots.
    pub fn finish(&mut self, at: Time) -> Pending {
        let mut awaiting = std::mem::take(&mut self.awaiting_new);
        for (key, (flow, observed)) in awaiting.drain() {
            self.accept(key, flow, observed, false);
        }
        self.awaiting_new = awaiting;
        self.prior_closed.clear();
        std::mem::swap(&mut self.closed, &mut self.prior_closed);
        if self
            .oldest
            .is_some_and(|oldest| at - oldest > Duration::minutes(10))
        {
            self.oldest = None;
            self.previous.retain(|_, state| {
                if at - state.at > Duration::minutes(10) {
                    self.pending.reject("missing conntrack destruction event");
                    return false;
                }
                if self.oldest.is_none_or(|oldest| state.at < oldest) {
                    self.oldest = Some(state.at);
                }
                true
            });
        }
        std::mem::take(&mut self.pending)
    }

    /// Export all active non-tainted connection snapshots for restart preservation.
    pub fn export_active_counters(&self) -> Vec<CounterSnapshot> {
        self.previous
            .iter()
            .filter(|&(&key, state)| !state.tainted && key.id != 0)
            .map(|(&key, state)| CounterSnapshot {
                key,
                reply: state.reply,
                mark: state.metadata.1,
                bytes: state.bytes,
                packets: state.packets,
                baseline: state.baseline,
            })
            .collect()
    }

    /// Restore active connection snapshots into a baseline dump `pending` after restart.
    pub fn restore_active_counters(
        &self,
        pending: &mut Pending,
        saved: Vec<CounterSnapshot>,
        elapsed: Duration,
    ) -> Result<bool> {
        pending.recover(
            saved,
            rate_window(elapsed, self.offload_delay),
            self.max_link_mbps,
        )
    }

    /// Export per-WAN rolling `Unmatched` allowances for restart persistence.
    pub fn export_unmatched(&self) -> HashMap<String, Unmatched> {
        self.unmatched.clone()
    }

    /// Restore per-WAN rolling `Unmatched` allowances after a restart.
    pub fn restore_unmatched(&mut self, saved: HashMap<String, Unmatched>) {
        self.unmatched = saved;
    }

    /// Attribute flows in `pending` across `wans` and corroborate each WAN independently
    /// against its `/proc/net/dev` interval delta in `uplink_deltas`.
    ///
    /// When one WAN fails corroboration (for example, OVS hardware offload mismatch or
    /// counter reset), only that WAN's `WanBucket` is marked `complete = false` with its
    /// flow list cleared; its interface `rx_bytes` and `tx_bytes` are preserved and other
    /// WANs remain unaffected.
    pub fn corroborate(
        &mut self,
        pending: &Pending,
        identity: &ClientIdentitySnapshot,
        wans: &[WanContext],
        uplink_deltas: &HashMap<String, WanUplink>,
        interval_start: Time,
        interval_end: Time,
    ) -> BTreeMap<String, WanBucket> {
        let mut flows_by_wan: HashMap<String, Vec<FlowDelta>> = HashMap::new();
        for (&(pair, mark), &bytes) in &pending.pairs {
            let Some((client_ip, destination_ip, reverse)) = client_direction(identity, &pair)
            else {
                continue;
            };
            let Some(wan_name) = resolve_wan(wans, &pair, client_ip, reverse, mark) else {
                continue;
            };
            let rx_bytes = bytes[usize::from(!reverse)];
            let tx_bytes = bytes[usize::from(reverse)];
            flows_by_wan
                .entry(wan_name.to_owned())
                .or_default()
                .push(FlowDelta {
                    client_ip,
                    destination_ip,
                    protocol: pair.protocol,
                    rx_bytes,
                    tx_bytes,
                });
        }

        let span = Span {
            start: interval_start,
            end: interval_end,
        };
        let elapsed_ms = (interval_end - interval_start).num_milliseconds().max(0) as u64;
        let max_interval_bytes = byte_limit(elapsed_ms, self.max_link_mbps);

        let mut buckets = BTreeMap::new();
        for wan in wans {
            let uplink = uplink_deltas.get(&wan.name);
            let (wan_rx, wan_tx) = match uplink {
                Some(entry) if entry.iface == wan.iface => (entry.rx_bytes, entry.tx_bytes),
                _ => (0, 0),
            };
            let wan_flows = flows_by_wan.remove(&wan.name).unwrap_or_default();
            let mut bucket = WanBucket {
                wan: wan.name.clone(),
                attribution_source: ATTRIBUTION_SOURCE.to_owned(),
                complete: true,
                rx_bytes: wan_rx,
                tx_bytes: wan_tx,
                flows: wan_flows,
                coverage: vec![span],
                check_coverage: vec![span],
                rx_limit: wan_rx,
                tx_limit: wan_tx,
                rejection: None,
            };

            let uplink_rejection = if !uplink.is_some_and(|entry| entry.iface == wan.iface) {
                Some(MISSING_UPLINK_COUNTERS)
            } else if interval_end <= interval_start {
                Some(EMPTY_INTERVAL)
            } else if wan_rx > max_interval_bytes || wan_tx > max_interval_bytes {
                Some(UPLINK_EXCEEDS_LINK_RATE)
            } else {
                None
            };

            if let Some(reason) = pending.rejection.or(uplink_rejection) {
                let unmatched = self.unmatched.entry(wan.name.clone()).or_default();
                if uplink_rejection.is_some() {
                    unmatched.clear();
                } else {
                    unmatched.keep_rejected(interval_end, [wan_rx, wan_tx], self.offload_delay);
                }
                bucket.mark_incomplete(reason);
                buckets.insert(wan.name.clone(), bucket);
                continue;
            }

            let (client_rx, client_tx) = bucket.attributed_totals();
            let unmatched = self.unmatched.entry(wan.name.clone()).or_default();
            match unmatched.validate(
                [client_rx, client_tx],
                interval_end,
                [wan_rx, wan_tx],
                self.offload_delay,
            ) {
                Ok([rx_limit, tx_limit]) => {
                    bucket.rx_limit = rx_limit;
                    bucket.tx_limit = tx_limit;
                    if let Some(rejection) = bucket.check_reason(self.max_link_mbps) {
                        bucket.mark_incomplete(rejection.describe());
                    }
                }
                Err(_) => {
                    bucket.mark_incomplete(CLIENTS_EXCEED_WAN);
                }
            }
            buckets.insert(wan.name.clone(), bucket);
        }
        buckets
    }
}

fn resolve_wan<'a>(
    wans: &'a [WanContext],
    pair: &Pair,
    client_ip: IpAddr,
    reverse: bool,
    mark: u32,
) -> Option<&'a str> {
    let external_local_ip = if reverse {
        pair.destination
    } else {
        pair.reply_destination
    };
    if let Some(wan) = wans
        .iter()
        .find(|wan| wan.addresses.contains(&external_local_ip))
    {
        return Some(wan.name.as_str());
    }
    if let Some(wan) = wans.iter().find(|wan| {
        wan.delegated_prefix
            .is_some_and(|prefix| prefix.contains(&client_ip))
    }) {
        return Some(wan.name.as_str());
    }
    if mark != 0
        && let Some(wan) = wans.iter().find(|wan| wan.fwmark == Some(mark))
    {
        return Some(wan.name.as_str());
    }
    if wans.len() == 1 {
        return Some(wans[0].name.as_str());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::ClientBinding;
    use std::net::Ipv4Addr;

    fn traffic_config(max_link_mbps: u64, offload_delay_secs: u64) -> TrafficConfig {
        TrafficConfig {
            enabled: true,
            internal_interfaces: vec!["lan0".to_owned()],
            max_link_mbps,
            offload_delay_secs,
            dhcp_leases_path: None,
        }
    }

    fn test_identity() -> Result<ClientIdentitySnapshot> {
        let lan_prefix = IpNet::new(IpAddr::V4(Ipv4Addr::new(10, 230, 0, 0)), 24)?;
        Ok(ClientIdentitySnapshot {
            at: Time::default(),
            prefixes: vec![lan_prefix],
            router: vec![IpAddr::V4(Ipv4Addr::new(10, 230, 0, 1))],
            bindings: vec![ClientBinding {
                address: IpAddr::V4(Ipv4Addr::new(10, 230, 0, 17)),
                mac: "aa:bb:cc:dd:ee:01".to_owned(),
                hostname: "workstation".to_owned(),
            }],
        })
    }

    fn make_nat_flow(
        id: u32,
        client: Ipv4Addr,
        remote: Ipv4Addr,
        wan_ip: Ipv4Addr,
        up_bytes: u64,
        down_bytes: u64,
        packets: u64,
    ) -> Flow {
        let mut flow = Flow::empty(Pair {
            protocol: 6,
            source: IpAddr::V4(client),
            destination: IpAddr::V4(remote),
            reply_source: IpAddr::V4(remote),
            reply_destination: IpAddr::V4(wan_ip),
        });
        flow.id = id;
        flow.source_port = 54_321;
        flow.destination_port = 443;
        flow.reply_source_port = 443;
        flow.reply_destination_port = 54_321;
        flow.uploaded = up_bytes;
        flow.downloaded = down_bytes;
        flow.original_packets = packets;
        flow.reply_packets = packets;
        flow
    }

    #[test]
    fn dual_wan_corroboration_isolates_offload_mismatch_to_affected_wan() -> Result<()> {
        let identity = test_identity()?;
        let wan1_ip = Ipv4Addr::new(198, 51, 100, 10);
        let wan2_ip = Ipv4Addr::new(203, 0, 113, 20);
        let client_ip = Ipv4Addr::new(10, 230, 0, 17);
        let remote1 = Ipv4Addr::new(1, 1, 1, 1);
        let remote2 = Ipv4Addr::new(8, 8, 8, 8);

        let wans = vec![
            WanContext {
                name: "wan1".to_owned(),
                iface: "eth0".to_owned(),
                addresses: vec![IpAddr::V4(wan1_ip)],
                delegated_prefix: None,
                fwmark: None,
            },
            WanContext {
                name: "wan2".to_owned(),
                iface: "eth2".to_owned(),
                addresses: vec![IpAddr::V4(wan2_ip)],
                delegated_prefix: None,
                fwmark: None,
            },
        ];

        let cfg = traffic_config(1_000, 30);
        let mut accounting = MultiWanAccounting::new(&cfg);
        let t0 = Time::default();
        let t1 = t0 + Duration::seconds(5);

        let mut f1 = make_nat_flow(10, client_ip, remote1, wan1_ip, 2_000, 10_000, 20);
        f1.new = true;
        let mut f2 = make_nat_flow(20, client_ip, remote2, wan2_ip, 4_000, 50_000, 60);
        f2.new = true;

        accounting.observe(f1, t1, false);
        accounting.observe(f2, t1, false);
        let pending = accounting.finish_dump(t0, t1);
        assert!(pending.rejection.is_none());

        // WAN 1 matches /proc/net/dev; WAN 2 reports only 5_000 rx bytes (e.g. mismatch with
        // uncorroborated conntrack 50_000 rx bytes and no prior offload allowance).
        let mut uplinks = HashMap::new();
        uplinks.insert(
            "wan1".to_owned(),
            WanUplink {
                iface: "eth0".to_owned(),
                rx_bytes: 12_000,
                tx_bytes: 2_500,
            },
        );
        uplinks.insert(
            "wan2".to_owned(),
            WanUplink {
                iface: "eth2".to_owned(),
                rx_bytes: 5_000,
                tx_bytes: 4_000,
            },
        );

        let buckets = accounting.corroborate(&pending, &identity, &wans, &uplinks, t0, t1);
        let b1 = buckets.get("wan1").context("missing wan1 bucket")?;
        let b2 = buckets.get("wan2").context("missing wan2 bucket")?;

        assert!(b1.complete);
        assert!(b1.check(cfg.max_link_mbps));
        assert_eq!(b1.rx_bytes, 12_000);
        assert_eq!(b1.tx_bytes, 2_500);
        assert_eq!(b1.flows.len(), 1);
        assert_eq!(b1.flows[0].rx_bytes, 10_000);
        assert_eq!(b1.flows[0].tx_bytes, 2_000);

        // WAN 2 is marked incomplete and its uncorroborated flows are cleared,
        // while its interface usage counters remain intact and WAN 1 is unaffected.
        assert!(!b2.complete);
        assert!(!b2.check(cfg.max_link_mbps));
        assert!(b2.flows.is_empty());
        assert_eq!(b2.rx_bytes, 5_000);
        assert_eq!(b2.tx_bytes, 4_000);
        let rejection = b2.rejection.as_ref().context("missing wan2 rejection")?;
        assert_eq!(rejection.reason, CLIENTS_EXCEED_WAN);
        assert_eq!(rejection.client_rx_bytes, 50_000);
        assert_eq!(rejection.client_tx_bytes, 4_000);
        assert!(b1.rejection.is_none());
        Ok(())
    }

    #[test]
    fn active_counters_export_and_restore_across_restart_without_double_counting() -> Result<()> {
        let identity = test_identity()?;
        let wan_ip = Ipv4Addr::new(198, 51, 100, 10);
        let client_ip = Ipv4Addr::new(10, 230, 0, 17);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let wans = vec![WanContext {
            name: "wan1".to_owned(),
            iface: "eth0".to_owned(),
            addresses: vec![IpAddr::V4(wan_ip)],
            delegated_prefix: None,
            fwmark: None,
        }];
        let cfg = traffic_config(1_000, 30);

        // Interval 1 before restart: connection transfers 1_855_769 down, 53_998 up.
        let mut before = MultiWanAccounting::new(&cfg);
        let t0 = Time::default();
        let t1 = t0 + Duration::seconds(5);
        let mut opened = make_nat_flow(42, client_ip, remote, wan_ip, 53_998, 1_855_769, 1_200);
        opened.new = true;
        before.observe(opened, t1, false);
        let pending1 = before.finish_dump(t0, t1);
        assert!(pending1.rejection.is_none());

        let mut uplinks1 = HashMap::new();
        uplinks1.insert(
            "wan1".to_owned(),
            WanUplink {
                iface: "eth0".to_owned(),
                rx_bytes: 1_855_769,
                tx_bytes: 53_998,
            },
        );
        let buckets1 = before.corroborate(&pending1, &identity, &wans, &uplinks1, t0, t1);
        let b1 = buckets1.get("wan1").context("missing wan1")?;
        assert!(b1.complete);
        assert_eq!(b1.attributed_totals(), (1_855_769, 53_998));

        // Export active counters and rolling unmatched allowance before restart.
        let saved_counters = before.export_active_counters();
        let saved_unmatched = before.export_unmatched();
        assert_eq!(saved_counters.len(), 1);

        // Interval 2 after restart: first baseline dump sees 2_427_409 down, 69_754 up.
        // The gap delta is 571_640 down, 15_756 up.
        let mut after = MultiWanAccounting::new(&cfg);
        after.restore_unmatched(saved_unmatched);
        let t2 = t1 + Duration::seconds(3);
        let current = make_nat_flow(42, client_ip, remote, wan_ip, 69_754, 2_427_409, 1_590);
        after.observe(current, t2, true);
        let mut pending2 = after.finish_dump(t1, t2);
        assert!(pending2.pairs.is_empty());
        assert!(after.restore_active_counters(&mut pending2, saved_counters, t2 - t1)?);

        let mut uplinks2 = HashMap::new();
        uplinks2.insert(
            "wan1".to_owned(),
            WanUplink {
                iface: "eth0".to_owned(),
                rx_bytes: 571_640,
                tx_bytes: 15_756,
            },
        );
        let buckets2 = after.corroborate(&pending2, &identity, &wans, &uplinks2, t1, t2);
        let b2 = buckets2.get("wan1").context("missing wan1")?;
        assert!(b2.complete);
        assert_eq!(b2.attributed_totals(), (571_640, 15_756));

        // Interval 3 after restart: flow grows to 8_721_031 down, 242_418 up.
        // Delta is 6_293_622 down, 172_664 up.
        let t3 = t2 + Duration::seconds(5);
        let next = make_nat_flow(42, client_ip, remote, wan_ip, 242_418, 8_721_031, 5_590);
        after.observe(next, t3, false);
        let pending3 = after.finish_dump(t2, t3);
        assert!(pending3.rejection.is_none());

        let mut uplinks3 = HashMap::new();
        uplinks3.insert(
            "wan1".to_owned(),
            WanUplink {
                iface: "eth0".to_owned(),
                rx_bytes: 6_293_622,
                tx_bytes: 172_664,
            },
        );
        let buckets3 = after.corroborate(&pending3, &identity, &wans, &uplinks3, t2, t3);
        let b3 = buckets3.get("wan1").context("missing wan1")?;
        assert!(b3.complete);
        assert_eq!(b3.attributed_totals(), (6_293_622, 172_664));

        // Total across all three intervals matches cumulative kernel counter exactly.
        let total_rx =
            b1.attributed_totals().0 + b2.attributed_totals().0 + b3.attributed_totals().0;
        let total_tx =
            b1.attributed_totals().1 + b2.attributed_totals().1 + b3.attributed_totals().1;
        assert_eq!((total_rx, total_tx), (8_721_031, 242_418));
        Ok(())
    }

    #[test]
    fn configurable_max_link_mbps_controls_flow_plausibility() {
        let elapsed = Duration::seconds(5);
        // 1.5 GB in 5 seconds (~2.4 Gbps) across 1_000_000 packets (1500 bytes/pkt).
        let bytes = 1_500_000_000;
        let packets = 1_000_000;

        assert!(!plausible(bytes, packets, elapsed, 1_000));
        assert!(plausible(bytes, packets, elapsed, 10_000));

        // Packet size sanity bounds still apply regardless of link speed.
        assert!(!plausible(19, 1, elapsed, 10_000));
        assert!(!plausible(65_536, 1, elapsed, 10_000));
    }

    #[test]
    fn late_report_after_a_long_steady_transfer_stays_explained() {
        let delay = Duration::seconds(30);
        let reading = Duration::seconds(5);
        let megabytes = 100_000_000;
        let mut unmatched = Unmatched::default();
        let mut now = Time::default();

        // The interface counts 100 MB in each of 12 readings. Connection tracking
        // reports each 100 MB one reading later, and the transfer lasts 60 seconds.
        now += reading;
        assert!(
            unmatched
                .validate([0, 0], now, [megabytes, 0], delay)
                .is_ok()
        );
        for _ in 0..11 {
            now += reading;
            assert!(
                unmatched
                    .validate([megabytes, 0], now, [megabytes, 0], delay)
                    .is_ok()
            );
        }

        // The last report arrives after the interface stopped counting.
        now += reading;
        assert!(
            unmatched
                .validate([megabytes, 0], now, [0, 0], delay)
                .is_ok()
        );

        // Client bytes without any WAN bytes still fail.
        now += reading;
        assert!(
            unmatched
                .validate([megabytes, 0], now, [0, 0], delay)
                .is_err()
        );
    }

    #[test]
    fn late_hardware_counter_steps_at_line_rate_stay_verified() -> Result<()> {
        let identity = test_identity()?;
        let wan_ip = Ipv4Addr::new(198, 51, 100, 10);
        let client_ip = Ipv4Addr::new(10, 230, 0, 17);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let wans = vec![WanContext {
            name: "wan1".to_owned(),
            iface: "eth0".to_owned(),
            addresses: vec![IpAddr::V4(wan_ip)],
            delegated_prefix: None,
            fwmark: None,
        }];
        let cfg = traffic_config(1_000, 30);
        let mut accounting = MultiWanAccounting::new(&cfg);
        let t0 = Time::default();

        // The interface counts 614 MB in every 5-second reading (982 Mbit/s). Connection
        // tracking reports the same download in late steps: 368 MB, then 860 MB, then 614 MB.
        let wan_bytes = 614_000_000;
        let steps = [
            (1_500, 1),
            (368_000_000, 245_334),
            (1_228_000_000, 818_667),
            (1_842_000_000, 1_228_000),
        ];
        let mut rejections = Vec::new();
        let mut verified_rx = 0;
        for (index, (downloaded, packets)) in steps.into_iter().enumerate() {
            let start = t0 + Duration::seconds(5 * index as i64);
            let end = start + Duration::seconds(5);
            let mut flow = make_nat_flow(10, client_ip, remote, wan_ip, 0, downloaded, packets);
            flow.original_packets = 0;
            flow.new = index == 0;
            accounting.observe(flow, end, false);
            let pending = accounting.finish_dump(start, end);
            rejections.push(pending.rejection);
            let mut uplinks = HashMap::new();
            uplinks.insert(
                "wan1".to_owned(),
                WanUplink {
                    iface: "eth0".to_owned(),
                    rx_bytes: wan_bytes,
                    tx_bytes: 0,
                },
            );
            let buckets = accounting.corroborate(&pending, &identity, &wans, &uplinks, start, end);
            let bucket = buckets.get("wan1").context("missing wan1 bucket")?;
            assert_eq!(bucket.rejection, None, "reading {index}");
            assert!(bucket.check(cfg.max_link_mbps), "reading {index}");
            verified_rx += bucket.attributed_totals().0;
        }
        assert_eq!(rejections, [None, None, None, None]);
        assert_eq!(verified_rx, 1_842_000_000);
        Ok(())
    }
}
