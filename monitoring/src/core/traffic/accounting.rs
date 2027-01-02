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
use crate::core::hooks::ClientIdentitySnapshot;
use crate::core::hooks::ProviderInfo;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::Duration;
use core::net::IpAddr;
use ipnet::IpNet;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;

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

    /// Drop allowances older than `offload_delay` relative to `now` (or in the future).
    pub fn prune(&mut self, now: Time, offload_delay: Duration) {
        self.entries
            .retain(|&(at, _)| at <= now && now - at <= offload_delay);
    }

    /// Return the summed `[rx, tx]` bytes across all retained entries.
    pub fn totals(&self) -> [u128; 2] {
        [0, 1].map(|side| {
            self.entries
                .iter()
                .map(|(_, bytes)| u128::from(bytes[side]))
                .sum::<u128>()
        })
    }

    /// Consume `needed` `[rx, tx]` bytes from the oldest retained entries first.
    pub fn consume_oldest(&mut self, mut needed: [u64; 2]) {
        for (_, bytes) in &mut self.entries {
            for side in [0, 1] {
                let used = needed[side].min(bytes[side]);
                bytes[side] -= used;
                needed[side] -= used;
            }
        }
        while self
            .entries
            .front()
            .is_some_and(|(_, bytes)| *bytes == [0, 0])
        {
            self.entries.pop_front();
        }
    }

    /// Keep the `wan` `[rx, tx]` bytes of a rejected interval as allowance.
    ///
    /// A rejected interval does not credit a client with any of its bytes. Connection
    /// tracking can still report hardware-forwarded bytes of that interval later.
    pub fn keep_rejected(&mut self, now: Time, wan: [u64; 2], offload_delay: Duration) {
        self.prune(now, offload_delay);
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
        self.prune(now, offload_delay);
        let recent = self.totals();
        // Consume the oldest WAN bytes first so steady transfers longer than
        // `offload_delay` keep fresh WAN bytes available for their final late updates.
        self.entries.push_back((now, wan));
        let explained = [0, 1]
            .into_iter()
            .all(|side| u128::from(client_totals[side]) <= recent[side] + u128::from(wan[side]));
        if !explained {
            // Do not bank WAN bytes already exceeded by client totals on a failed reading,
            // or a sustained double-count could pass every other interval.
            if let Some((_, back)) = self.entries.back_mut() {
                *back = [0, 1].map(|side| wan[side].saturating_sub(client_totals[side]));
            }
            return Err(recent);
        }
        self.consume_oldest(client_totals);
        Ok([0, 1].map(|side| wan[side].max(client_totals[side])))
    }
}

/// Raw per-WAN observation buffered until `offload_delay` has elapsed after `end`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWanSample {
    pub wan: String,
    pub wan_rx: u64,
    pub wan_tx: u64,
    pub wan_remaining: [u64; 2],
    pub flows: Vec<FlowDelta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_rejection: Option<String>,
    #[serde(default)]
    pub uplink_invalid: bool,
}

/// One raw collection interval buffered in the collector awaiting delayed reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSample {
    pub start: Time,
    pub end: Time,
    pub identity: ClientIdentitySnapshot,
    pub wans: BTreeMap<String, PendingWanSample>,
}

/// One reconciled collection interval ready to record into `history::Store`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedInterval {
    pub start: Time,
    pub end: Time,
    pub identity: ClientIdentitySnapshot,
    pub buckets: BTreeMap<String, WanBucket>,
}

fn flow_totals(flows: &[FlowDelta]) -> [u64; 2] {
    flows.iter().fold([0u64, 0u64], |[rx, tx], flow| {
        [
            rx.saturating_add(flow.rx_bytes),
            tx.saturating_add(flow.tx_bytes),
        ]
    })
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
    seen_at: Time,
    counter_at: Time,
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
    pending_samples: VecDeque<PendingSample>,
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
            pending_samples: VecDeque::new(),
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
                old.seen_at = at;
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
                    seen_at: at,
                    counter_at: at,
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
        let start = old.counter_at;
        old.seen_at = at;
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
        let counter_at = if flow.baseline || delta != [0, 0] || count != [0, 0] {
            at
        } else {
            start
        };
        *old = Previous {
            reply: [flow.pair.reply_source, flow.pair.reply_destination],
            baseline: flow.baseline,
            bytes,
            packets,
            metadata,
            seen_at: at,
            counter_at,
            tainted,
        };
    }

    /// Finish the current conntrack dump interval and export active connection snapshots.
    pub fn finish_dump(&mut self, start: Time, at: Time) -> Pending {
        let mut data = self.finish(at);
        for (&key, state) in &self.previous {
            if state.seen_at >= start && state.seen_at <= at && !state.tainted && key.id != 0 {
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
                if at - state.seen_at > Duration::minutes(10) {
                    self.pending.reject("missing conntrack destruction event");
                    return false;
                }
                if self.oldest.is_none_or(|oldest| state.seen_at < oldest) {
                    self.oldest = Some(state.seen_at);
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

    /// Export buffered unsettled samples for restart checkpoint persistence.
    pub fn export_pending_samples(&self) -> Vec<PendingSample> {
        self.pending_samples.iter().cloned().collect()
    }

    /// Restore buffered unsettled samples after a restart.
    pub fn restore_pending_samples(&mut self, saved: Vec<PendingSample>) {
        self.pending_samples = saved.into_iter().collect();
    }

    /// Return the start timestamp of the oldest still-buffered sample, if any.
    pub fn oldest_pending_start(&self) -> Option<Time> {
        self.pending_samples.front().map(|sample| sample.start)
    }

    /// Attribute flows in `pending` across `wans`, apply collection-time uplink integrity
    /// checks, and append the raw interval to the delayed reconciliation buffer.
    pub fn enqueue_sample(
        &mut self,
        pending: &Pending,
        identity: &ClientIdentitySnapshot,
        wans: &[WanContext],
        uplink_deltas: &HashMap<String, WanUplink>,
        interval_start: Time,
        interval_end: Time,
    ) {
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

        let elapsed_ms = (interval_end - interval_start).num_milliseconds().max(0) as u64;
        let max_interval_bytes = byte_limit(elapsed_ms, self.max_link_mbps);

        let mut wan_samples = BTreeMap::new();
        for wan in wans {
            let uplink = uplink_deltas.get(&wan.name);
            let (wan_rx, wan_tx) = match uplink {
                Some(entry) if entry.iface == wan.iface => (entry.rx_bytes, entry.tx_bytes),
                _ => (0, 0),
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
            let hard_rejection = pending
                .rejection
                .or(uplink_rejection)
                .map(ToOwned::to_owned);
            let wan_flows = flows_by_wan.remove(&wan.name).unwrap_or_default();
            wan_samples.insert(
                wan.name.clone(),
                PendingWanSample {
                    wan: wan.name.clone(),
                    wan_rx,
                    wan_tx,
                    wan_remaining: [wan_rx, wan_tx],
                    flows: wan_flows,
                    hard_rejection,
                    uplink_invalid: uplink_rejection.is_some(),
                },
            );
        }

        self.pending_samples.push_back(PendingSample {
            start: interval_start,
            end: interval_end,
            identity: identity.clone(),
            wans: wan_samples,
        });
    }

    /// Reconcile and drain every buffered sample with an end time at least `offload_delay`
    /// before `now`, and cap queue length under clock jumps.
    pub fn drain_ready(&mut self, now: Time) -> Vec<SealedInterval> {
        let max_buffered = (self.offload_delay.num_seconds().max(1) as usize).saturating_add(64);
        let mut sealed = Vec::new();
        while self.pending_samples.front().is_some_and(|sample| {
            now - sample.end >= self.offload_delay || self.pending_samples.len() > max_buffered
        }) {
            if let Some(interval) = self.reconcile_front() {
                sealed.push(interval);
            }
        }
        sealed
    }

    /// Reconcile and drain all buffered samples immediately in chronological order.
    pub fn seal_all(&mut self) -> Vec<SealedInterval> {
        let mut sealed = Vec::new();
        while let Some(interval) = self.reconcile_front() {
            sealed.push(interval);
        }
        sealed
    }

    /// Reconcile the oldest buffered sample against prior unmatched WAN bytes and
    /// lookahead WAN surplus within `offload_delay`.
    ///
    /// When one WAN fails corroboration (for example, OVS hardware offload mismatch or
    /// counter reset), only that WAN's `WanBucket` is marked `complete = false`; its
    /// interface `rx_bytes` and `tx_bytes` and raw `flows` stay intact and other
    /// WANs remain unaffected.
    fn reconcile_front(&mut self) -> Option<SealedInterval> {
        let sample = self.pending_samples.pop_front()?;
        let span = Span {
            start: sample.start,
            end: sample.end,
        };

        let mut buckets = BTreeMap::new();
        for (wan_name, wan_sample) in sample.wans {
            let mut bucket = WanBucket {
                wan: wan_sample.wan,
                attribution_source: ATTRIBUTION_SOURCE.to_owned(),
                complete: true,
                rx_bytes: wan_sample.wan_rx,
                tx_bytes: wan_sample.wan_tx,
                flows: wan_sample.flows,
                coverage: vec![span],
                check_coverage: vec![span],
                rx_limit: wan_sample.wan_rx,
                tx_limit: wan_sample.wan_tx,
                rejection: None,
            };

            let unmatched = self.unmatched.entry(wan_name.clone()).or_default();
            if let Some(reason) = wan_sample.hard_rejection {
                if wan_sample.uplink_invalid {
                    unmatched.clear();
                } else {
                    unmatched.keep_rejected(
                        sample.end,
                        wan_sample.wan_remaining,
                        self.offload_delay,
                    );
                }
                bucket.mark_incomplete(&reason);
                buckets.insert(wan_name, bucket);
                continue;
            }

            let (client_rx, client_tx) = bucket.attributed_totals();
            let client_totals = [client_rx, client_tx];
            unmatched.prune(sample.end, self.offload_delay);
            unmatched
                .entries
                .push_back((sample.end, wan_sample.wan_remaining));
            let available = unmatched.totals();
            let shortfall =
                [0, 1].map(|side| u128::from(client_totals[side]).saturating_sub(available[side]));

            if shortfall == [0, 0] {
                unmatched.consume_oldest(client_totals);
                bucket.rx_limit = wan_sample.wan_rx.max(client_rx);
                bucket.tx_limit = wan_sample.wan_tx.max(client_tx);
                if let Some(rejection) = bucket.check_reason(self.max_link_mbps) {
                    bucket.mark_incomplete(rejection.describe());
                }
            } else {
                let mut lookahead_surplus = [0u128; 2];
                for future in &self.pending_samples {
                    if future.end < sample.end || future.end - sample.end > self.offload_delay {
                        break;
                    }
                    let Some(future_wan) = future.wans.get(&wan_name) else {
                        continue;
                    };
                    if future_wan.uplink_invalid {
                        break;
                    }
                    if future_wan.hard_rejection.is_some() {
                        continue;
                    }
                    let future_client = flow_totals(&future_wan.flows);
                    for side in [0, 1] {
                        lookahead_surplus[side] += u128::from(
                            future_wan.wan_remaining[side].saturating_sub(future_client[side]),
                        );
                    }
                }
                if shortfall[0] <= lookahead_surplus[0] && shortfall[1] <= lookahead_surplus[1] {
                    let from_unmatched = [0, 1].map(|side| {
                        client_totals[side].min(u64::try_from(available[side]).unwrap_or(u64::MAX))
                    });
                    unmatched.consume_oldest(from_unmatched);
                    let mut borrow = [shortfall[0] as u64, shortfall[1] as u64];
                    for future in &mut self.pending_samples {
                        if borrow == [0, 0]
                            || future.end < sample.end
                            || future.end - sample.end > self.offload_delay
                        {
                            break;
                        }
                        let Some(future_wan) = future.wans.get_mut(&wan_name) else {
                            continue;
                        };
                        if future_wan.uplink_invalid {
                            break;
                        }
                        if future_wan.hard_rejection.is_some() {
                            continue;
                        }
                        let future_client = flow_totals(&future_wan.flows);
                        for side in [0, 1] {
                            let surplus =
                                future_wan.wan_remaining[side].saturating_sub(future_client[side]);
                            let used = borrow[side].min(surplus);
                            future_wan.wan_remaining[side] -= used;
                            borrow[side] -= used;
                        }
                    }
                    bucket.rx_limit = wan_sample.wan_rx.max(client_rx);
                    bucket.tx_limit = wan_sample.wan_tx.max(client_tx);
                    if let Some(rejection) = bucket.check_reason(self.max_link_mbps) {
                        bucket.mark_incomplete(rejection.describe());
                    }
                } else {
                    // Do not bank WAN bytes already exceeded by client totals on a failed
                    // reading, or a sustained double-count could pass every other interval.
                    if let Some((_, back)) = unmatched.entries.back_mut() {
                        *back = [0, 1].map(|side| {
                            wan_sample.wan_remaining[side].saturating_sub(client_totals[side])
                        });
                    }
                    bucket.mark_incomplete(CLIENTS_EXCEED_WAN);
                }
            }
            buckets.insert(wan_name, bucket);
        }
        Some(SealedInterval {
            start: sample.start,
            end: sample.end,
            identity: sample.identity,
            buckets,
        })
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
    use crate::core::hooks::ClientBinding;
    use core::net::Ipv4Addr;

    fn traffic_config(max_link_mbps: u64, offload_delay_secs: u64) -> TrafficConfig {
        TrafficConfig {
            enabled: true,
            internal_interfaces: vec!["lan0".to_owned()],
            sample_interval_secs: 5,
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

        accounting.enqueue_sample(&pending, &identity, &wans, &uplinks, t0, t1);
        assert!(accounting.drain_ready(t1).is_empty());
        let sealed = accounting.drain_ready(t1 + Duration::seconds(30));
        assert_eq!(sealed.len(), 1);
        let buckets = &sealed[0].buckets;
        let b1 = buckets.get("wan1").context("missing wan1 bucket")?;
        let b2 = buckets.get("wan2").context("missing wan2 bucket")?;

        assert!(b1.complete);
        assert!(b1.check(cfg.max_link_mbps));
        assert_eq!(b1.rx_bytes, 12_000);
        assert_eq!(b1.tx_bytes, 2_500);
        assert_eq!(b1.flows.len(), 1);
        assert_eq!(b1.flows[0].rx_bytes, 10_000);
        assert_eq!(b1.flows[0].tx_bytes, 2_000);

        // WAN 2 fails verification while keeping both interface counters and raw flows,
        // and WAN 1 stays unaffected.
        assert!(!b2.complete);
        assert!(!b2.check(cfg.max_link_mbps));
        assert_eq!(b2.flows.len(), 1);
        assert_eq!(b2.attributed_totals(), (50_000, 4_000));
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
        before.enqueue_sample(&pending1, &identity, &wans, &uplinks1, t0, t1);

        // Export active counters, unmatched allowance, and unsettled samples before restart.
        let saved_counters = before.export_active_counters();
        let saved_unmatched = before.export_unmatched();
        let saved_pending = before.export_pending_samples();
        assert_eq!(saved_counters.len(), 1);
        assert_eq!(saved_pending.len(), 1);

        // Interval 2 after restart: first baseline dump sees 2_427_409 down, 69_754 up.
        // The gap delta is 571_640 down, 15_756 up.
        let mut after = MultiWanAccounting::new(&cfg);
        after.restore_unmatched(saved_unmatched);
        after.restore_pending_samples(saved_pending);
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
        after.enqueue_sample(&pending2, &identity, &wans, &uplinks2, t1, t2);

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
        after.enqueue_sample(&pending3, &identity, &wans, &uplinks3, t2, t3);

        let sealed = after.seal_all();
        assert_eq!(sealed.len(), 3);
        let mut total_rx = 0;
        let mut total_tx = 0;
        for interval in &sealed {
            let bucket = interval.buckets.get("wan1").context("missing wan1")?;
            assert!(bucket.complete);
            total_rx += bucket.attributed_totals().0;
            total_tx += bucket.attributed_totals().1;
        }

        // Total across all three intervals matches cumulative kernel counter exactly.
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
            accounting.enqueue_sample(&pending, &identity, &wans, &uplinks, start, end);
        }
        let sealed = accounting.seal_all();
        assert_eq!(sealed.len(), steps.len());
        for (index, interval) in sealed.iter().enumerate() {
            let bucket = interval
                .buckets
                .get("wan1")
                .context("missing wan1 bucket")?;
            assert_eq!(bucket.rejection, None, "reading {index}");
            assert!(bucket.check(cfg.max_link_mbps), "reading {index}");
            verified_rx += bucket.attributed_totals().0;
        }
        assert_eq!(rejections, [None, None, None, None]);
        assert_eq!(verified_rx, 1_842_000_000);
        Ok(())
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
    fn unchanged_hardware_counters_across_multiple_dumps_preserve_elapsed_window() -> Result<()> {
        let identity = test_identity()?;
        let wan_ip = Ipv4Addr::new(198, 51, 100, 10);
        let client_ip = Ipv4Addr::new(10, 230, 0, 17);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let cfg = traffic_config(1_000, 30);
        let mut accounting = MultiWanAccounting::new(&cfg);
        let t0 = Time::default();

        // Open flow at t=5s with 1,500 bytes.
        let mut opened = make_nat_flow(77, client_ip, remote, wan_ip, 0, 1_500, 1);
        opened.original_packets = 0;
        opened.new = true;
        accounting.observe(opened.clone(), t0 + Duration::seconds(5), false);
        let _ = accounting.finish_dump(t0, t0 + Duration::seconds(5));

        // Eight dumps (40 seconds) pass with unchanged counters while hardware batches stats.
        for step in 2..=9 {
            let at = t0 + Duration::seconds(5 * step);
            let mut unchanged = opened.clone();
            unchanged.new = false;
            accounting.observe(unchanged, at, false);
            let pending = accounting.finish_dump(at - Duration::seconds(5), at);
            assert_eq!(pending.rejection, None, "unchanged step {step}");
        }

        // At t=50s (45 seconds after last counter change), hardware flushes 5.0 GB (45s at ~890 Mbps).
        // A 5s elapsed window + 30s offload_delay + 1s skew allows only 4.5 GB and would reject this.
        // Preserving counter_at gives 45s + 30s + 1s = 76s (9.5 GB limit) and accepts it.
        let burst_at = t0 + Duration::seconds(50);
        let mut burst = make_nat_flow(77, client_ip, remote, wan_ip, 0, 5_000_001_500, 3_500_001);
        burst.original_packets = 0;
        accounting.observe(burst, burst_at, false);
        let pending = accounting.finish_dump(burst_at - Duration::seconds(5), burst_at);
        assert_eq!(pending.rejection, None);
        let total_rx: u64 = pending.pairs.values().map(|bytes| bytes[1]).sum();
        assert_eq!(total_rx, 5_000_000_000);
        let _ = identity;
        Ok(())
    }

    #[test]
    fn reverse_direction_wan_lag_reconciles_from_lookahead_surplus() -> Result<()> {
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
        let t1 = t0 + Duration::seconds(5);
        let t2 = t1 + Duration::seconds(5);

        // Reading 1: conntrack reports 100 MB before WAN interface counter catches up.
        let mut f1 = make_nat_flow(31, client_ip, remote, wan_ip, 0, 100_000_000, 70_000);
        f1.original_packets = 0;
        f1.new = true;
        accounting.observe(f1.clone(), t1, false);
        let p1 = accounting.finish_dump(t0, t1);
        let mut u1 = HashMap::new();
        u1.insert(
            "wan1".to_owned(),
            WanUplink {
                iface: "eth0".to_owned(),
                rx_bytes: 0,
                tx_bytes: 0,
            },
        );
        accounting.enqueue_sample(&p1, &identity, &wans, &u1, t0, t1);
        assert!(accounting.drain_ready(t1).is_empty());

        // Reading 2: WAN interface reports the 100 MB while conntrack is unchanged.
        let mut f2 = f1;
        f2.new = false;
        accounting.observe(f2, t2, false);
        let p2 = accounting.finish_dump(t1, t2);
        let mut u2 = HashMap::new();
        u2.insert(
            "wan1".to_owned(),
            WanUplink {
                iface: "eth0".to_owned(),
                rx_bytes: 100_000_000,
                tx_bytes: 0,
            },
        );
        accounting.enqueue_sample(&p2, &identity, &wans, &u2, t1, t2);

        let sealed = accounting.drain_ready(t2 + Duration::seconds(30));
        assert_eq!(sealed.len(), 2);
        for (index, interval) in sealed.iter().enumerate() {
            let bucket = interval.buckets.get("wan1").context("missing wan1")?;
            assert!(bucket.complete, "reading {index} should reconcile");
            assert_eq!(bucket.rejection, None, "reading {index}");
        }
        assert_eq!(
            sealed[0].buckets["wan1"].attributed_totals(),
            (100_000_000, 0)
        );
        assert_eq!(sealed[1].buckets["wan1"].attributed_totals(), (0, 0));
        Ok(())
    }

    #[test]
    fn sustained_double_counting_fails_immediately_despite_lookahead() -> Result<()> {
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

        // Each reading reports 200 MB client download against only 100 MB on WAN.
        // Future readings have zero surplus, so lookahead cannot mask the double count.
        for step in 0..4_i64 {
            let start = t0 + Duration::seconds(5 * step);
            let end = start + Duration::seconds(5);
            let mut flow = make_nat_flow(
                88,
                client_ip,
                remote,
                wan_ip,
                0,
                200_000_000 * (step as u64 + 1),
                140_000 * (step as u64 + 1),
            );
            flow.original_packets = 0;
            flow.new = step == 0;
            accounting.observe(flow, end, false);
            let pending = accounting.finish_dump(start, end);
            let mut uplinks = HashMap::new();
            uplinks.insert(
                "wan1".to_owned(),
                WanUplink {
                    iface: "eth0".to_owned(),
                    rx_bytes: 100_000_000,
                    tx_bytes: 0,
                },
            );
            accounting.enqueue_sample(&pending, &identity, &wans, &uplinks, start, end);
        }

        let sealed = accounting.seal_all();
        assert_eq!(sealed.len(), 4);
        for (index, interval) in sealed.iter().enumerate() {
            let bucket = interval.buckets.get("wan1").context("missing wan1")?;
            assert!(!bucket.complete, "reading {index} must fail");
            assert_eq!(
                bucket.rejection.as_ref().map(|r| r.reason.as_str()),
                Some(CLIENTS_EXCEED_WAN),
                "reading {index}"
            );
            assert_eq!(bucket.flows.len(), 1, "reading {index} preserves raw flows");
            assert_eq!(bucket.attributed_totals(), (200_000_000, 0));
        }
        Ok(())
    }
}
