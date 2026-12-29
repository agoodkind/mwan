//! Multi-WAN fresh and persistent ICMPv4/ICMPv6 and DNS prober.

pub mod echo;

use crate::config::ProbeConfig;
use crate::config::ProbeTargetConfig;
use crate::config::ProbeTargetKind;
use crate::platform::ProviderInfo;
use anyhow::Context;
use anyhow::Result;
use chrono::DateTime;
use chrono::Utc;
use echo::Echo;
use echo::Reply;
use echo::classify_reply;
use echo::scoped_addr;
use nix::poll::PollFd;
use nix::poll::PollFlags;
use nix::poll::poll;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;

/// A persistent socket keeps its bound source address. Reopen it after this many
/// consecutive lost replies in case the interface address changed.
const REOPEN_MISSES: u32 = 10;

/// Label assigned to `TargetKey.wan` for internal LAN targets that do not traverse a WAN.
const INTERNAL_WAN_LABEL: &str = "internal";

/// Whether a probe opens a fresh socket per echo or reuses a persistent connected socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ProbeKind {
    Fresh,
    Persistent,
}

/// Outcome of a single ICMP echo probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Reply { rtt: Duration },
    Lost,
    NotSent,
    Unmeasured,
}

/// Composite key identifying one probe stream within a minute bucket.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TargetKey {
    pub wan: String,
    pub label: String,
    pub v6: bool,
    pub kind: ProbeKind,
    pub internal: bool,
}

/// Per-target probe statistics accumulated over a single UTC minute.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetStats {
    pub sent: u32,
    pub measured: u32,
    pub received: u32,
    pub lost: u32,
    pub unmeasured: u32,
    pub not_sent: u32,
    pub probe_failed: u32,
    pub slow: u32,
    pub rtt_sum_us: u64,
    pub rtt_min_us: u64,
    pub rtt_max_us: u64,
}

impl TargetStats {
    /// Record one probe `outcome` against `slow_threshold`.
    pub fn record(&mut self, outcome: Outcome, slow_threshold: Duration) {
        self.sent = self.sent.saturating_add(1);
        match outcome {
            Outcome::Reply { rtt } => {
                self.measured = self.measured.saturating_add(1);
                self.received = self.received.saturating_add(1);
                if rtt >= slow_threshold {
                    self.slow = self.slow.saturating_add(1);
                }
                let rtt_us = rtt.as_micros().min(u128::from(u64::MAX)) as u64;
                self.rtt_sum_us = self.rtt_sum_us.saturating_add(rtt_us);
                self.rtt_min_us = if self.received == 1 {
                    rtt_us
                } else {
                    self.rtt_min_us.min(rtt_us)
                };
                self.rtt_max_us = self.rtt_max_us.max(rtt_us);
            }
            Outcome::Lost => {
                self.measured = self.measured.saturating_add(1);
                self.lost = self.lost.saturating_add(1);
            }
            Outcome::NotSent => {
                self.unmeasured = self.unmeasured.saturating_add(1);
                self.not_sent = self.not_sent.saturating_add(1);
            }
            Outcome::Unmeasured => {
                self.unmeasured = self.unmeasured.saturating_add(1);
                self.probe_failed = self.probe_failed.saturating_add(1);
            }
        }
    }

    /// Merge another `TargetStats` bucket into `self`.
    pub fn merge(&mut self, other: Self) {
        let had_replies = self.received > 0;
        self.sent = self.sent.saturating_add(other.sent);
        self.measured = self.measured.saturating_add(other.measured);
        self.received = self.received.saturating_add(other.received);
        self.lost = self.lost.saturating_add(other.lost);
        self.unmeasured = self.unmeasured.saturating_add(other.unmeasured);
        self.not_sent = self.not_sent.saturating_add(other.not_sent);
        self.probe_failed = self.probe_failed.saturating_add(other.probe_failed);
        self.slow = self.slow.saturating_add(other.slow);
        self.rtt_sum_us = self.rtt_sum_us.saturating_add(other.rtt_sum_us);
        if other.received > 0 {
            self.rtt_min_us = if had_replies {
                self.rtt_min_us.min(other.rtt_min_us)
            } else {
                other.rtt_min_us
            };
        }
        self.rtt_max_us = self.rtt_max_us.max(other.rtt_max_us);
    }

    /// Packet loss percentage over measured probes (`None` when no probes were measured).
    pub fn loss_percent(&self) -> Option<f64> {
        (self.measured > 0).then(|| 100.0 * f64::from(self.lost) / f64::from(self.measured))
    }

    /// Mean round-trip latency in microseconds over received replies.
    pub fn avg_rtt_us(&self) -> Option<f64> {
        (self.received > 0).then(|| self.rtt_sum_us as f64 / f64::from(self.received))
    }

    /// Minimum round-trip latency in milliseconds over received replies.
    pub fn min_rtt_ms(&self) -> Option<f64> {
        (self.received > 0).then_some(self.rtt_min_us as f64 / 1000.0)
    }

    /// Maximum round-trip latency in milliseconds over received replies.
    pub fn max_rtt_ms(&self) -> Option<f64> {
        (self.received > 0).then_some(self.rtt_max_us as f64 / 1000.0)
    }
}

/// DNS resolution statistics accumulated over a single UTC minute.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsMinuteStats {
    pub attempts: u32,
    pub failures: u32,
    pub ipv4_ok: u32,
    pub ipv6_ok: u32,
    pub udp_drops: u64,
    pub send_errors: u64,
}

impl DnsMinuteStats {
    /// Record one DNS lookup result.
    pub fn record(&mut self, ipv4_ok: bool, ipv6_ok: bool) {
        self.attempts = self.attempts.saturating_add(1);
        if ipv4_ok {
            self.ipv4_ok = self.ipv4_ok.saturating_add(1);
        }
        if ipv6_ok {
            self.ipv6_ok = self.ipv6_ok.saturating_add(1);
        }
        if !ipv4_ok && !ipv6_ok {
            self.failures = self.failures.saturating_add(1);
        }
    }
}

/// Complete probe and DNS statistics for a single UTC minute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinuteStats {
    pub minute: DateTime<Utc>,
    pub ticks: u32,
    pub targets: BTreeMap<TargetKey, TargetStats>,
    pub dns: DnsMinuteStats,
}

impl MinuteStats {
    /// Create an empty minute bucket anchored at `minute`.
    pub fn new(minute: DateTime<Utc>) -> Self {
        Self {
            minute,
            ticks: 0,
            targets: BTreeMap::new(),
            dns: DnsMinuteStats::default(),
        }
    }

    /// Record a probe outcome under `key`.
    pub fn record_probe(&mut self, key: TargetKey, outcome: Outcome, slow_threshold: Duration) {
        self.targets
            .entry(key)
            .or_default()
            .record(outcome, slow_threshold);
    }

    /// Record a DNS lookup result for this minute.
    pub fn record_dns(&mut self, ipv4_ok: bool, ipv6_ok: bool) {
        self.dns.record(ipv4_ok, ipv6_ok);
    }

    /// Return total lost probes across all non-internal targets in this minute.
    pub fn total_external_lost(&self) -> u32 {
        self.targets
            .iter()
            .filter(|(key, _)| !key.internal)
            .map(|(_, stats)| stats.lost)
            .sum()
    }
}

/// Wait on `fds` up to `delay`, returning `Ok(())` on timeout or `EINTR`.
pub fn wait(fds: &mut [PollFd<'_>], delay: Duration) -> Result<()> {
    let ms = delay
        .as_nanos()
        .div_ceil(1_000_000)
        .min(u128::from(u16::MAX)) as u16;
    match poll(fds, ms) {
        Ok(_) | Err(nix::errno::Errno::EINTR) => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn poll_ready<'a>(
    mut sockets: impl Iterator<Item = PollFd<'a>>,
    delay: Duration,
    ready: &mut Vec<bool>,
) -> Result<()> {
    ready.clear();
    let Some(mut first) = sockets.next() else {
        return wait(&mut [], delay);
    };
    let mut overlapping;
    let fds = if let Some(second) = sockets.next() {
        overlapping = vec![first, second];
        overlapping.extend(sockets);
        overlapping.as_mut_slice()
    } else {
        std::slice::from_mut(&mut first)
    };
    wait(fds, delay)?;
    ready.extend(
        fds.iter()
            .map(|fd| fd.revents().is_some_and(|flags| !flags.is_empty())),
    );
    Ok(())
}

// Connected ping sockets can report a previous ICMP error before returning
// queued echoes. The errno does not identify an individual request.
fn icmp_notification(error: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    if error.raw_os_error() == Some(libc::ENONET) {
        return true;
    }
    matches!(
        error.raw_os_error(),
        Some(
            libc::ECONNREFUSED
                | libc::EACCES
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::EPROTO
                | libc::EMSGSIZE
                | libc::ENOPROTOOPT
                | libc::EHOSTDOWN
        )
    )
}

#[derive(Debug, Clone, Copy)]
struct PendingRequest {
    number: u64,
    minute_epoch: i64,
    sent: Instant,
    wall: SystemTime,
}

fn drain_stream(
    pending: &mut Vec<PendingRequest>,
    timeout: Duration,
    mut read: impl FnMut() -> io::Result<Option<Reply>>,
    mut now: impl FnMut() -> Instant,
    mut finish: impl FnMut(i64, Outcome),
) -> io::Result<()> {
    // Allow delayed ICMP error notifications without letting a persistent error stall polling.
    let mut notifications = pending.len() + 1;
    loop {
        // An empty queue proves a timeout only when the read started after the deadline.
        let before = now();
        match read() {
            Ok(Some(Reply {
                number,
                arrival,
                cmsg_truncated,
            })) => {
                let Some(index) = pending.iter().position(|request| request.number == number)
                else {
                    continue;
                };
                let request = pending.swap_remove(index);
                let elapsed = now().saturating_duration_since(request.sent);
                let outcome =
                    classify_reply(request.wall, elapsed, arrival, cmsg_truncated, timeout);
                finish(request.minute_epoch, outcome);
            }
            Ok(None) => continue,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                for request in pending.extract_if(.., |req| {
                    before.saturating_duration_since(req.sent) >= timeout
                }) {
                    finish(request.minute_epoch, Outcome::Lost);
                }
                return Ok(());
            }
            Err(err) if notifications > 0 && icmp_notification(&err) => {
                notifications -= 1;
            }
            Err(err) => {
                for request in pending.drain(..) {
                    finish(request.minute_epoch, Outcome::Unmeasured);
                }
                return Err(err);
            }
        }
    }
}

/// Send one ICMPv4 or ICMPv6 echo probe to `target` and return its classified `Outcome`.
pub fn ping(
    target: IpAddr,
    device: Option<&str>,
    source: Option<IpAddr>,
    timeout: Duration,
) -> Result<Outcome> {
    let addr = scoped_addr(target, device)?;
    let echo = Echo::open(addr, device, source)?;
    let seed = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let number = (seed & !0xffff).wrapping_add(1);
    let sent = Instant::now();
    let wall = SystemTime::now();
    echo.send(number)?;
    let mut pending = vec![PendingRequest {
        number,
        minute_epoch: 0,
        sent,
        wall,
    }];
    let mut outcome = None;
    while let Some(request) = pending.first() {
        wait(
            &mut [PollFd::new(echo.socket.as_fd(), PollFlags::POLLIN)],
            timeout.saturating_sub(request.sent.elapsed()),
        )?;
        drain_stream(
            &mut pending,
            timeout,
            || echo.recv(),
            Instant::now,
            |_, result| outcome = Some(result),
        )?;
        if let Some(result) = outcome {
            return Ok(result);
        }
    }
    Ok(Outcome::Lost)
}

struct ProbeStream {
    key: TargetKey,
    device: Option<String>,
    source: Option<IpAddr>,
    target_ip: IpAddr,
    echo: Echo,
    number: u64,
    pending: Vec<PendingRequest>,
    misses: u32,
    active: bool,
}

impl ProbeStream {
    fn open(
        key: TargetKey,
        target_ip: IpAddr,
        device: Option<String>,
        source: Option<IpAddr>,
    ) -> io::Result<Self> {
        let addr = scoped_addr(target_ip, device.as_deref())?;
        let echo = Echo::open(addr, device.as_deref(), source)?;
        let seed = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?;
        Ok(Self {
            key,
            device,
            source,
            target_ip,
            echo,
            number: (seed.as_nanos() as u64) & !0xffff,
            pending: Vec::with_capacity(3),
            misses: 0,
            active: true,
        })
    }

    fn send(&mut self, minute_epoch: i64) -> io::Result<()> {
        self.number = self.number.wrapping_add(1);
        let request = PendingRequest {
            number: self.number,
            minute_epoch,
            sent: Instant::now(),
            wall: SystemTime::now(),
        };
        self.echo.send(request.number)?;
        self.pending.push(request);
        Ok(())
    }
}

struct DnsAnswer {
    at: Instant,
    ipv4_ok: bool,
    ipv6_ok: bool,
}

struct DnsLookup {
    minute_epoch: i64,
    started: Instant,
    expired: bool,
}

#[derive(Debug, Clone)]
struct ScheduledProbe {
    key: TargetKey,
    target_ip: IpAddr,
    device: Option<String>,
    source: Option<IpAddr>,
}

/// Platform-agnostic multi-WAN ICMPv4/ICMPv6 and DNS prober.
///
/// Consumes `ProviderInfo` entries from any `WanSource` and `ProbeConfig` from `config.rs`,
/// scheduling fresh and persistent probes across all active WANs without blocking on earlier
/// probe timeouts.
pub struct MultiWanProber {
    config: ProbeConfig,
    providers: Vec<ProviderInfo>,
    minutes: BTreeMap<i64, MinuteStats>,
    streams: Vec<ProbeStream>,
    ready: Vec<bool>,
    dns_tx: mpsc::SyncSender<()>,
    dns_rx: mpsc::Receiver<DnsAnswer>,
    dns_lookup: Option<DnsLookup>,
}

impl MultiWanProber {
    /// Construct a new `MultiWanProber` and spawn its dedicated DNS resolver thread.
    pub fn new(config: ProbeConfig) -> Result<Self> {
        let (dns_tx, jobs) = mpsc::sync_channel(1);
        let (answers_tx, dns_rx) = mpsc::sync_channel(1);
        let dns_name = config.dns_name.clone();
        thread::Builder::new()
            .name("dns-resolver".to_owned())
            .spawn(move || {
                for () in jobs {
                    let mut ipv4_ok = false;
                    let mut ipv6_ok = false;
                    if let Ok(addrs) = dns_lookup::lookup_host(&dns_name) {
                        for addr in addrs {
                            match addr {
                                IpAddr::V4(_) => ipv4_ok = true,
                                IpAddr::V6(_) => ipv6_ok = true,
                            }
                        }
                    }
                    let answer = DnsAnswer {
                        at: Instant::now(),
                        ipv4_ok,
                        ipv6_ok,
                    };
                    if answers_tx.send(answer).is_err() {
                        break;
                    }
                }
            })
            .context("spawn DNS resolver thread")?;

        Ok(Self {
            config,
            providers: Vec::new(),
            minutes: BTreeMap::new(),
            streams: Vec::new(),
            ready: Vec::new(),
            dns_tx,
            dns_rx,
            dns_lookup: None,
        })
    }

    /// Replace the active WAN provider list and retire streams whose interface disappeared.
    pub fn update_providers(&mut self, providers: Vec<ProviderInfo>) {
        for stream in &mut self.streams {
            if stream.key.internal {
                continue;
            }
            let still_valid = providers.iter().any(|provider| {
                provider.name == stream.key.wan
                    && stream.device.as_deref() == Some(provider.interface_name.as_str())
            });
            if !still_valid {
                stream.active = false;
            }
        }
        self.providers = providers;
    }

    /// Return the configured probe timeout duration.
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms)
    }

    /// Return the configured slow RTT threshold duration.
    pub fn slow_threshold(&self) -> Duration {
        Duration::from_millis(self.config.slow_ms)
    }

    /// Return the number of in-flight ICMP requests currently awaiting replies or timeouts.
    pub fn pending_count(&self) -> usize {
        self.streams.iter().map(|stream| stream.pending.len()).sum()
    }

    /// Inspect all open minute buckets (for diagnostics and testing).
    pub fn current_minutes(&self) -> &BTreeMap<i64, MinuteStats> {
        &self.minutes
    }

    /// Dispatch one tick of ICMPv4/ICMPv6 probes (fresh and persistent) across all active WANs
    /// and advance the nonblocking DNS resolver check.
    pub fn dispatch_tick(&mut self, now: DateTime<Utc>) -> Result<()> {
        let minute_epoch = now.timestamp().div_euclid(60) * 60;
        let minute_dt = DateTime::from_timestamp(minute_epoch, 0)
            .context("minute epoch out of DateTime<Utc> range")?;
        let bucket = self
            .minutes
            .entry(minute_epoch)
            .or_insert_with(|| MinuteStats::new(minute_dt));
        bucket.ticks = bucket.ticks.saturating_add(1);

        self.tick_dns(minute_epoch);

        let plan = build_probe_plan(&self.config.targets, &self.providers);
        let slow = self.slow_threshold();
        for item in plan {
            self.dispatch_probe(minute_epoch, item, slow);
        }
        Ok(())
    }

    /// Poll all active probe sockets for up to `max_wait`, classifying replies and expiring
    /// timed-out requests into their originating minute buckets.
    pub fn poll(&mut self, max_wait: Duration) -> Result<()> {
        let timeout = self.timeout();
        let slow = self.slow_threshold();
        let fds = self
            .streams
            .iter()
            .filter(|stream| !stream.pending.is_empty())
            .map(|stream| PollFd::new(stream.echo.socket.as_fd(), PollFlags::POLLIN));
        poll_ready(fds, max_wait, &mut self.ready)?;

        let observed = Instant::now();
        let mut ready_flags = self.ready.iter().copied();
        self.streams.retain_mut(|stream| {
            if !stream.pending.is_empty() {
                let is_ready = ready_flags.next() == Some(true);
                let has_expired = stream
                    .pending
                    .iter()
                    .any(|req| observed.saturating_duration_since(req.sent) >= timeout);
                if is_ready || has_expired {
                    let key = stream.key.clone();
                    let result = drain_stream(
                        &mut stream.pending,
                        timeout,
                        || stream.echo.recv(),
                        Instant::now,
                        |minute_epoch, outcome| {
                            match outcome {
                                Outcome::Reply { .. } => stream.misses = 0,
                                Outcome::Lost => stream.misses = stream.misses.saturating_add(1),
                                Outcome::NotSent | Outcome::Unmeasured => {}
                            }
                            if let Some(bucket) = self.minutes.get_mut(&minute_epoch) {
                                bucket.record_probe(key.clone(), outcome, slow);
                            }
                        },
                    );
                    if result.is_err() || stream.misses >= REOPEN_MISSES {
                        stream.active = false;
                    }
                }
            }
            stream.active || !stream.pending.is_empty()
        });
        Ok(())
    }

    /// Pop and return all UTC minutes whose end plus timeout grace has passed and that have
    /// no remaining in-flight probe requests.
    pub fn flush_completed_minutes(&mut self, now: DateTime<Utc>) -> Vec<MinuteStats> {
        let now_secs = now.timestamp();
        let grace_secs = i64::try_from(self.config.timeout_ms.div_ceil(1000)).unwrap_or(2) + 1;
        let mut completed = Vec::new();
        while let Some((&minute_epoch, _)) = self.minutes.first_key_value() {
            let minute_end = minute_epoch + 60;
            let has_pending = self.streams.iter().any(|stream| {
                stream
                    .pending
                    .iter()
                    .any(|req| req.minute_epoch == minute_epoch)
            });
            if minute_end + grace_secs > now_secs || has_pending {
                break;
            }
            if let Some((_, stats)) = self.minutes.pop_first() {
                completed.push(stats);
            }
        }
        completed
    }

    fn tick_dns(&mut self, minute_epoch: i64) {
        let timeout = self.timeout();
        if let Some(lookup) = &mut self.dns_lookup {
            let result = self.dns_rx.try_recv();
            let waiting = matches!(result, Err(mpsc::TryRecvError::Empty));
            if waiting && lookup.started.elapsed() < timeout {
                return;
            }
            if !lookup.expired
                && let Some(bucket) = self.minutes.get_mut(&lookup.minute_epoch)
            {
                let (ipv4_ok, ipv6_ok) = match result {
                    Ok(answer) if answer.at.duration_since(lookup.started) <= timeout => {
                        (answer.ipv4_ok, answer.ipv6_ok)
                    }
                    _ => (false, false),
                };
                bucket.record_dns(ipv4_ok, ipv6_ok);
            }
            if waiting {
                lookup.expired = true;
                return;
            }
            self.dns_lookup = None;
        }

        let started = Instant::now();
        match self.dns_tx.try_send(()) {
            Ok(()) => {
                self.dns_lookup = Some(DnsLookup {
                    minute_epoch,
                    started,
                    expired: false,
                });
            }
            Err(_) => {
                if let Some(bucket) = self.minutes.get_mut(&minute_epoch) {
                    bucket.dns.send_errors = bucket.dns.send_errors.saturating_add(1);
                }
            }
        }
    }

    fn dispatch_probe(&mut self, minute_epoch: i64, item: ScheduledProbe, slow: Duration) {
        let reuse_persistent = item.key.kind == ProbeKind::Persistent;
        let stream_index = if reuse_persistent {
            self.streams.iter().position(|stream| {
                stream.active
                    && stream.key == item.key
                    && stream.target_ip == item.target_ip
                    && stream.device == item.device
                    && stream.source == item.source
            })
        } else {
            None
        };

        let index = match stream_index {
            Some(existing) => existing,
            None => {
                // Retire stale persistent streams for the same key before opening a replacement.
                if reuse_persistent {
                    for stream in &mut self.streams {
                        if stream.key == item.key {
                            stream.active = false;
                        }
                    }
                }
                match ProbeStream::open(item.key.clone(), item.target_ip, item.device, item.source)
                {
                    Ok(mut stream) => {
                        if !reuse_persistent {
                            // Fresh sockets are retired immediately after one send and dropped
                            // as soon as their single pending request completes.
                            stream.active = false;
                        }
                        self.streams.push(stream);
                        self.streams.len() - 1
                    }
                    Err(_) => {
                        if let Some(bucket) = self.minutes.get_mut(&minute_epoch) {
                            bucket.record_probe(item.key, Outcome::NotSent, slow);
                        }
                        return;
                    }
                }
            }
        };

        if self.streams[index].send(minute_epoch).is_err() {
            self.streams[index].active = false;
            if let Some(bucket) = self.minutes.get_mut(&minute_epoch) {
                bucket.record_probe(item.key, Outcome::NotSent, slow);
            }
        }
    }
}

fn build_probe_plan(
    targets: &[ProbeTargetConfig],
    providers: &[ProviderInfo],
) -> Vec<ScheduledProbe> {
    let mut plan = Vec::new();
    for target in targets {
        let configured_v4 = target
            .v4
            .as_deref()
            .and_then(|raw| raw.parse::<IpAddr>().ok());
        let configured_v6 = target
            .v6
            .as_deref()
            .and_then(|raw| raw.parse::<IpAddr>().ok());

        match target.kind {
            ProbeTargetKind::Internal => {
                for (v6, maybe_ip) in [(false, configured_v4), (true, configured_v6)] {
                    if let Some(target_ip) = maybe_ip {
                        for kind in [ProbeKind::Fresh, ProbeKind::Persistent] {
                            plan.push(ScheduledProbe {
                                key: TargetKey {
                                    wan: INTERNAL_WAN_LABEL.to_owned(),
                                    label: target.label.clone(),
                                    v6,
                                    kind,
                                    internal: true,
                                },
                                target_ip,
                                device: None,
                                source: None,
                            });
                        }
                    }
                }
            }
            ProbeTargetKind::External => {
                for provider in providers {
                    for (v6, maybe_ip) in [(false, configured_v4), (true, configured_v6)] {
                        if let Some(target_ip) = maybe_ip {
                            let source =
                                crate::net::iface_source_addr(&provider.interface_name, target_ip)
                                    .ok()
                                    .flatten();
                            for kind in [ProbeKind::Fresh, ProbeKind::Persistent] {
                                plan.push(ScheduledProbe {
                                    key: TargetKey {
                                        wan: provider.name.clone(),
                                        label: target.label.clone(),
                                        v6,
                                        kind,
                                        internal: false,
                                    },
                                    target_ip,
                                    device: Some(provider.interface_name.clone()),
                                    source,
                                });
                            }
                        }
                    }
                }
            }
            ProbeTargetKind::Gateway => {
                for provider in providers {
                    for (v6, fallback_ip) in [(false, configured_v4), (true, configured_v6)] {
                        let gateway_ip = crate::net::wan_gateway(&provider.interface_name, v6)
                            .ok()
                            .flatten()
                            .or(fallback_ip);
                        if let Some(target_ip) = gateway_ip {
                            let source =
                                crate::net::iface_source_addr(&provider.interface_name, target_ip)
                                    .ok()
                                    .flatten();
                            for kind in [ProbeKind::Fresh, ProbeKind::Persistent] {
                                plan.push(ScheduledProbe {
                                    key: TargetKey {
                                        wan: provider.name.clone(),
                                        label: target.label.clone(),
                                        v6,
                                        kind,
                                        internal: false,
                                    },
                                    target_ip,
                                    device: Some(provider.interface_name.clone()),
                                    source,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn drain_stream_classifies_replies_timeouts_and_unmeasured() {
        let start = Instant::now();
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let timeout = Duration::from_secs(2);
        let mut pending: Vec<PendingRequest> = (1..=6)
            .map(|number| PendingRequest {
                number,
                minute_epoch: if number == 1 { 60 } else { 120 },
                sent: start,
                wall,
            })
            .collect();

        let clock = Cell::new(start + timeout - Duration::from_millis(2));
        let mut results = Vec::new();
        drain_stream(
            &mut pending,
            timeout,
            || {
                clock.set(start + Duration::from_millis(2200));
                Err(io::ErrorKind::WouldBlock.into())
            },
            || clock.get(),
            |minute, outcome| results.push((minute, outcome)),
        )
        .unwrap();
        assert!(results.is_empty());

        let mut packets = [
            Err(io::Error::from_raw_os_error(libc::ECONNREFUSED)),
            Ok(Reply {
                number: 2,
                arrival: Some(wall + Duration::from_micros(100)),
                cmsg_truncated: false,
            }),
            // Duplicate reply for request 2 must be ignored.
            Ok(Reply {
                number: 2,
                arrival: Some(wall + Duration::from_micros(150)),
                cmsg_truncated: false,
            }),
            // Missing timestamp -> Unmeasured.
            Ok(Reply {
                number: 5,
                arrival: None,
                cmsg_truncated: false,
            }),
            // Truncated control message -> Unmeasured.
            Ok(Reply {
                number: 6,
                arrival: Some(wall + Duration::from_micros(50)),
                cmsg_truncated: true,
            }),
            // Valid reply anchored to minute 60.
            Ok(Reply {
                number: 1,
                arrival: Some(wall + Duration::from_micros(7)),
                cmsg_truncated: false,
            }),
            // Reply with kernel RTT > timeout -> Lost.
            Ok(Reply {
                number: 3,
                arrival: Some(wall + Duration::from_micros(2_000_001)),
                cmsg_truncated: false,
            }),
            // Unknown sequence number must be ignored.
            Ok(Reply {
                number: 65_540,
                arrival: Some(wall + Duration::from_micros(1)),
                cmsg_truncated: false,
            }),
        ]
        .into_iter();

        drain_stream(
            &mut pending,
            timeout,
            || {
                let reply = packets.next().ok_or(io::ErrorKind::WouldBlock)??;
                Ok(Some(reply))
            },
            || clock.get(),
            |minute, outcome| results.push((minute, outcome)),
        )
        .unwrap();

        assert!(pending.is_empty());
        assert_eq!(
            results,
            vec![
                (
                    120,
                    Outcome::Reply {
                        rtt: Duration::from_micros(100),
                    },
                ),
                (120, Outcome::Unmeasured),
                (120, Outcome::Unmeasured),
                (
                    60,
                    Outcome::Reply {
                        rtt: Duration::from_micros(7),
                    },
                ),
                (120, Outcome::Lost),
                // Request 4 never replied and timed out -> Lost.
                (120, Outcome::Lost),
            ]
        );
    }

    #[test]
    fn delayed_icmp_errors_do_not_discard_queued_reply() -> Result<()> {
        let start = Instant::now();
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let timeout = Duration::from_secs(2);
        let mut pending = vec![PendingRequest {
            number: 1,
            minute_epoch: 60,
            sent: start,
            wall,
        }];
        let mut events = [
            Err(io::Error::from_raw_os_error(libc::EHOSTUNREACH)),
            Err(io::Error::from_raw_os_error(libc::ECONNREFUSED)),
            Ok(Some(Reply {
                number: 1,
                arrival: Some(wall + Duration::from_secs(1)),
                cmsg_truncated: false,
            })),
            Err(io::ErrorKind::WouldBlock.into()),
        ]
        .into_iter();

        let mut results = Vec::new();
        drain_stream(
            &mut pending,
            timeout,
            || {
                events
                    .next()
                    .unwrap_or(Err(io::ErrorKind::WouldBlock.into()))
            },
            || start + Duration::from_millis(1200),
            |minute, outcome| results.push((minute, outcome)),
        )?;
        assert_eq!(
            results,
            vec![(
                60,
                Outcome::Reply {
                    rtt: Duration::from_secs(1),
                },
            )]
        );
        Ok(())
    }

    #[test]
    fn minute_stats_aggregates_targets_and_dns() -> Result<()> {
        let minute = DateTime::from_timestamp(1_700_000_040, 0).context("valid timestamp")?;
        let mut stats = MinuteStats::new(minute);
        let slow = Duration::from_millis(200);

        let ext_key = TargetKey {
            wan: "wan0".to_owned(),
            label: "cloudflare".to_owned(),
            v6: false,
            kind: ProbeKind::Fresh,
            internal: false,
        };
        let int_key = TargetKey {
            wan: INTERNAL_WAN_LABEL.to_owned(),
            label: "lan-host".to_owned(),
            v6: false,
            kind: ProbeKind::Persistent,
            internal: true,
        };

        stats.record_probe(
            ext_key.clone(),
            Outcome::Reply {
                rtt: Duration::from_millis(15),
            },
            slow,
        );
        stats.record_probe(
            ext_key.clone(),
            Outcome::Reply {
                rtt: Duration::from_millis(250),
            },
            slow,
        );
        stats.record_probe(ext_key.clone(), Outcome::Lost, slow);
        stats.record_probe(ext_key.clone(), Outcome::Unmeasured, slow);
        stats.record_probe(int_key, Outcome::Lost, slow);

        let ext = stats.targets[&ext_key];
        assert_eq!(ext.sent, 4);
        assert_eq!(ext.measured, 3);
        assert_eq!(ext.received, 2);
        assert_eq!(ext.lost, 1);
        assert_eq!(ext.unmeasured, 1);
        assert_eq!(ext.slow, 1);
        assert_eq!(ext.rtt_sum_us, 265_000);
        assert_eq!(ext.rtt_max_us, 250_000);
        assert_eq!(stats.total_external_lost(), 1);

        stats.record_dns(true, true);
        stats.record_dns(true, false);
        stats.record_dns(false, false);
        assert_eq!(stats.dns.attempts, 3);
        assert_eq!(stats.dns.ipv4_ok, 2);
        assert_eq!(stats.dns.ipv6_ok, 1);
        assert_eq!(stats.dns.failures, 1);
        Ok(())
    }

    #[test]
    fn probe_plan_expands_multiple_wans_fresh_and_persistent() {
        let targets = vec![
            ProbeTargetConfig {
                label: "cloudflare".to_owned(),
                kind: ProbeTargetKind::External,
                v4: Some("1.1.1.1".to_owned()),
                v6: Some("2606:4700:4700::1111".to_owned()),
            },
            ProbeTargetConfig {
                label: "lan".to_owned(),
                kind: ProbeTargetKind::Internal,
                v4: Some("192.168.1.1".to_owned()),
                v6: None,
            },
        ];
        let providers = vec![
            ProviderInfo {
                name: "isp-a".to_owned(),
                interface_name: "wan0".to_owned(),
                tier: 1,
                weight: 10,
                link_up: true,
                ipv4_healthy: true,
                ipv6_healthy: true,
                ipv4_eligible: true,
                ipv6_eligible: true,
                delegated_prefix: String::new(),
            },
            ProviderInfo {
                name: "isp-b".to_owned(),
                interface_name: "wan1".to_owned(),
                tier: 2,
                weight: 5,
                link_up: true,
                ipv4_healthy: true,
                ipv6_healthy: false,
                ipv4_eligible: true,
                ipv6_eligible: false,
                delegated_prefix: String::new(),
            },
        ];

        let plan = build_probe_plan(&targets, &providers);
        // 2 WANs * 2 families * 2 kinds (Fresh + Persistent) = 8 external
        // + 1 internal * 1 family * 2 kinds = 2 internal -> 10 total.
        assert_eq!(plan.len(), 10);
        assert_eq!(plan.iter().filter(|p| !p.key.internal).count(), 8);
        assert_eq!(plan.iter().filter(|p| p.key.internal).count(), 2);
        assert_eq!(
            plan.iter()
                .filter(|p| p.key.kind == ProbeKind::Fresh)
                .count(),
            5
        );
        assert_eq!(
            plan.iter()
                .filter(|p| p.key.kind == ProbeKind::Persistent)
                .count(),
            5
        );
    }
}
