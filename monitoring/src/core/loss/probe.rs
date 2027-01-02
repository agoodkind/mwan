//! Pure probe target planning, outcome aggregation, and deterministic tick execution.

use crate::config::ProbeConfig;
use crate::config::ProbeTargetKind;
use crate::core::hooks::Clock;
use crate::core::hooks::ProbeRequest;
use crate::core::hooks::ProbeTransport;
use crate::core::hooks::ProviderInfo;
use anyhow::Result;
use chrono::DateTime;
use chrono::Utc;
use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::net::Ipv6Addr;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Duration;

/// A persistent socket keeps its bound source address. Reopen it after this many
/// consecutive lost replies in case the interface address changed.
pub const REOPEN_MISSES: u32 = 10;

/// Label assigned to `TargetKey.wan` for internal LAN targets that do not traverse a WAN.
pub const INTERNAL_WAN_LABEL: &str = "internal";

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

/// One scheduled probe target planned from `ProbeConfig` and active `ProviderInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledTarget {
    pub key: TargetKey,
    pub interface_name: String,
    pub destination: IpAddr,
}

/// Decide whether a persistent socket should be reopened after `consecutive_misses`.
pub const fn should_reopen_persistent(consecutive_misses: u32) -> bool {
    consecutive_misses >= REOPEN_MISSES
}

/// Plan the set of external and internal probe targets for `cfg` and active `providers`.
pub fn plan_probe_targets(
    cfg: &ProbeConfig,
    providers: &[ProviderInfo],
    kind: ProbeKind,
) -> Vec<ScheduledTarget> {
    let mut planned = Vec::new();
    for target in &cfg.targets {
        let v4 = target
            .v4
            .as_deref()
            .and_then(|raw| raw.parse::<Ipv4Addr>().ok());
        let v6 = target
            .v6
            .as_deref()
            .and_then(|raw| raw.parse::<Ipv6Addr>().ok());
        match target.kind {
            ProbeTargetKind::External => {
                for provider in providers {
                    if let Some(v4) = v4 {
                        planned.push(ScheduledTarget {
                            key: TargetKey {
                                wan: provider.name.clone(),
                                label: target.label.clone(),
                                v6: false,
                                kind,
                                internal: false,
                            },
                            interface_name: provider.interface_name.clone(),
                            destination: IpAddr::V4(v4),
                        });
                    }
                    if let Some(v6) = v6 {
                        planned.push(ScheduledTarget {
                            key: TargetKey {
                                wan: provider.name.clone(),
                                label: target.label.clone(),
                                v6: true,
                                kind,
                                internal: false,
                            },
                            interface_name: provider.interface_name.clone(),
                            destination: IpAddr::V6(v6),
                        });
                    }
                }
            }
            ProbeTargetKind::Internal => {
                if let Some(v4) = v4 {
                    planned.push(ScheduledTarget {
                        key: TargetKey {
                            wan: INTERNAL_WAN_LABEL.to_owned(),
                            label: target.label.clone(),
                            v6: false,
                            kind,
                            internal: true,
                        },
                        interface_name: String::new(),
                        destination: IpAddr::V4(v4),
                    });
                }
                if let Some(v6) = v6 {
                    planned.push(ScheduledTarget {
                        key: TargetKey {
                            wan: INTERNAL_WAN_LABEL.to_owned(),
                            label: target.label.clone(),
                            v6: true,
                            kind,
                            internal: true,
                        },
                        interface_name: String::new(),
                        destination: IpAddr::V6(v6),
                    });
                }
            }
            ProbeTargetKind::Gateway => {}
        }
    }
    planned
}

/// Execute one deterministic probe tick against `transport` and accumulate outcomes into `bucket`.
pub fn run_probe_tick(
    cfg: &ProbeConfig,
    targets: &[ScheduledTarget],
    sequence: u64,
    transport: &mut dyn ProbeTransport,
    clock: &dyn Clock,
    bucket: &mut MinuteStats,
) -> Result<DateTime<Utc>> {
    let now = clock.now_utc();
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let slow_threshold = Duration::from_millis(cfg.slow_ms);

    for target in targets {
        let req = ProbeRequest {
            wan: target.key.wan.clone(),
            interface_name: target.interface_name.clone(),
            target_label: target.key.label.clone(),
            destination: target.destination,
            kind: target.key.kind,
            sequence,
            timeout,
        };
        let outcome = transport.send_echo(&req)?;
        bucket.record_probe(target.key.clone(), outcome, slow_threshold);
    }

    if !cfg.dns_name.trim().is_empty() {
        let (v4_ok, v6_ok) = transport.resolve_dns(&cfg.dns_name, timeout)?;
        bucket.record_dns(v4_ok, v6_ok);
    }
    bucket.ticks = bucket.ticks.saturating_add(1);
    Ok(now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProbeTargetConfig;
    use std::sync::atomic::AtomicI64;
    use std::sync::atomic::Ordering;

    struct FakeClock {
        epoch_secs: AtomicI64,
    }

    impl FakeClock {
        fn new(epoch_secs: i64) -> Self {
            Self {
                epoch_secs: AtomicI64::new(epoch_secs),
            }
        }

        fn advance(&self, secs: i64) {
            self.epoch_secs.fetch_add(secs, Ordering::Relaxed);
        }
    }

    impl Clock for FakeClock {
        fn now_utc(&self) -> DateTime<Utc> {
            DateTime::from_timestamp(self.epoch_secs.load(Ordering::Relaxed), 0)
                .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
        }

        fn monotonic_secs(&self) -> Result<u64> {
            Ok(self.epoch_secs.load(Ordering::Relaxed).max(0) as u64)
        }
    }

    struct FakeTransport {
        outcomes: BTreeMap<(String, String, bool), Outcome>,
        dns_ok: (bool, bool),
        requests_seen: Vec<ProbeRequest>,
    }

    impl ProbeTransport for FakeTransport {
        fn send_echo(&mut self, request: &ProbeRequest) -> Result<Outcome> {
            self.requests_seen.push(request.clone());
            let key = (
                request.wan.clone(),
                request.target_label.clone(),
                request.destination.is_ipv6(),
            );
            Ok(self.outcomes.get(&key).copied().unwrap_or(Outcome::Lost))
        }

        fn resolve_dns(&mut self, _name: &str, _timeout: Duration) -> Result<(bool, bool)> {
            Ok(self.dns_ok)
        }
    }

    #[test]
    fn plan_probe_targets_and_run_tick_deterministically() -> Result<()> {
        let cfg = ProbeConfig {
            dns_name: "one.one.one.one".to_owned(),
            interval_ms: 1000,
            timeout_ms: 800,
            slow_ms: 100,
            targets: vec![
                ProbeTargetConfig {
                    label: "cloudflare".to_owned(),
                    kind: ProbeTargetKind::External,
                    v4: Some("1.1.1.1".to_owned()),
                    v6: Some("2606:4700:4700::1111".to_owned()),
                },
                ProbeTargetConfig {
                    label: "lan".to_owned(),
                    kind: ProbeTargetKind::Internal,
                    v4: Some("10.0.0.1".to_owned()),
                    v6: None,
                },
            ],
        };
        let providers = vec![ProviderInfo {
            name: "sonic".to_owned(),
            interface_name: "eth0".to_owned(),
            tier: 1,
            weight: 100,
            link_up: true,
            ipv4_healthy: true,
            ipv6_healthy: true,
            ipv4_eligible: true,
            ipv6_eligible: true,
            delegated_prefix: String::new(),
        }];

        let planned = plan_probe_targets(&cfg, &providers, ProbeKind::Fresh);
        assert_eq!(planned.len(), 3);

        let clock = FakeClock::new(1_735_300_800);
        let mut outcomes = BTreeMap::new();
        outcomes.insert(
            ("sonic".to_owned(), "cloudflare".to_owned(), false),
            Outcome::Reply {
                rtt: Duration::from_millis(12),
            },
        );
        outcomes.insert(
            ("sonic".to_owned(), "cloudflare".to_owned(), true),
            Outcome::Lost,
        );
        outcomes.insert(
            (INTERNAL_WAN_LABEL.to_owned(), "lan".to_owned(), false),
            Outcome::Reply {
                rtt: Duration::from_millis(150),
            },
        );
        let mut transport = FakeTransport {
            outcomes,
            dns_ok: (true, false),
            requests_seen: Vec::new(),
        };

        let mut bucket = MinuteStats::new(clock.now_utc());
        run_probe_tick(&cfg, &planned, 1, &mut transport, &clock, &mut bucket)?;
        clock.advance(1);
        run_probe_tick(&cfg, &planned, 2, &mut transport, &clock, &mut bucket)?;

        assert_eq!(bucket.ticks, 2);
        assert_eq!(bucket.total_external_lost(), 2);
        assert_eq!(bucket.dns.attempts, 2);
        assert_eq!(bucket.dns.ipv4_ok, 2);
        assert_eq!(bucket.dns.failures, 0);
        assert_eq!(transport.requests_seen.len(), 6);
        assert!(!should_reopen_persistent(REOPEN_MISSES - 1));
        assert!(should_reopen_persistent(REOPEN_MISSES));
        Ok(())
    }
}
