//! Pure delivery gating and retry backoff logic for outbound monitoring reports.

use crate::config::ProbeConfig;
use crate::config::ProbeTargetKind;
use crate::core::hooks::Block;
use crate::core::loss::probe::MinuteStats;
use chrono::DateTime;
use chrono::Duration;
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Base backoff duration in seconds after the first failed delivery attempt.
pub const BASE_BACKOFF_SECS: i64 = 60;

/// Maximum backoff duration in seconds between repeated delivery attempts.
pub const MAX_BACKOFF_SECS: i64 = 900;

/// Connectivity snapshot deciding whether outbound mail can leave the host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeliveryGate {
    pub ipv4: bool,
    pub ipv6: bool,
    pub dns: bool,
}

impl DeliveryGate {
    /// Construct a `DeliveryGate` from explicit reachability flags.
    pub const fn new(ipv4: bool, ipv6: bool, dns: bool) -> Self {
        Self { ipv4, ipv6, dns }
    }

    /// Derive delivery readiness from a completed minute of multi-WAN probe statistics.
    ///
    /// Gateway targets (labeled `"gateway"`, case-insensitive) and internal LAN targets are
    /// excluded because local replies do not prove external internet reachability.
    pub fn from_minute(minute: &MinuteStats) -> Self {
        let mut ipv4 = false;
        let mut ipv6 = false;
        for (key, stats) in &minute.targets {
            if key.internal || is_gateway_label(&key.label) || stats.received == 0 {
                continue;
            }
            if key.v6 {
                ipv6 = true;
            } else {
                ipv4 = true;
            }
        }
        let dns = minute.dns.ipv4_ok > 0 || minute.dns.ipv6_ok > 0;
        Self { ipv4, ipv6, dns }
    }

    /// Derive delivery readiness using `probe_cfg` to identify `ProbeTargetKind::External` targets.
    pub fn from_minute_with_config(minute: &MinuteStats, probe_cfg: &ProbeConfig) -> Self {
        let external_labels: BTreeSet<&str> = probe_cfg
            .targets
            .iter()
            .filter(|target| target.kind == ProbeTargetKind::External)
            .map(|target| target.label.as_str())
            .collect();

        let mut ipv4 = false;
        let mut ipv6 = false;
        for (key, stats) in &minute.targets {
            if key.internal || stats.received == 0 {
                continue;
            }
            if !external_labels.contains(key.label.as_str()) {
                continue;
            }
            if key.v6 {
                ipv6 = true;
            } else {
                ipv4 = true;
            }
        }
        let dns = minute.dns.ipv4_ok > 0 || minute.dns.ipv6_ok > 0;
        Self { ipv4, ipv6, dns }
    }

    /// Return `true` when DNS resolution and at least one external address family are working.
    pub const fn can_deliver(self) -> bool {
        self.dns && (self.ipv4 || self.ipv6)
    }

    /// Return `true` when `self` gained an address family or DNS resolution compared to `previous`.
    pub const fn improves_over(self, previous: Self) -> bool {
        (self.ipv4 && !previous.ipv4)
            || (self.ipv6 && !previous.ipv6)
            || (self.dns && !previous.dns)
    }
}

fn is_gateway_label(label: &str) -> bool {
    label.eq_ignore_ascii_case("gateway")
}

/// Compute exponential retry backoff in seconds for `attempts` (capped at `MAX_BACKOFF_SECS`).
pub fn retry_backoff(attempts: u32) -> Duration {
    let shift = attempts.saturating_sub(1).min(4);
    let secs = BASE_BACKOFF_SECS
        .saturating_mul(1_i64 << shift)
        .min(MAX_BACKOFF_SECS);
    Duration::seconds(secs)
}

/// Outbound report persisted until `send-email` accepts it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReport {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub subject: String,
    pub to_override: Option<String>,
    pub blocks: Vec<Block>,
    pub files: Vec<PathBuf>,
    pub attempts: u32,
    pub next_retry_at: DateTime<Utc>,
}

/// Pure serialized retry queue state.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueState {
    pub last_gate: DeliveryGate,
    pub reports: Vec<PendingReport>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::loss::probe::Outcome;
    use crate::core::loss::probe::ProbeKind;
    use crate::core::loss::probe::TargetKey;
    use std::time::Duration as StdDuration;

    #[test]
    fn delivery_gate_requires_external_reachability_and_dns() {
        let mut minute = MinuteStats::new(DateTime::<Utc>::UNIX_EPOCH);
        minute.record_probe(
            TargetKey {
                wan: "wan0".to_owned(),
                label: "gateway".to_owned(),
                v6: false,
                kind: ProbeKind::Fresh,
                internal: false,
            },
            Outcome::Reply {
                rtt: StdDuration::from_millis(2),
            },
            StdDuration::from_millis(200),
        );
        minute.record_dns(true, false);
        assert!(!DeliveryGate::from_minute(&minute).can_deliver());

        minute.record_probe(
            TargetKey {
                wan: "wan0".to_owned(),
                label: "cloudflare".to_owned(),
                v6: false,
                kind: ProbeKind::Fresh,
                internal: false,
            },
            Outcome::Reply {
                rtt: StdDuration::from_millis(8),
            },
            StdDuration::from_millis(200),
        );
        let gate = DeliveryGate::from_minute(&minute);
        assert!(gate.can_deliver());
        assert!(gate.improves_over(DeliveryGate::default()));
        assert_eq!(retry_backoff(1), Duration::seconds(60));
        assert_eq!(retry_backoff(5), Duration::seconds(900));
    }
}
