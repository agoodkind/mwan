//! Platform-agnostic single-WAN and combined multi-WAN incident state machine.

use crate::config::AlertsConfig;
use crate::loss::probe::DnsMinuteStats;
use crate::loss::probe::MinuteStats;
use crate::loss::probe::ProbeKind;
use crate::loss::probe::TargetKey;
use crate::loss::probe::TargetStats;
use crate::platform::DaemonSnapshot;
use chrono::DateTime;
use chrono::Duration;
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;

/// Minimum ticks required for a minute bucket to be considered complete.
pub const MIN_FULL_TICKS: u32 = 54;

/// Number of consecutive minutes required for the progressive provider-loss opening rule.
const CONSECUTIVE_LOSS_MINS: usize = 3;

/// Five-minute packet loss percentage threshold that keeps an affected WAN open.
const WINDOW_LOSS_THRESHOLD_PCT: f64 = 1.0;

/// Default mean RTT threshold in milliseconds paired with `TargetStats.slow > 0`.
pub const DEFAULT_SLOW_MS: u64 = 200;

/// Minimum interface drop count over the evaluation window before checking drop ratio.
const MIN_INTERFACE_DROPS: u64 = 50;

/// Kind of incident lifecycle notification emitted by [`IncidentTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IncidentNoticeKind {
    Opened,
    Updated,
    Recovered,
}

/// Local gateway or daemon fault tracked independently of ISP path loss.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GatewayFault {
    SendReceiveBufferError(String),
    BgpNotAnnouncing,
    CardAlert(String),
}

/// Per-WAN incident detail included in an [`IncidentNotice`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanIncidentDetail {
    pub wan: String,
    pub reasons: Vec<String>,
    pub affected_since: DateTime<Utc>,
    pub recovered_at: Option<DateTime<Utc>>,
}

/// Notification emitted when an incident opens, changes membership or faults, or recovers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentNotice {
    pub kind: IncidentNoticeKind,
    pub at: DateTime<Utc>,
    pub affected_wans: Vec<WanIncidentDetail>,
    pub comparison_wans: Vec<String>,
    pub gateway_faults: Vec<GatewayFault>,
}

#[derive(Debug, Clone)]
struct WindowSample {
    minute: DateTime<Utc>,
    external_targets: BTreeMap<TargetKey, TargetStats>,
    dns: DnsMinuteStats,
    wan_drops: BTreeMap<String, (u64, u64)>,
}

#[derive(Debug, Clone)]
struct ActiveWanState {
    reasons: BTreeSet<String>,
    affected_since: DateTime<Utc>,
    last_bad: DateTime<Utc>,
    last_unmeasured: Option<DateTime<Utc>>,
    recovered_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct ActiveFaultState {
    last_bad: DateTime<Utc>,
    recovered_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct OpenIncident {
    wans: BTreeMap<String, ActiveWanState>,
    faults: BTreeMap<GatewayFault, ActiveFaultState>,
    last_unmeasured: Option<DateTime<Utc>>,
}

/// Stateful detector for single-WAN, combined multi-WAN, and local gateway incidents.
#[derive(Debug, Clone)]
pub struct IncidentTracker {
    cfg: AlertsConfig,
    started_at: DateTime<Utc>,
    slow_ms: u64,
    window: VecDeque<WindowSample>,
    open: Option<OpenIncident>,
}

impl IncidentTracker {
    /// Create a new tracker with `cfg` and boot/process start timestamp `started_at`.
    pub fn new(cfg: AlertsConfig, started_at: DateTime<Utc>) -> Self {
        let capacity = cfg.window_mins.max(CONSECUTIVE_LOSS_MINS);
        Self {
            cfg,
            started_at,
            slow_ms: DEFAULT_SLOW_MS,
            window: VecDeque::with_capacity(capacity),
            open: None,
        }
    }

    /// Override the mean latency threshold in milliseconds used for slow-latency incidents.
    pub fn with_slow_ms(mut self, slow_ms: u64) -> Self {
        self.slow_ms = slow_ms;
        self
    }

    /// Restore the open incident that `notice` reported before the monitor process stopped.
    ///
    /// The monitor did not probe between the stop and `started_at`. Each restored WAN and fault
    /// therefore waits `recover_secs` of measured minutes after `started_at` before it recovers.
    pub fn resume(mut self, notice: &IncidentNotice) -> Self {
        let resumed_at = self.started_at;
        let wans = notice
            .affected_wans
            .iter()
            .map(|detail| {
                (
                    detail.wan.clone(),
                    ActiveWanState {
                        reasons: detail.reasons.iter().cloned().collect(),
                        affected_since: detail.affected_since,
                        last_bad: resumed_at,
                        last_unmeasured: Some(resumed_at),
                        recovered_at: detail.recovered_at,
                    },
                )
            })
            .collect();
        let faults = notice
            .gateway_faults
            .iter()
            .map(|fault| {
                (
                    fault.clone(),
                    ActiveFaultState {
                        last_bad: resumed_at,
                        recovered_at: None,
                    },
                )
            })
            .collect();
        self.open = Some(OpenIncident {
            wans,
            faults,
            last_unmeasured: Some(resumed_at),
        });
        self
    }

    /// Return `true` while an incident is currently open.
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Evaluate one completed minute against configured thresholds and optional gateway telemetry.
    ///
    /// Each entry in `wan_drops` maps a WAN name to `(drops, packets)` observed during `minute`.
    pub fn evaluate_minute(
        &mut self,
        now: DateTime<Utc>,
        minute: &MinuteStats,
        wan_drops: &BTreeMap<String, (u64, u64)>,
        daemon: Option<&DaemonSnapshot>,
    ) -> Option<IncidentNotice> {
        let boot_grace = Duration::seconds(i64::try_from(self.cfg.boot_grace_secs).unwrap_or(300));
        if now.signed_duration_since(self.started_at) < boot_grace {
            self.window.clear();
            return None;
        }
        if minute.ticks < MIN_FULL_TICKS {
            self.window.clear();
            self.mark_all_unmeasured(now);
            return None;
        }

        if let Some(previous) = self.window.back()
            && minute.minute != previous.minute + Duration::seconds(60)
        {
            // A reboot or missing minute cannot demonstrate recovery.
            self.window.clear();
            self.mark_all_unmeasured(now);
        }

        let external_targets: BTreeMap<TargetKey, TargetStats> = minute
            .targets
            .iter()
            .filter(|(key, _)| !key.internal)
            .map(|(key, stats)| (key.clone(), *stats))
            .collect();

        let known_wans = collect_known_wans(&external_targets, wan_drops, daemon);
        let unmeasured_wans =
            find_unmeasured_wans(&known_wans, &external_targets, self.open.as_ref());

        let max_window = self.cfg.window_mins.max(CONSECUTIVE_LOSS_MINS);
        self.window.push_back(WindowSample {
            minute: minute.minute,
            external_targets,
            dns: minute.dns,
            wan_drops: wan_drops.clone(),
        });
        while self.window.len() > max_window {
            self.window.pop_front();
        }

        if let Some(incident) = &mut self.open
            && !unmeasured_wans.is_empty()
        {
            let mut any_tracked_unmeasured = false;
            for wan in &unmeasured_wans {
                if let Some(state) = incident.wans.get_mut(wan) {
                    state.last_unmeasured = Some(now);
                    any_tracked_unmeasured = true;
                }
            }
            if any_tracked_unmeasured || incident.wans.is_empty() {
                incident.last_unmeasured = Some(now);
            }
        }

        let mut bad_wans = self.evaluate_wans(&known_wans);
        let active_faults = self.evaluate_gateway_and_dns(&known_wans, &mut bad_wans, daemon);

        if self.open.is_none() {
            if bad_wans.is_empty() && active_faults.is_empty() {
                return None;
            }
            let wans = bad_wans
                .into_iter()
                .map(|(wan, reasons)| {
                    (
                        wan,
                        ActiveWanState {
                            reasons: reasons.into_iter().collect(),
                            affected_since: now,
                            last_bad: now,
                            last_unmeasured: None,
                            recovered_at: None,
                        },
                    )
                })
                .collect();
            let faults = active_faults
                .into_iter()
                .map(|fault| {
                    (
                        fault,
                        ActiveFaultState {
                            last_bad: now,
                            recovered_at: None,
                        },
                    )
                })
                .collect();
            let incident = OpenIncident {
                wans,
                faults,
                last_unmeasured: None,
            };
            let notice = build_notice(IncidentNoticeKind::Opened, now, &incident, &known_wans);
            self.open = Some(incident);
            return Some(notice);
        }

        let recover_dur = Duration::seconds(i64::try_from(self.cfg.recover_secs).unwrap_or(900));
        let mut changed = false;

        let Some(incident) = &mut self.open else {
            return None;
        };

        for (wan, reasons) in bad_wans {
            match incident.wans.get_mut(&wan) {
                Some(state) => {
                    state.last_bad = now;
                    state.reasons.extend(reasons);
                    if state.recovered_at.take().is_some() {
                        changed = true;
                    }
                }
                None => {
                    incident.wans.insert(
                        wan,
                        ActiveWanState {
                            reasons: reasons.into_iter().collect(),
                            affected_since: now,
                            last_bad: now,
                            last_unmeasured: None,
                            recovered_at: None,
                        },
                    );
                    changed = true;
                }
            }
        }

        for fault in active_faults {
            match incident.faults.get_mut(&fault) {
                Some(state) => {
                    state.last_bad = now;
                    if state.recovered_at.take().is_some() {
                        changed = true;
                    }
                }
                None => {
                    incident.faults.insert(
                        fault,
                        ActiveFaultState {
                            last_bad: now,
                            recovered_at: None,
                        },
                    );
                    changed = true;
                }
            }
        }

        for state in incident.wans.values_mut() {
            if state.recovered_at.is_none() {
                let latest_hold = state
                    .last_unmeasured
                    .map_or(state.last_bad, |unmeasured| state.last_bad.max(unmeasured));
                if now.signed_duration_since(latest_hold) >= recover_dur {
                    state.recovered_at = Some(now);
                }
            }
        }

        for state in incident.faults.values_mut() {
            if state.recovered_at.is_none() {
                let latest_hold = incident
                    .last_unmeasured
                    .map_or(state.last_bad, |unmeasured| state.last_bad.max(unmeasured));
                if now.signed_duration_since(latest_hold) >= recover_dur {
                    state.recovered_at = Some(now);
                }
            }
        }

        let all_wans_recovered = incident
            .wans
            .values()
            .all(|state| state.recovered_at.is_some());
        let all_faults_recovered = incident
            .faults
            .values()
            .all(|state| state.recovered_at.is_some());
        let unmeasured_cleared = incident
            .last_unmeasured
            .is_none_or(|unmeasured| now.signed_duration_since(unmeasured) >= recover_dur);

        if all_wans_recovered && all_faults_recovered && unmeasured_cleared {
            let notice = build_notice(IncidentNoticeKind::Recovered, now, incident, &known_wans);
            self.open = None;
            return Some(notice);
        }

        if changed {
            return Some(build_notice(
                IncidentNoticeKind::Updated,
                now,
                incident,
                &known_wans,
            ));
        }

        None
    }

    fn mark_all_unmeasured(&mut self, now: DateTime<Utc>) {
        if let Some(incident) = &mut self.open {
            incident.last_unmeasured = Some(now);
            for state in incident.wans.values_mut() {
                state.last_unmeasured = Some(now);
            }
        }
    }

    fn evaluate_wans(&self, known_wans: &BTreeSet<String>) -> BTreeMap<String, Vec<String>> {
        let mut bad: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let window_mins = self.cfg.window_mins;
        let has_full_window = self.window.len() >= window_mins;

        for wan in known_wans {
            let mut reasons = Vec::new();
            let already_affected = self
                .open
                .as_ref()
                .is_some_and(|incident| incident.wans.contains_key(wan));

            if let Some(loss_reason) = self.consecutive_provider_loss(wan) {
                reasons.push(loss_reason);
            }

            if has_full_window {
                let start = self.window.len() - window_mins;
                let slice = self.window.iter().skip(start);

                let mut target_totals: BTreeMap<TargetKey, TargetStats> = BTreeMap::new();
                let mut total_drops: u64 = 0;
                let mut total_packets: u64 = 0;

                for sample in slice {
                    for (key, stats) in &sample.external_targets {
                        if key.wan == *wan {
                            target_totals.entry(key.clone()).or_default().merge(*stats);
                        }
                    }
                    if let Some(&(drops, packets)) = sample.wan_drops.get(wan) {
                        total_drops = total_drops.saturating_add(drops);
                        total_packets = total_packets.saturating_add(packets);
                    }
                }

                let min_window_measured =
                    MIN_FULL_TICKS.saturating_mul(u32::try_from(window_mins).unwrap_or(u32::MAX));
                let slow_us = (self.slow_ms as f64) * 1000.0;

                for (key, stats) in &target_totals {
                    if already_affected
                        && stats.measured >= min_window_measured
                        && stats
                            .loss_percent()
                            .is_some_and(|pct| pct > WINDOW_LOSS_THRESHOLD_PCT)
                    {
                        reasons.push(format!("{} loss", key.label));
                    }
                    if stats.slow > 0 && stats.avg_rtt_us().is_some_and(|avg| avg >= slow_us) {
                        reasons.push(format!("{} latency", key.label));
                    }
                }

                if total_drops >= MIN_INTERFACE_DROPS
                    && (total_drops as f64) * 1000.0
                        > (total_packets.saturating_add(total_drops)) as f64
                {
                    reasons.push("interface drops".to_owned());
                }
            }

            if !reasons.is_empty() {
                bad.insert(wan.clone(), reasons);
            }
        }

        bad
    }

    fn consecutive_provider_loss(&self, wan: &str) -> Option<String> {
        let first = self.window.len().checked_sub(CONSECUTIVE_LOSS_MINS)?;
        let samples = [
            &self.window[first],
            &self.window[first + 1],
            &self.window[first + 2],
        ];

        // Group target labels by (address family, probe kind) so fresh and persistent sockets
        // do not dilute the majority check across external targets for this WAN.
        let mut groups: BTreeMap<(bool, ProbeKind), BTreeSet<String>> = BTreeMap::new();
        for key in samples[2].external_targets.keys() {
            if key.wan == wan {
                groups
                    .entry((key.v6, key.kind))
                    .or_default()
                    .insert(key.label.clone());
            }
        }

        let mut affected_groups = Vec::new();
        for ((v6, kind), labels) in groups {
            let mut affected_labels = Vec::new();
            for label in &labels {
                let key = TargetKey {
                    wan: wan.to_owned(),
                    label: label.clone(),
                    v6,
                    kind,
                    internal: false,
                };
                let losses = samples.map(|sample| {
                    sample
                        .external_targets
                        .get(&key)
                        .filter(|stats| stats.measured >= MIN_FULL_TICKS)
                        .and_then(TargetStats::loss_percent)
                });
                if let [Some(first_loss), Some(second_loss), Some(third_loss)] = losses {
                    let strictly_increasing =
                        first_loss > 0.0 && first_loss < second_loss && second_loss < third_loss;
                    let total_blackout =
                        first_loss == 100.0 && second_loss == 100.0 && third_loss == 100.0;
                    if strictly_increasing || total_blackout {
                        affected_labels.push(label.clone());
                    }
                }
            }
            if affected_labels.len() > labels.len() / 2 {
                affected_groups.push(affected_labels.join(", "));
            }
        }

        if affected_groups.is_empty() {
            return None;
        }
        Some(format!("{} loss", affected_groups.join(", ")))
    }

    fn evaluate_gateway_and_dns(
        &self,
        known_wans: &BTreeSet<String>,
        bad_wans: &mut BTreeMap<String, Vec<String>>,
        daemon: Option<&DaemonSnapshot>,
    ) -> BTreeSet<GatewayFault> {
        let mut faults = BTreeSet::new();

        if let Some(latest) = self.window.back() {
            if latest.dns.udp_drops > 0 {
                faults.insert(GatewayFault::SendReceiveBufferError(
                    "dropped DNS queries".to_owned(),
                ));
            }
            if latest.dns.send_errors > 0 {
                faults.insert(GatewayFault::SendReceiveBufferError(
                    "UDP send failures".to_owned(),
                ));
            }
        }

        let window_mins = self.cfg.window_mins;
        if self.window.len() >= window_mins {
            let start = self.window.len() - window_mins;
            let mut attempts: u64 = 0;
            let mut failures: u64 = 0;
            let mut udp_drops: u64 = 0;
            let mut send_errors: u64 = 0;
            for sample in self.window.iter().skip(start) {
                attempts = attempts.saturating_add(u64::from(sample.dns.attempts));
                failures = failures.saturating_add(u64::from(sample.dns.failures));
                udp_drops = udp_drops.saturating_add(sample.dns.udp_drops);
                send_errors = send_errors.saturating_add(sample.dns.send_errors);
            }
            if udp_drops > 0 {
                faults.insert(GatewayFault::SendReceiveBufferError(
                    "dropped DNS queries".to_owned(),
                ));
            }
            if send_errors > 0 {
                faults.insert(GatewayFault::SendReceiveBufferError(
                    "UDP send failures".to_owned(),
                ));
            }
            if failures > 0 && failures.saturating_mul(100) > attempts {
                if known_wans.len() == 1
                    && let Some(single_wan) = known_wans.iter().next()
                {
                    bad_wans
                        .entry(single_wan.clone())
                        .or_default()
                        .push("DNS resolution failures".to_owned());
                } else {
                    faults.insert(GatewayFault::SendReceiveBufferError(
                        "DNS resolution failures".to_owned(),
                    ));
                }
            }
        }

        if let Some(snapshot) = daemon {
            if snapshot.bgp.as_ref().is_some_and(|bgp| !bgp.announcing) {
                faults.insert(GatewayFault::BgpNotAnnouncing);
            }
            if let Some(card) = &snapshot.card_metrics {
                for alert in &card.active_alerts {
                    if !alert.trim().is_empty() {
                        faults.insert(GatewayFault::CardAlert(alert.clone()));
                    }
                }
            }
        }

        faults
    }
}

fn collect_known_wans(
    external_targets: &BTreeMap<TargetKey, TargetStats>,
    wan_drops: &BTreeMap<String, (u64, u64)>,
    daemon: Option<&DaemonSnapshot>,
) -> BTreeSet<String> {
    let mut wans = BTreeSet::new();
    for key in external_targets.keys() {
        wans.insert(key.wan.clone());
    }
    for wan in wan_drops.keys() {
        wans.insert(wan.clone());
    }
    if let Some(snapshot) = daemon {
        for provider in &snapshot.providers {
            wans.insert(provider.name.clone());
        }
    }
    wans
}

fn find_unmeasured_wans(
    known_wans: &BTreeSet<String>,
    external_targets: &BTreeMap<TargetKey, TargetStats>,
    open: Option<&OpenIncident>,
) -> BTreeSet<String> {
    let mut candidates = known_wans.clone();
    if let Some(incident) = open {
        for wan in incident.wans.keys() {
            candidates.insert(wan.clone());
        }
    }

    let mut unmeasured = BTreeSet::new();
    for wan in candidates {
        let mut saw_target = false;
        let mut wan_unmeasured = false;
        for (key, stats) in external_targets {
            if key.wan == wan {
                saw_target = true;
                if stats.unmeasured > 0 || stats.measured < MIN_FULL_TICKS {
                    wan_unmeasured = true;
                    break;
                }
            }
        }
        if !saw_target || wan_unmeasured {
            unmeasured.insert(wan);
        }
    }
    unmeasured
}

fn build_notice(
    kind: IncidentNoticeKind,
    at: DateTime<Utc>,
    incident: &OpenIncident,
    known_wans: &BTreeSet<String>,
) -> IncidentNotice {
    let affected_wans = incident
        .wans
        .iter()
        .map(|(wan, state)| WanIncidentDetail {
            wan: wan.clone(),
            reasons: state.reasons.iter().cloned().collect(),
            affected_since: state.affected_since,
            recovered_at: state.recovered_at,
        })
        .collect();

    let comparison_wans = known_wans
        .iter()
        .filter(|wan| !incident.wans.contains_key(wan.as_str()))
        .cloned()
        .collect();

    let gateway_faults = incident.faults.keys().cloned().collect();

    IncidentNotice {
        kind,
        at,
        affected_wans,
        comparison_wans,
        gateway_faults,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loss::storage;
    use crate::platform::BgpSnapshot;
    use crate::platform::CardMetricsSnapshot;
    use crate::platform::ForwardingSnapshot;
    use crate::platform::ForwardingState;

    fn test_alerts_config() -> AlertsConfig {
        AlertsConfig {
            boot_grace_secs: 300,
            window_mins: 5,
            recover_secs: 900,
            daily_summary_hour: 20,
            timezone: "America/Los_Angeles".to_owned(),
        }
    }

    fn epoch(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).unwrap_or(DateTime::UNIX_EPOCH)
    }

    fn target_key(wan: &str, label: &str, internal: bool) -> TargetKey {
        TargetKey {
            wan: wan.to_owned(),
            label: label.to_owned(),
            v6: false,
            kind: ProbeKind::Fresh,
            internal,
        }
    }

    fn measured_stats(received: u32, lost: u32) -> TargetStats {
        let measured = received + lost;
        TargetStats {
            sent: measured,
            measured,
            received,
            lost,
            unmeasured: 0,
            slow: 0,
            rtt_sum_us: u64::from(received) * 10_000,
            rtt_max_us: if received > 0 { 10_000 } else { 0 },
            ..TargetStats::default()
        }
    }

    fn unmeasured_stats(count: u32) -> TargetStats {
        TargetStats {
            sent: count,
            measured: 0,
            received: 0,
            lost: 0,
            unmeasured: count,
            slow: 0,
            rtt_sum_us: 0,
            rtt_max_us: 0,
            ..TargetStats::default()
        }
    }

    fn minute_with(minute_epoch: i64, entries: Vec<(TargetKey, TargetStats)>) -> MinuteStats {
        let mut stats = MinuteStats::new(epoch(minute_epoch));
        stats.ticks = 60;
        for (key, target) in entries {
            stats.targets.insert(key, target);
        }
        stats
    }

    fn daemon_with_card_alerts(
        at: DateTime<Utc>,
        alerts: Vec<String>,
        bgp_announcing: Option<bool>,
    ) -> DaemonSnapshot {
        DaemonSnapshot {
            collected_at: at,
            role: "primary".to_owned(),
            dataplane: "ovs".to_owned(),
            forwarding: ForwardingSnapshot {
                ipv4: ForwardingState::Up,
                ipv6: ForwardingState::Up,
            },
            providers: Vec::new(),
            bgp: bgp_announcing.map(|announcing| BgpSnapshot {
                announcing,
                all_established: announcing,
                announcing_ipv4: announcing,
                announcing_ipv6: announcing,
                peers: Vec::new(),
            }),
            ovs: None,
            card_metrics: Some(CardMetricsSnapshot {
                configured: true,
                available: true,
                bridge: "br0".to_owned(),
                interval_millis: 1000,
                collected_at_epoch: at.timestamp(),
                sample_sequence: 1,
                chip_internal_oob_total: 0,
                chip_internal_oob_per_sec: 0,
                hairpin_oob_total: 0,
                dp_flows_total: 0,
                dp_flows_offloaded: 0,
                dp_flows_software: 0,
                sw_packets_per_sec: 0,
                chip_share_percent: 100,
                stuck_drop_flows: 0,
                conntrack_total: 0,
                conntrack_ipv6_destinations: 0,
                learned_table6_entries: 0,
                rev_flow_table_per_sec: 0,
                table0_refreshes_per_min: 0,
                ovs_pid: 100,
                ovs_restarts: 0,
                ovs_uptime_seconds: 1000,
                temperature_millicelsius: Some(45_000),
                active_alerts: alerts,
            }),
            system_info: None,
            failed_units: Vec::new(),
        }
    }

    #[test]
    fn test_single_wan_open_and_recover() {
        let start = epoch(1_700_000_000);
        let mut tracker = IncidentTracker::new(test_alerts_config(), start);
        let drops = BTreeMap::new();

        // Boot grace suppresses alerts before 300 s have elapsed.
        for offset in [60, 120, 180] {
            let min = minute_with(
                start.timestamp() + offset,
                vec![(target_key("sonic", "quad9", false), measured_stats(0, 60))],
            );
            assert_eq!(
                tracker.evaluate_minute(epoch(start.timestamp() + offset), &min, &drops, None),
                None
            );
        }
        assert!(!tracker.is_open());

        // Three consecutive minutes of strictly increasing loss open an incident.
        let mut opened = None;
        for (step, lost) in [(360, 3), (420, 6), (480, 12)] {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![(
                    target_key("sonic", "quad9", false),
                    measured_stats(60 - lost, lost),
                )],
            );
            opened = tracker.evaluate_minute(epoch(t), &min, &drops, None);
        }

        let Some(notice) = opened else {
            panic!("expected Opened notice after 3 consecutive loss minutes");
        };
        assert_eq!(notice.kind, IncidentNoticeKind::Opened);
        assert_eq!(notice.affected_wans.len(), 1);
        assert_eq!(notice.affected_wans[0].wan, "sonic");
        assert!(notice.affected_wans[0].recovered_at.is_none());
        assert!(notice.comparison_wans.is_empty());
        assert!(notice.gateway_faults.is_empty());
        assert!(tracker.is_open());

        // Feed clean minutes until the 5-minute window clears and 900 s elapse.
        let mut recovered = None;
        for step in (540..=2100).step_by(60) {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![(target_key("sonic", "quad9", false), measured_stats(60, 0))],
            );
            if let Some(event) = tracker.evaluate_minute(epoch(t), &min, &drops, None) {
                recovered = Some(event);
                break;
            }
        }

        let Some(rec_notice) = recovered else {
            panic!("expected Recovered notice after 900 s of clean minutes");
        };
        assert_eq!(rec_notice.kind, IncidentNoticeKind::Recovered);
        assert_eq!(rec_notice.affected_wans.len(), 1);
        assert_eq!(rec_notice.affected_wans[0].wan, "sonic");
        assert!(rec_notice.affected_wans[0].recovered_at.is_some());
        assert!(rec_notice.comparison_wans.is_empty());
        assert!(!tracker.is_open());
    }

    #[test]
    fn test_restart_keeps_open_incident_until_recovery() -> anyhow::Result<()> {
        let start = epoch(1_700_000_000);
        let mut tracker = IncidentTracker::new(test_alerts_config(), start);
        let drops = BTreeMap::new();
        let state = tempfile::tempdir()?;

        let mut opened = None;
        for (step, lost) in [(360, 3), (420, 6), (480, 12)] {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![(
                    target_key("sonic", "quad9", false),
                    measured_stats(60 - lost, lost),
                )],
            );
            opened = tracker.evaluate_minute(epoch(t), &min, &drops, None);
        }
        let Some(notice) = opened else {
            panic!("expected Opened notice after 3 consecutive loss minutes");
        };
        storage::store_incident_notice(state.path(), &notice)?;

        // A new monitor process starts and loads the stored notice.
        let restart = epoch(start.timestamp() + 540);
        let Some(stored) = storage::load_open_incident(state.path())? else {
            panic!("expected the stored notice of the open incident");
        };
        let mut resumed = IncidentTracker::new(test_alerts_config(), restart).resume(&stored);
        assert!(resumed.is_open());

        // Clean minutes recover the incident 900 s after the restart and not earlier.
        let mut recovered = None;
        for step in (360..=1500).step_by(60) {
            let t = restart.timestamp() + step;
            let min = minute_with(
                t,
                vec![(target_key("sonic", "quad9", false), measured_stats(60, 0))],
            );
            if let Some(event) = resumed.evaluate_minute(epoch(t), &min, &drops, None) {
                recovered = Some((step, event));
                break;
            }
        }
        let Some((step, rec_notice)) = recovered else {
            panic!("expected Recovered notice after the restart");
        };
        assert_eq!(step, 900);
        assert_eq!(rec_notice.kind, IncidentNoticeKind::Recovered);
        assert_eq!(
            rec_notice.affected_wans[0].affected_since,
            notice.affected_wans[0].affected_since
        );

        storage::store_incident_notice(state.path(), &rec_notice)?;
        assert_eq!(storage::load_open_incident(state.path())?, None);
        Ok(())
    }

    #[test]
    fn test_internal_lan_loss_does_not_open_isp_incident() {
        let start = epoch(1_700_000_000);
        let mut tracker = IncidentTracker::new(test_alerts_config(), start);
        let drops = BTreeMap::new();

        for step in (360..=900).step_by(60) {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![
                    (target_key("internal", "lan", true), measured_stats(0, 60)),
                    (target_key("sonic", "quad9", false), measured_stats(60, 0)),
                ],
            );
            let notice = tracker.evaluate_minute(epoch(t), &min, &drops, None);
            assert_eq!(notice, None);
        }
        assert!(!tracker.is_open());
    }

    #[test]
    fn test_second_wan_joins_open_incident_and_partial_recovery_keeps_open() {
        let start = epoch(1_700_000_000);
        let mut tracker = IncidentTracker::new(test_alerts_config(), start);
        let drops = BTreeMap::new();

        // WAN 1 ("wan-a") fails for 3 consecutive minutes while "wan-b" stays healthy.
        let mut opened = None;
        for (step, lost) in [(360, 3), (420, 6), (480, 12)] {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![
                    (
                        target_key("wan-a", "quad9", false),
                        measured_stats(60 - lost, lost),
                    ),
                    (target_key("wan-b", "quad9", false), measured_stats(60, 0)),
                ],
            );
            opened = tracker.evaluate_minute(epoch(t), &min, &drops, None);
        }

        let Some(open_notice) = opened else {
            panic!("expected Opened notice for wan-a");
        };
        assert_eq!(open_notice.kind, IncidentNoticeKind::Opened);
        assert_eq!(open_notice.affected_wans.len(), 1);
        assert_eq!(open_notice.affected_wans[0].wan, "wan-a");
        assert_eq!(open_notice.comparison_wans, vec!["wan-b".to_owned()]);

        // "wan-a" becomes clean while "wan-b" fails for 3 consecutive minutes and joins.
        let mut updated = None;
        for (step, lost) in [(540, 4), (600, 8), (660, 16)] {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![
                    (target_key("wan-a", "quad9", false), measured_stats(60, 0)),
                    (
                        target_key("wan-b", "quad9", false),
                        measured_stats(60 - lost, lost),
                    ),
                ],
            );
            updated = tracker.evaluate_minute(epoch(t), &min, &drops, None);
        }

        let Some(update_notice) = updated else {
            panic!("expected Updated notice when wan-b joins open incident");
        };
        assert_eq!(update_notice.kind, IncidentNoticeKind::Updated);
        assert_eq!(update_notice.affected_wans.len(), 2);
        assert_eq!(update_notice.affected_wans[0].wan, "wan-a");
        assert_eq!(update_notice.affected_wans[1].wan, "wan-b");
        assert!(update_notice.comparison_wans.is_empty());

        // "wan-a" stays clean past 900 s while "wan-b" continues losing packets.
        for step in (720..=1800).step_by(60) {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![
                    (target_key("wan-a", "quad9", false), measured_stats(60, 0)),
                    (target_key("wan-b", "quad9", false), measured_stats(50, 10)),
                ],
            );
            let notice = tracker.evaluate_minute(epoch(t), &min, &drops, None);
            assert_eq!(notice, None);
            assert!(tracker.is_open());
        }

        // Now "wan-b" becomes clean; incident recovers only after its 5-min window + 900 s clear.
        let mut recovered = None;
        for step in (1860..=3600).step_by(60) {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![
                    (target_key("wan-a", "quad9", false), measured_stats(60, 0)),
                    (target_key("wan-b", "quad9", false), measured_stats(60, 0)),
                ],
            );
            if let Some(event) = tracker.evaluate_minute(epoch(t), &min, &drops, None) {
                recovered = Some(event);
                break;
            }
        }

        let Some(rec_notice) = recovered else {
            panic!("expected Recovered notice once both WANs satisfy recovery interval");
        };
        assert_eq!(rec_notice.kind, IncidentNoticeKind::Recovered);
        assert_eq!(rec_notice.affected_wans.len(), 2);
        assert!(rec_notice.affected_wans[0].recovered_at.is_some());
        assert!(rec_notice.affected_wans[1].recovered_at.is_some());
        assert!(!tracker.is_open());
    }

    #[test]
    fn test_unmeasured_minute_prevents_recovery() {
        let start = epoch(1_700_000_000);
        let mut tracker = IncidentTracker::new(test_alerts_config(), start);
        let drops = BTreeMap::new();

        // Open incident with 3 minutes of 100% loss at +360, +420, +480.
        let mut opened = None;
        for step in [360, 420, 480] {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![(target_key("sonic", "quad9", false), measured_stats(0, 60))],
            );
            opened = tracker.evaluate_minute(epoch(t), &min, &drops, None);
        }
        assert!(opened.is_some());
        assert!(tracker.is_open());

        // Feed clean minutes up to +1560 (5-min window clears at +780, so +1560 is 840 s after +720).
        // Inject an Unmeasured minute at +1560 to reset the recovery timer.
        for step in (540..=1500).step_by(60) {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![(target_key("sonic", "quad9", false), measured_stats(60, 0))],
            );
            assert_eq!(tracker.evaluate_minute(epoch(t), &min, &drops, None), None);
        }
        assert!(tracker.is_open());

        let unmeasured_t = start.timestamp() + 1560;
        let unmeasured_min = minute_with(
            unmeasured_t,
            vec![(target_key("sonic", "quad9", false), unmeasured_stats(60))],
        );
        assert_eq!(
            tracker.evaluate_minute(epoch(unmeasured_t), &unmeasured_min, &drops, None),
            None
        );
        assert!(tracker.is_open());

        // The next 14 clean minutes (840 s) must NOT recover because of the Unmeasured minute.
        for step in (1620..=2400).step_by(60) {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![(target_key("sonic", "quad9", false), measured_stats(60, 0))],
            );
            assert_eq!(
                tracker.evaluate_minute(epoch(t), &min, &drops, None),
                None,
                "incident must not recover at offset {step} before 900 s after Unmeasured minute"
            );
            assert!(tracker.is_open());
        }

        // At +2460 (exactly 900 s after +1560), the incident recovers.
        let recover_t = start.timestamp() + 2460;
        let recover_min = minute_with(
            recover_t,
            vec![(target_key("sonic", "quad9", false), measured_stats(60, 0))],
        );
        let Some(rec_notice) =
            tracker.evaluate_minute(epoch(recover_t), &recover_min, &drops, None)
        else {
            panic!("expected Recovered notice 900 s after Unmeasured minute");
        };
        assert_eq!(rec_notice.kind, IncidentNoticeKind::Recovered);
        assert!(!tracker.is_open());
    }

    #[test]
    fn test_gateway_card_alert_tracked_separately_from_isp() {
        let start = epoch(1_700_000_000);
        let mut tracker = IncidentTracker::new(test_alerts_config(), start);
        let drops = BTreeMap::new();

        let t_open = start.timestamp() + 360;
        let min_open = minute_with(
            t_open,
            vec![
                (target_key("wan-a", "quad9", false), measured_stats(60, 0)),
                (target_key("wan-b", "quad9", false), measured_stats(60, 0)),
            ],
        );
        let snap_alert =
            daemon_with_card_alerts(epoch(t_open), vec!["chip_temp_high".to_owned()], Some(true));

        let Some(open_notice) =
            tracker.evaluate_minute(epoch(t_open), &min_open, &drops, Some(&snap_alert))
        else {
            panic!("expected Opened notice for gateway card alert");
        };
        assert_eq!(open_notice.kind, IncidentNoticeKind::Opened);
        assert!(open_notice.affected_wans.is_empty());
        assert_eq!(
            open_notice.comparison_wans,
            vec!["wan-a".to_owned(), "wan-b".to_owned()]
        );
        assert_eq!(
            open_notice.gateway_faults,
            vec![GatewayFault::CardAlert("chip_temp_high".to_owned())]
        );
        assert!(tracker.is_open());

        // Clear the card alert and feed clean minutes for 900 s until recovery.
        let mut recovered = None;
        for step in (420..=1260).step_by(60) {
            let t = start.timestamp() + step;
            let min = minute_with(
                t,
                vec![
                    (target_key("wan-a", "quad9", false), measured_stats(60, 0)),
                    (target_key("wan-b", "quad9", false), measured_stats(60, 0)),
                ],
            );
            let snap_clear = daemon_with_card_alerts(epoch(t), Vec::new(), Some(true));
            if let Some(event) = tracker.evaluate_minute(epoch(t), &min, &drops, Some(&snap_clear))
            {
                recovered = Some(event);
                break;
            }
        }

        let Some(rec_notice) = recovered else {
            panic!("expected Recovered notice after 900 s with card alert cleared");
        };
        assert_eq!(rec_notice.kind, IncidentNoticeKind::Recovered);
        assert!(rec_notice.affected_wans.is_empty());
        assert_eq!(
            rec_notice.gateway_faults,
            vec![GatewayFault::CardAlert("chip_temp_high".to_owned())]
        );
        assert!(!tracker.is_open());
    }
}
