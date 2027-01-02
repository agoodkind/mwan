//! Pure per-minute probe journal record encoding, decoding, and daily summary aggregation.

use crate::core::loss::probe::MinuteStats;
use crate::core::loss::probe::ProbeKind;
use crate::core::loss::probe::TargetStats;
use anyhow::Result;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;

/// Seconds per UTC day.
pub const DAY_SECS: i64 = 86_400;

/// Complete probe ticks per 60-second minute.
pub const COMPLETE_TICKS: u32 = 60;

/// Router-wide drop and failure counters accumulated across a minute or day.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouterCounters {
    pub interface_drops: u64,
    pub dns_udp_drops: u64,
    pub udp_send_errors: u64,
}

impl RouterCounters {
    /// Add another counter snapshot into `self` with saturating arithmetic.
    pub fn add(&mut self, other: Self) {
        self.interface_drops = self.interface_drops.saturating_add(other.interface_drops);
        self.dns_udp_drops = self.dns_udp_drops.saturating_add(other.dns_udp_drops);
        self.udp_send_errors = self.udp_send_errors.saturating_add(other.udp_send_errors);
    }
}

/// Stable key identifying one probe path in the minute journal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JournalPathKey {
    pub wan: String,
    pub label: String,
    pub v6: bool,
    pub internal: bool,
}

impl JournalPathKey {
    /// Format the human-readable path label (for example `Quad9 IPv4` or `Internal ping (LAN) IPv6`).
    pub fn display_label(&self) -> String {
        let family = if self.v6 { "IPv6" } else { "IPv4" };
        if self.internal {
            format!("Internal ping ({}) {family}", self.label)
        } else {
            format!("{} {family}", self.label)
        }
    }
}

/// One per-minute latency and loss point for rendering the ping strip chart.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MinutePingPoint {
    pub end: i64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub had_loss: bool,
}

/// Aggregated daily totals and per-minute strip series read from the minute journal.
#[derive(Debug, Default, Clone)]
pub struct DailyJournalSummary {
    pub minutes: u32,
    pub partial: u32,
    pub affected: u32,
    pub loss_minutes: u32,
    pub incidents: u32,
    pub longest_incident_minutes: i64,
    pub dns_failures: u32,
    pub counters: RouterCounters,
    pub dns_drops: Vec<(i64, u64)>,
    pub paths: BTreeMap<JournalPathKey, TargetStats>,
    pub series: BTreeMap<JournalPathKey, Vec<MinutePingPoint>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CompactPathRow(pub String, pub String, pub bool, pub bool, pub [u64; 10]);

/// One compact JSONL minute record persisted in the rotating daily journal.
#[derive(Debug, Serialize, Deserialize)]
pub struct MinuteRecord {
    pub end: i64,
    pub ticks: u32,
    pub counters: [u64; 3],
    pub dns_failures: u32,
    pub incident_opened: bool,
    pub incident_duration_mins: i64,
    pub paths: Vec<CompactPathRow>,
}

/// Pack `TargetStats` into a compact 10-element integer array.
pub fn pack_stats(stats: TargetStats) -> [u64; 10] {
    [
        u64::from(stats.sent),
        u64::from(stats.measured),
        u64::from(stats.received),
        u64::from(stats.lost),
        u64::from(stats.not_sent),
        u64::from(stats.probe_failed),
        u64::from(stats.slow),
        stats.rtt_sum_us,
        stats.rtt_min_us,
        stats.rtt_max_us,
    ]
}

/// Unpack a 10-element integer array back into `TargetStats`.
pub fn unpack_stats(packed: [u64; 10]) -> TargetStats {
    let not_sent = u32::try_from(packed[4]).unwrap_or(u32::MAX);
    let probe_failed = u32::try_from(packed[5]).unwrap_or(u32::MAX);
    TargetStats {
        sent: u32::try_from(packed[0]).unwrap_or(u32::MAX),
        measured: u32::try_from(packed[1]).unwrap_or(u32::MAX),
        received: u32::try_from(packed[2]).unwrap_or(u32::MAX),
        lost: u32::try_from(packed[3]).unwrap_or(u32::MAX),
        unmeasured: not_sent.saturating_add(probe_failed),
        not_sent,
        probe_failed,
        slow: u32::try_from(packed[6]).unwrap_or(u32::MAX),
        rtt_sum_us: packed[7],
        rtt_min_us: packed[8],
        rtt_max_us: packed[9],
    }
}

/// Build a compact `MinuteRecord` from one completed `MinuteStats` bucket.
pub fn build_minute_record(
    minute: &MinuteStats,
    counters: RouterCounters,
    incident_opened: bool,
    incident_duration_mins: i64,
) -> MinuteRecord {
    let mut merged: BTreeMap<JournalPathKey, TargetStats> = BTreeMap::new();
    for (key, &stats) in &minute.targets {
        if key.kind != ProbeKind::Fresh {
            continue;
        }
        let jkey = JournalPathKey {
            wan: key.wan.clone(),
            label: key.label.clone(),
            v6: key.v6,
            internal: key.internal,
        };
        merged.entry(jkey).or_default().merge(stats);
    }
    let paths = merged
        .into_iter()
        .map(|(key, stats)| {
            CompactPathRow(key.wan, key.label, key.v6, key.internal, pack_stats(stats))
        })
        .collect();
    MinuteRecord {
        end: minute.minute.timestamp() + 60,
        ticks: minute.ticks,
        counters: [
            counters.interface_drops,
            counters.dns_udp_drops,
            counters.udp_send_errors,
        ],
        dns_failures: minute.dns.failures,
        incident_opened,
        incident_duration_mins,
        paths,
    }
}

/// Fold a single `MinuteRecord` into `summary` if `record.end` falls inside `(start, end]`.
pub fn fold_minute_record(
    summary: &mut DailyJournalSummary,
    record: MinuteRecord,
    start: i64,
    end: i64,
) {
    if record.end <= start || record.end > end {
        return;
    }
    summary.minutes = summary.minutes.saturating_add(1);
    if record.ticks < COMPLETE_TICKS {
        summary.partial = summary.partial.saturating_add(1);
    }
    let row_counters = RouterCounters {
        interface_drops: record.counters[0],
        dns_udp_drops: record.counters[1],
        udp_send_errors: record.counters[2],
    };
    summary.counters.add(row_counters);
    if row_counters.dns_udp_drops > 0 {
        summary
            .dns_drops
            .push((record.end, row_counters.dns_udp_drops));
    }
    summary.dns_failures = summary.dns_failures.saturating_add(record.dns_failures);
    if record.incident_opened {
        summary.incidents = summary.incidents.saturating_add(1);
    }
    if record.incident_duration_mins > summary.longest_incident_minutes {
        summary.longest_incident_minutes = record.incident_duration_mins;
    }

    let mut had_external_loss = false;
    for CompactPathRow(wan, label, v6, internal, packed) in record.paths {
        let stats = unpack_stats(packed);
        if !internal && stats.lost > 0 {
            had_external_loss = true;
        }
        let key = JournalPathKey {
            wan,
            label,
            v6,
            internal,
        };
        summary.paths.entry(key.clone()).or_default().merge(stats);
        summary
            .series
            .entry(key)
            .or_default()
            .push(MinutePingPoint {
                end: record.end,
                min_ms: stats.min_rtt_ms(),
                avg_ms: stats.avg_rtt_us().map(|us| us / 1000.0),
                max_ms: stats.max_rtt_ms(),
                had_loss: stats.lost > 0,
            });
    }
    if had_external_loss {
        summary.loss_minutes = summary.loss_minutes.saturating_add(1);
    }
    if had_external_loss || record.dns_failures > 0 || row_counters.interface_drops > 0 {
        summary.affected = summary.affected.saturating_add(1);
    }
}

/// Parse JSONL lines and aggregate every record in `(start, end]` into a `DailyJournalSummary`.
pub fn summarize_jsonl(lines: &str, start: i64, end: i64) -> Result<DailyJournalSummary> {
    let mut summary = DailyJournalSummary::default();
    for line in lines.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(record) = serde_json::from_str::<MinuteRecord>(trimmed) {
            fold_minute_record(&mut summary, record, start, end);
        }
    }
    for points in summary.series.values_mut() {
        points.sort_by_key(|point| point.end);
    }
    summary.dns_drops.sort_by_key(|&(ts, _)| ts);
    Ok(summary)
}
