//! Compact 4-day rotating per-minute probe and counter journal.
//!
//! Each UTC day writes into `loss-minute-{day % 4}.jsonl`, capped at 2 MiB per file.
//! Aggregation streams matching day files line by line to keep report RAM bounded.

use crate::loss::probe::MinuteStats;
use crate::loss::probe::ProbeKind;
use crate::loss::probe::TargetStats;
use crate::loss::storage::atomic_write_with;
use anyhow::Context;
use anyhow::Result;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::io::BufRead;
use std::io::BufReader;
use std::io::Seek;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;

const DAY_SECS: i64 = 86_400;
const ROTATION_DAYS: i64 = 4;
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const COMPLETE_TICKS: u32 = 60;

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
struct CompactPathRow(String, String, bool, bool, [u64; 10]);

#[derive(Debug, Serialize, Deserialize)]
struct MinuteRecord {
    end: i64,
    ticks: u32,
    counters: [u64; 3],
    dns_failures: u32,
    incident_opened: bool,
    incident_duration_mins: i64,
    paths: Vec<CompactPathRow>,
}

fn pack_stats(stats: TargetStats) -> [u64; 10] {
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

fn unpack_stats(packed: [u64; 10]) -> TargetStats {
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

/// Return the rotating minute journal path for a UTC day number.
pub fn minute_path(dir: &Path, utc_day: i64) -> PathBuf {
    dir.join(format!(
        "loss-minute-{}.jsonl",
        utc_day.rem_euclid(ROTATION_DAYS)
    ))
}

/// Append one completed minute record to the rotating journal under `dir`.
///
/// Returns the number of bytes written.
pub fn record_minute(
    dir: &Path,
    minute: &MinuteStats,
    counters: RouterCounters,
    incident_opened: bool,
    incident_duration_mins: i64,
) -> Result<u64> {
    if !dir.try_exists()? {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("create journal directory {}", dir.display()))?;
    }

    let end = minute.minute.timestamp() + 60;
    let paths = minute
        .targets
        .iter()
        .filter(|(key, _)| key.kind == ProbeKind::Fresh)
        .map(|(key, &stats)| {
            CompactPathRow(
                key.wan.clone(),
                key.label.clone(),
                key.v6,
                key.internal,
                pack_stats(stats),
            )
        })
        .collect();

    let rec = MinuteRecord {
        end,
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
    };

    let utc_day = end.div_euclid(DAY_SECS);
    let path = minute_path(dir, utc_day);
    let mut reset = false;
    if path.try_exists()? {
        let mut first = String::new();
        BufReader::new(File::open(&path)?).read_line(&mut first)?;
        if let Ok(existing) = serde_json::from_str::<MinuteRecord>(&first) {
            reset = existing.end.div_euclid(DAY_SECS) != utc_day;
        }
    }

    let line = serde_json::to_string(&rec).context("serialize minute journal record")?;
    if reset {
        atomic_write_with(&path, |out| {
            writeln!(out, "{line}")?;
            Ok(())
        })?;
    } else {
        append_capped(&path, &line, MAX_FILE_BYTES)?;
    }
    Ok(line.len() as u64 + 1)
}

fn append_capped(path: &Path, line: &str, max_bytes: u64) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("open journal {}", path.display()))?;
    writeln!(file, "{line}")?;
    let size = file.metadata()?.len();
    if size > max_bytes {
        let mut tail = BufReader::new(File::open(path)?);
        tail.seek(io::SeekFrom::Start(size - max_bytes * 3 / 4))?;
        let mut discard = Vec::new();
        tail.read_until(b'\n', &mut discard)?;
        atomic_write_with(path, |writer| {
            io::copy(&mut tail, writer)?;
            Ok(())
        })?;
    }
    Ok(())
}

/// Stream minute journal records within `(start, end]` into a `DailyJournalSummary`.
pub fn aggregate(dir: &Path, start: i64, end: i64) -> Result<DailyJournalSummary> {
    let mut summary = DailyJournalSummary::default();
    if end <= start || !dir.try_exists()? {
        return Ok(summary);
    }
    let first_day = start.div_euclid(DAY_SECS);
    let last_day = end.div_euclid(DAY_SECS);
    let mut last_seen = start;

    for day in first_day..=last_day {
        let path = minute_path(dir, day);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("open {}", path.display())),
        };
        let reader = BufReader::new(file);
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let rec: MinuteRecord = match serde_json::from_str(&line) {
                Ok(rec) => rec,
                Err(err) => {
                    eprintln!("invalid minute journal record in {}: {err}", path.display());
                    continue;
                }
            };
            if rec.end <= last_seen || rec.end > end {
                continue;
            }
            last_seen = rec.end;

            summary.minutes = summary.minutes.saturating_add(1);
            if rec.ticks != COMPLETE_TICKS {
                summary.partial = summary.partial.saturating_add(1);
            }
            summary.dns_failures = summary.dns_failures.saturating_add(rec.dns_failures);
            let counters = RouterCounters {
                interface_drops: rec.counters[0],
                dns_udp_drops: rec.counters[1],
                udp_send_errors: rec.counters[2],
            };
            summary.counters.add(counters);
            summary.dns_drops.push((rec.end, counters.dns_udp_drops));
            summary.incidents = summary
                .incidents
                .saturating_add(u32::from(rec.incident_opened));
            summary.longest_incident_minutes = summary
                .longest_incident_minutes
                .max(rec.incident_duration_mins);

            let mut any_loss = false;
            let mut any_affected = rec.dns_failures > 0;
            for CompactPathRow(wan, label, v6, internal, packed) in rec.paths {
                let stats = unpack_stats(packed);
                if !internal {
                    any_loss |= stats.lost > 0;
                    any_affected |= stats.lost > 0 || stats.slow > 0;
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
                        end: rec.end,
                        min_ms: stats.min_rtt_ms(),
                        avg_ms: stats.avg_rtt_us().map(|us| us / 1000.0),
                        max_ms: stats.max_rtt_ms(),
                        had_loss: stats.lost > 0,
                    });
            }
            if any_loss {
                summary.loss_minutes = summary.loss_minutes.saturating_add(1);
            }
            if any_affected {
                summary.affected = summary.affected.saturating_add(1);
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loss::probe::Outcome;
    use crate::loss::probe::TargetKey;
    use chrono::DateTime;
    use std::time::Duration;

    #[test]
    fn record_and_aggregate_preserves_min_avg_max_gaps_and_counters() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = 1_767_000_000_i64;
        let mut m1 = MinuteStats::new(DateTime::from_timestamp(base, 0).context("ts")?);
        m1.ticks = 60;
        let key = TargetKey {
            wan: "sonic".to_owned(),
            label: "Quad9".to_owned(),
            v6: false,
            kind: ProbeKind::Fresh,
            internal: false,
        };
        let slow = Duration::from_millis(200);
        m1.record_probe(
            key.clone(),
            Outcome::Reply {
                rtt: Duration::from_millis(2),
            },
            slow,
        );
        m1.record_probe(
            key.clone(),
            Outcome::Reply {
                rtt: Duration::from_millis(10),
            },
            slow,
        );
        m1.record_probe(key.clone(), Outcome::Lost, slow);
        m1.record_probe(key.clone(), Outcome::NotSent, slow);
        m1.record_probe(key, Outcome::Unmeasured, slow);

        let written = record_minute(
            dir.path(),
            &m1,
            RouterCounters {
                interface_drops: 12,
                dns_udp_drops: 3,
                udp_send_errors: 1,
            },
            true,
            5,
        )?;
        assert!(written > 0);

        let summary = aggregate(dir.path(), base, base + 120)?;
        assert_eq!(summary.minutes, 1);
        assert_eq!(summary.partial, 0);
        assert_eq!(summary.loss_minutes, 1);
        assert_eq!(summary.affected, 1);
        assert_eq!(summary.incidents, 1);
        assert_eq!(summary.longest_incident_minutes, 5);
        assert_eq!(summary.counters.interface_drops, 12);
        assert_eq!(summary.counters.dns_udp_drops, 3);
        assert_eq!(summary.counters.udp_send_errors, 1);

        let path_key = JournalPathKey {
            wan: "sonic".to_owned(),
            label: "Quad9".to_owned(),
            v6: false,
            internal: false,
        };
        let stats = summary.paths.get(&path_key).context("missing path stats")?;
        assert_eq!(stats.measured, 3);
        assert_eq!(stats.lost, 1);
        assert_eq!(stats.not_sent, 1);
        assert_eq!(stats.probe_failed, 1);
        assert_eq!(stats.min_rtt_ms(), Some(2.0));
        assert_eq!(stats.max_rtt_ms(), Some(10.0));
        assert_eq!(summary.series[&path_key].len(), 1);
        assert!(summary.series[&path_key][0].had_loss);
        Ok(())
    }

    #[test]
    fn append_capped_truncates_old_lines_cleanly() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("capped.jsonl");
        for i in 0..20 {
            append_capped(
                &file,
                &format!("{{\"seq\":{i},\"pad\":\"0123456789\"}}"),
                120,
            )?;
        }
        let len = fs::metadata(&file)?.len();
        assert!(len <= 120);
        let content = fs::read_to_string(&file)?;
        for line in content.lines() {
            let _: serde_json::Value = serde_json::from_str(line)?;
        }
        Ok(())
    }
}
