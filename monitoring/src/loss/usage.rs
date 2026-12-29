//! Atomic per-WAN hourly, daily, and monthly byte usage history.

use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use chrono::DateTime;
use chrono::Datelike;
use chrono::Duration;
use chrono::FixedOffset;
use chrono::NaiveDate;
use chrono::NaiveTime;
use chrono::TimeZone;
use chrono::Timelike;
use chrono::Utc;
use chrono::Weekday;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

/// Maximum number of hourly buckets retained per WAN.
pub const MAX_HOURLY_BUCKETS: usize = 48;

/// Maximum number of daily buckets retained per WAN.
pub const MAX_DAILY_BUCKETS: usize = 62;

/// Maximum number of monthly buckets retained per WAN.
pub const MAX_MONTHLY_BUCKETS: usize = 24;

/// One time bucket of received and transmitted byte totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageBucket {
    pub start: DateTime<Utc>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Rolling usage history and counter baseline for a single WAN provider.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WanUsage {
    pub hours: Vec<UsageBucket>,
    pub days: Vec<UsageBucket>,
    pub months: Vec<UsageBucket>,
    pub interface: String,
    pub boot_id: String,
    pub last_rx_bytes: u64,
    pub last_tx_bytes: u64,
    pub has_baseline: bool,
}

/// Aggregated byte totals for standard reporting periods.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UsageSummary {
    pub last_24h_rx: u64,
    pub last_24h_tx: u64,
    pub last_7d_rx: u64,
    pub last_7d_tx: u64,
    pub last_30d_rx: u64,
    pub last_30d_tx: u64,
    pub month_to_date_rx: u64,
    pub month_to_date_tx: u64,
}

/// Timezone-aware calendar for local day and month rollover across DST transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Calendar {
    Utc,
    UsDst {
        std_offset_secs: i32,
        dst_offset_secs: i32,
    },
    Fixed(FixedOffset),
    System,
}

impl Calendar {
    fn parse(zone: &str) -> Result<Self> {
        let trimmed = zone.trim();
        if trimmed.is_empty() {
            bail!("usage timezone must not be empty");
        }
        match trimmed {
            "UTC" | "UTC0" | "Etc/UTC" | "GMT" | "GMT0" => Ok(Self::Utc),
            "America/Los_Angeles" | "PST8PDT" | "PST8PDT,M3.2.0,M11.1.0" => Ok(Self::UsDst {
                std_offset_secs: -8 * 3600,
                dst_offset_secs: -7 * 3600,
            }),
            "America/Denver" | "MST7MDT" | "MST7MDT,M3.2.0,M11.1.0" => Ok(Self::UsDst {
                std_offset_secs: -7 * 3600,
                dst_offset_secs: -6 * 3600,
            }),
            "America/Chicago" | "CST6CDT" | "CST6CDT,M3.2.0,M11.1.0" => Ok(Self::UsDst {
                std_offset_secs: -6 * 3600,
                dst_offset_secs: -5 * 3600,
            }),
            "America/New_York" | "EST5EDT" | "EST5EDT,M3.2.0,M11.1.0" => Ok(Self::UsDst {
                std_offset_secs: -5 * 3600,
                dst_offset_secs: -4 * 3600,
            }),
            "local" | "system" | "Local" => Ok(Self::System),
            other => {
                if let Some(offset) = parse_fixed_offset(other) {
                    Ok(Self::Fixed(offset))
                } else {
                    Ok(Self::System)
                }
            }
        }
    }

    fn local_date(self, utc: DateTime<Utc>) -> NaiveDate {
        self.local_date_and_hour(utc).0
    }

    fn offset_secs(self, utc: DateTime<Utc>) -> i32 {
        match self {
            Self::Utc => 0,
            Self::Fixed(offset) => offset.local_minus_utc(),
            Self::UsDst {
                std_offset_secs,
                dst_offset_secs,
            } => {
                if is_us_dst(utc, std_offset_secs, dst_offset_secs) {
                    dst_offset_secs
                } else {
                    std_offset_secs
                }
            }
            Self::System => utc.with_timezone(&chrono::Local).offset().local_minus_utc(),
        }
    }

    fn local_datetime(self, utc: DateTime<Utc>) -> DateTime<FixedOffset> {
        let secs = self.offset_secs(utc);
        let offset = FixedOffset::east_opt(secs).unwrap_or_else(|| {
            FixedOffset::east_opt(0).unwrap_or_else(|| unreachable!("UTC offset 0 is valid"))
        });
        utc.with_timezone(&offset)
    }

    fn zone_abbrev(self, utc: DateTime<Utc>) -> &'static str {
        match self {
            Self::Utc => "UTC",
            Self::UsDst {
                std_offset_secs,
                dst_offset_secs,
            } => {
                let dst = is_us_dst(utc, std_offset_secs, dst_offset_secs);
                match std_offset_secs {
                    -28_800 => {
                        if dst {
                            "PDT"
                        } else {
                            "PST"
                        }
                    }
                    -25_200 => {
                        if dst {
                            "MDT"
                        } else {
                            "MST"
                        }
                    }
                    -21_600 => {
                        if dst {
                            "CDT"
                        } else {
                            "CST"
                        }
                    }
                    -18_000 => {
                        if dst {
                            "EDT"
                        } else {
                            "EST"
                        }
                    }
                    _ => "LOCAL",
                }
            }
            Self::Fixed(_) | Self::System => "LOCAL",
        }
    }

    fn calendar_label(self) -> &'static str {
        match self {
            Self::Utc => "UTC",
            Self::UsDst {
                std_offset_secs: -28_800,
                ..
            } => "Pacific",
            Self::UsDst {
                std_offset_secs: -25_200,
                ..
            } => "Mountain",
            Self::UsDst {
                std_offset_secs: -21_600,
                ..
            } => "Central",
            Self::UsDst {
                std_offset_secs: -18_000,
                ..
            } => "Eastern",
            Self::UsDst { .. } | Self::Fixed(_) | Self::System => "local time",
        }
    }

    fn local_date_and_hour(self, utc: DateTime<Utc>) -> (NaiveDate, u8) {
        let dt = self.local_datetime(utc);
        (dt.date_naive(), u8::try_from(dt.hour()).unwrap_or(0))
    }

    fn midnight_utc(self, date: NaiveDate) -> DateTime<Utc> {
        let wall = date.and_time(NaiveTime::MIN).and_utc();
        match self {
            Self::Utc => wall,
            Self::Fixed(offset) => wall - Duration::seconds(i64::from(offset.local_minus_utc())),
            Self::UsDst {
                std_offset_secs,
                dst_offset_secs,
            } => {
                // Probe at standard-time midnight to determine whether DST is active at 00:00 local.
                // US DST transitions happen at 02:00 local time, never at 00:00.
                let std_midnight = wall - Duration::seconds(i64::from(std_offset_secs));
                let offset_secs = if is_us_dst(std_midnight, std_offset_secs, dst_offset_secs) {
                    dst_offset_secs
                } else {
                    std_offset_secs
                };
                wall - Duration::seconds(i64::from(offset_secs))
            }
            Self::System => {
                let estimate = wall
                    .with_timezone(&chrono::Local)
                    .offset()
                    .local_minus_utc();
                let refined = (wall - Duration::seconds(i64::from(estimate)))
                    .with_timezone(&chrono::Local)
                    .offset()
                    .local_minus_utc();
                wall - Duration::seconds(i64::from(refined))
            }
        }
    }
}

fn parse_fixed_offset(spec: &str) -> Option<FixedOffset> {
    let bytes = spec.as_bytes();
    if bytes.len() != 6 || bytes[3] != b':' {
        return None;
    }
    let sign = match bytes[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let hours: i32 = spec[1..3].parse().ok()?;
    let mins: i32 = spec[4..6].parse().ok()?;
    if hours > 23 || mins > 59 {
        return None;
    }
    FixedOffset::east_opt(sign * (hours * 3600 + mins * 60))
}

/// US DST starts on the second Sunday of March at 02:00 standard time
/// and ends on the first Sunday of November at 02:00 daylight time.
fn is_us_dst(utc: DateTime<Utc>, std_offset_secs: i32, dst_offset_secs: i32) -> bool {
    let year = utc.year();
    let Some(march_sun) = nth_weekday_of_month(year, 3, Weekday::Sun, 2) else {
        return false;
    };
    let Some(nov_sun) = nth_weekday_of_month(year, 11, Weekday::Sun, 1) else {
        return false;
    };
    let Some(start_local) = march_sun.and_hms_opt(2, 0, 0) else {
        return false;
    };
    let Some(end_local) = nov_sun.and_hms_opt(2, 0, 0) else {
        return false;
    };
    let start_utc =
        Utc.from_utc_datetime(&start_local) - Duration::seconds(i64::from(std_offset_secs));
    let end_utc = Utc.from_utc_datetime(&end_local) - Duration::seconds(i64::from(dst_offset_secs));
    utc >= start_utc && utc < end_utc
}

fn nth_weekday_of_month(year: i32, month: u32, target: Weekday, nth: u32) -> Option<NaiveDate> {
    let first = NaiveDate::from_ymd_opt(year, month, 1)?;
    let offset = (7 + target.num_days_from_sunday() - first.weekday().num_days_from_sunday()) % 7;
    let day = 1 + offset + (nth.checked_sub(1)?) * 7;
    NaiveDate::from_ymd_opt(year, month, day)
}

/// Return the local `(date, hour)` for `utc` in the configured `timezone`.
pub fn local_date_and_hour(utc: DateTime<Utc>, timezone: &str) -> Result<(NaiveDate, u8)> {
    let calendar = Calendar::parse(timezone)?;
    Ok(calendar.local_date_and_hour(utc))
}

/// Convert `utc` to a `DateTime<FixedOffset>` in the configured `timezone`.
pub fn local_datetime(utc: DateTime<Utc>, timezone: &str) -> Result<DateTime<FixedOffset>> {
    let calendar = Calendar::parse(timezone)?;
    Ok(calendar.local_datetime(utc))
}

/// Return a short zone abbreviation (for example `PST`, `PDT`, or `UTC`) at `utc`.
pub fn local_zone_abbrev(utc: DateTime<Utc>, timezone: &str) -> Result<&'static str> {
    let calendar = Calendar::parse(timezone)?;
    Ok(calendar.zone_abbrev(utc))
}

/// Return a human-readable calendar label (for example `Pacific` or `UTC`).
pub fn calendar_label(timezone: &str) -> Result<&'static str> {
    let calendar = Calendar::parse(timezone)?;
    Ok(calendar.calendar_label())
}

/// Return the next UTC epoch strictly after `now_epoch` where the local hour equals `target_hour`.
pub fn next_summary_epoch(now_epoch: i64, timezone: &str, target_hour: u8) -> Result<i64> {
    let calendar = Calendar::parse(timezone)?;
    let mut next = (now_epoch.div_euclid(3600) + 1) * 3600;
    for _ in 0..48 {
        let dt = DateTime::from_timestamp(next, 0).context("invalid summary timestamp")?;
        if calendar.local_date_and_hour(dt).1 == target_hour {
            return Ok(next);
        }
        next += 3600;
    }
    bail!("could not locate local hour {target_hour} in timezone {timezone}")
}

/// Return the most recent UTC epoch at or before `now_epoch` where the local hour equals `target_hour`.
pub fn last_summary_epoch(now_epoch: i64, timezone: &str, target_hour: u8) -> Result<i64> {
    let mut latest = next_summary_epoch(now_epoch - 26 * 3600, timezone, target_hour)?;
    while let Ok(next) = next_summary_epoch(latest, timezone, target_hour) {
        if next <= now_epoch {
            latest = next;
        } else {
            break;
        }
    }
    Ok(latest)
}

/// Persistent multi-WAN usage store keyed by stable WAN provider name.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UsageStore {
    pub timezone: String,
    pub wans: BTreeMap<String, WanUsage>,
}

impl UsageStore {
    /// Create an empty usage store using `timezone` for day and month boundaries.
    pub fn new(timezone: impl Into<String>) -> Result<Self> {
        let timezone = timezone.into();
        let _ = Calendar::parse(&timezone)?;
        Ok(Self {
            timezone,
            wans: BTreeMap::new(),
        })
    }

    /// Load a usage store from `path`, or return an empty store if `path` does not exist.
    pub fn load(path: &Path, default_timezone: &str) -> Result<Self> {
        if !path.try_exists()? {
            return Self::new(default_timezone);
        }
        let file =
            File::open(path).with_context(|| format!("open usage history {}", path.display()))?;
        let mut store: Self = serde_json::from_reader(BufReader::new(file))
            .with_context(|| format!("parse usage history {}", path.display()))?;
        if store.timezone.trim().is_empty() {
            store.timezone = default_timezone.to_owned();
        }
        let _ = Calendar::parse(&store.timezone)?;
        Ok(store)
    }

    /// Atomically serialize and replace `path` with the current usage state.
    pub fn save(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .with_context(|| format!("create usage directory {}", parent.display()))?;

        let mut staging = tempfile::NamedTempFile::new_in(parent)
            .with_context(|| format!("create staging file in {}", parent.display()))?;
        serde_json::to_writer_pretty(staging.as_file_mut(), self)
            .context("serialize usage history")?;
        staging.as_file().sync_all()?;
        staging
            .persist(path)
            .map_err(|err| err.error)
            .with_context(|| format!("persist usage history {}", path.display()))?;
        fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .with_context(|| format!("sync directory {}", parent.display()))?;
        Ok(())
    }

    /// Record cumulative byte counters for `wan_name` at `at`, returning the added `(rx, tx)` delta.
    ///
    /// Returns `Ok(None)` when establishing a new baseline after startup, interface change, or reboot.
    pub fn record(
        &mut self,
        wan_name: &str,
        interface: &str,
        boot_id: &str,
        at: DateTime<Utc>,
        rx_bytes: u64,
        tx_bytes: u64,
    ) -> Result<Option<(u64, u64)>> {
        let calendar = Calendar::parse(&self.timezone)?;
        let entry = self.wans.entry(wan_name.to_owned()).or_default();

        let same_stream =
            entry.has_baseline && entry.interface == interface && entry.boot_id == boot_id;
        let delta_rx = rx_bytes.saturating_sub(entry.last_rx_bytes);
        let delta_tx = tx_bytes.saturating_sub(entry.last_tx_bytes);

        entry.interface = interface.to_owned();
        entry.boot_id = boot_id.to_owned();
        entry.last_rx_bytes = rx_bytes;
        entry.last_tx_bytes = tx_bytes;
        entry.has_baseline = true;

        if !same_stream {
            return Ok(None);
        }

        let hour_start = at
            .with_minute(0)
            .and_then(|dt| dt.with_second(0))
            .and_then(|dt| dt.with_nanosecond(0))
            .context("failed to align hourly usage bucket")?;
        let local_date = calendar.local_date(at);
        let day_start = calendar.midnight_utc(local_date);
        let first_of_month = local_date
            .with_day(1)
            .context("failed to align monthly usage bucket")?;
        let month_start = calendar.midnight_utc(first_of_month);

        push_bucket(
            &mut entry.hours,
            hour_start,
            delta_rx,
            delta_tx,
            MAX_HOURLY_BUCKETS,
        );
        push_bucket(
            &mut entry.days,
            day_start,
            delta_rx,
            delta_tx,
            MAX_DAILY_BUCKETS,
        );
        push_bucket(
            &mut entry.months,
            month_start,
            delta_rx,
            delta_tx,
            MAX_MONTHLY_BUCKETS,
        );

        Ok(Some((delta_rx, delta_tx)))
    }

    /// Return the stored history for `wan_name`, if present.
    pub fn wan(&self, wan_name: &str) -> Option<&WanUsage> {
        self.wans.get(wan_name)
    }

    /// Compute rolling period totals for `wan_name` as of `now`.
    pub fn summary(&self, wan_name: &str, now: DateTime<Utc>) -> Result<Option<UsageSummary>> {
        let Some(entry) = self.wans.get(wan_name) else {
            return Ok(None);
        };
        let calendar = Calendar::parse(&self.timezone)?;
        let today = calendar.local_date(now);
        let hour_cutoff = now
            .with_minute(0)
            .and_then(|dt| dt.with_second(0))
            .and_then(|dt| dt.with_nanosecond(0))
            .context("failed to align hour cutoff")?
            - Duration::hours(24);
        let day_7_cutoff = calendar.midnight_utc(today - Duration::days(6));
        let day_30_cutoff = calendar.midnight_utc(today - Duration::days(29));
        let month_cutoff = calendar.midnight_utc(
            today
                .with_day(1)
                .context("failed to compute first day of month")?,
        );

        let (last_24h_rx, last_24h_tx) = sum_buckets(&entry.hours, hour_cutoff, now);
        let (last_7d_rx, last_7d_tx) = sum_buckets(&entry.days, day_7_cutoff, now);
        let (last_30d_rx, last_30d_tx) = sum_buckets(&entry.days, day_30_cutoff, now);
        let (month_to_date_rx, month_to_date_tx) = sum_buckets(&entry.days, month_cutoff, now);

        Ok(Some(UsageSummary {
            last_24h_rx,
            last_24h_tx,
            last_7d_rx,
            last_7d_tx,
            last_30d_rx,
            last_30d_tx,
            month_to_date_rx,
            month_to_date_tx,
        }))
    }
}

fn push_bucket(
    buckets: &mut Vec<UsageBucket>,
    start: DateTime<Utc>,
    rx_bytes: u64,
    tx_bytes: u64,
    max_len: usize,
) {
    if let Some(last) = buckets.last_mut()
        && last.start == start
    {
        last.rx_bytes = last.rx_bytes.saturating_add(rx_bytes);
        last.tx_bytes = last.tx_bytes.saturating_add(tx_bytes);
        return;
    }
    buckets.push(UsageBucket {
        start,
        rx_bytes,
        tx_bytes,
    });
    if buckets.len() > max_len {
        buckets.drain(..buckets.len() - max_len);
    }
}

fn sum_buckets(buckets: &[UsageBucket], start: DateTime<Utc>, end: DateTime<Utc>) -> (u64, u64) {
    buckets
        .iter()
        .filter(|bucket| bucket.start >= start && bucket.start <= end)
        .fold((0u64, 0u64), |(rx, tx), bucket| {
            (
                rx.saturating_add(bucket.rx_bytes),
                tx.saturating_add(bucket.tx_bytes),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_save_and_load_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("usage.json");

        let mut store = UsageStore::new("America/Los_Angeles")?;
        let t0: DateTime<Utc> = "2026-06-15T12:00:00Z".parse()?;
        assert_eq!(
            store.record("sonic", "eth0", "boot-1", t0, 1000, 500)?,
            None
        );
        assert_eq!(
            store.record(
                "sonic",
                "eth0",
                "boot-1",
                t0 + Duration::minutes(1),
                3500,
                1500
            )?,
            Some((2500, 1000))
        );
        assert_eq!(store.record("att", "vlan2", "boot-1", t0, 200, 100)?, None);
        assert_eq!(
            store.record(
                "att",
                "vlan2",
                "boot-1",
                t0 + Duration::minutes(1),
                800,
                400
            )?,
            Some((600, 300))
        );

        store.save(&path)?;
        let loaded = UsageStore::load(&path, "UTC")?;
        assert_eq!(loaded, store);
        assert_eq!(loaded.timezone, "America/Los_Angeles");
        assert_eq!(loaded.wan("sonic").map(|w| w.hours[0].rx_bytes), Some(2500));
        assert_eq!(loaded.wan("att").map(|w| w.hours[0].tx_bytes), Some(300));
        Ok(())
    }

    #[test]
    fn day_and_month_rollover_across_dst_boundaries() -> Result<()> {
        let mut store = UsageStore::new("America/Los_Angeles")?;

        // Fall-back DST day: 2026-11-01 in America/Los_Angeles.
        // 2026-11-01T06:59:00Z is 2026-10-31 23:59 PDT (October, day Oct 31).
        // 2026-11-01T07:01:00Z is 2026-11-01 00:01 PDT (November, day Nov 1, midnight 07:00Z).
        // 2026-11-02T07:59:00Z is 2026-11-01 23:59 PST (still Nov 1, 25-hour day!).
        // 2026-11-02T08:01:00Z is 2026-11-02 00:01 PST (Nov 2, midnight 08:00Z).
        let t_base: DateTime<Utc> = "2026-11-01T06:58:00Z".parse()?;
        let t_oct_end: DateTime<Utc> = "2026-11-01T06:59:00Z".parse()?;
        let t_nov1_start: DateTime<Utc> = "2026-11-01T07:01:00Z".parse()?;
        let t_nov1_late: DateTime<Utc> = "2026-11-02T07:59:00Z".parse()?;
        let t_nov2_start: DateTime<Utc> = "2026-11-02T08:01:00Z".parse()?;

        assert_eq!(store.record("wan1", "eth0", "b1", t_base, 0, 0)?, None);
        assert_eq!(
            store.record("wan1", "eth0", "b1", t_oct_end, 100, 10)?,
            Some((100, 10))
        );
        assert_eq!(
            store.record("wan1", "eth0", "b1", t_nov1_start, 300, 30)?,
            Some((200, 20))
        );
        assert_eq!(
            store.record("wan1", "eth0", "b1", t_nov1_late, 600, 60)?,
            Some((300, 30))
        );
        assert_eq!(
            store.record("wan1", "eth0", "b1", t_nov2_start, 1000, 100)?,
            Some((400, 40))
        );

        let wan = store.wan("wan1").context("missing wan1")?;
        // Three distinct local days: Oct 31, Nov 1 (25h), Nov 2.
        assert_eq!(wan.days.len(), 3);
        assert_eq!(
            wan.days[0].start,
            "2026-10-31T07:00:00Z".parse::<DateTime<Utc>>()?
        );
        assert_eq!(wan.days[0].rx_bytes, 100);
        assert_eq!(
            wan.days[1].start,
            "2026-11-01T07:00:00Z".parse::<DateTime<Utc>>()?
        );
        assert_eq!(wan.days[1].rx_bytes, 500); // 200 + 300 across the 25-hour fall-back day
        assert_eq!(
            wan.days[2].start,
            "2026-11-02T08:00:00Z".parse::<DateTime<Utc>>()?
        );
        assert_eq!(wan.days[2].rx_bytes, 400);

        // Two distinct local months: October and November.
        assert_eq!(wan.months.len(), 2);
        assert_eq!(
            wan.months[0].start,
            "2026-10-01T07:00:00Z".parse::<DateTime<Utc>>()?
        );
        assert_eq!(wan.months[0].rx_bytes, 100);
        assert_eq!(
            wan.months[1].start,
            "2026-11-01T07:00:00Z".parse::<DateTime<Utc>>()?
        );
        assert_eq!(wan.months[1].rx_bytes, 900);

        // Spring-forward DST day: 2026-03-08 (23-hour day in America/Los_Angeles).
        let mut spring = UsageStore::new("America/Los_Angeles")?;
        let s0: DateTime<Utc> = "2026-03-08T08:00:00Z".parse()?; // 00:00 PST
        let s1: DateTime<Utc> = "2026-03-09T06:59:00Z".parse()?; // 23:59 PDT (same day!)
        let s2: DateTime<Utc> = "2026-03-09T07:01:00Z".parse()?; // 00:01 PDT (next day)
        spring.record("wan1", "eth0", "b2", s0, 0, 0)?;
        spring.record("wan1", "eth0", "b2", s1, 500, 0)?;
        spring.record("wan1", "eth0", "b2", s2, 750, 0)?;
        let sw = spring.wan("wan1").context("missing spring wan1")?;
        assert_eq!(sw.days.len(), 2);
        assert_eq!(
            sw.days[0].start,
            "2026-03-08T08:00:00Z".parse::<DateTime<Utc>>()?
        );
        assert_eq!(sw.days[0].rx_bytes, 500);
        assert_eq!(
            sw.days[1].start,
            "2026-03-09T07:00:00Z".parse::<DateTime<Utc>>()?
        );
        assert_eq!(sw.days[1].rx_bytes, 250);
        Ok(())
    }

    #[test]
    fn bucket_retention_limits_enforced() -> Result<()> {
        let mut store = UsageStore::new("UTC")?;
        let mut at: DateTime<Utc> = "2025-01-01T00:00:00Z".parse()?;
        store.record("wan1", "eth0", "b1", at, 0, 0)?;
        let mut rx = 0u64;
        for _ in 0..80 {
            at += Duration::days(1);
            rx += 100;
            store.record("wan1", "eth0", "b1", at, rx, 0)?;
        }
        let wan = store.wan("wan1").context("missing wan1")?;
        assert_eq!(wan.hours.len(), MAX_HOURLY_BUCKETS);
        assert_eq!(wan.days.len(), MAX_DAILY_BUCKETS);
        assert!(wan.months.len() <= MAX_MONTHLY_BUCKETS);
        Ok(())
    }
}
