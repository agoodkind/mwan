//! Hourly traffic journal persistence, raw state compaction, and bounded range scanning.

use crate::core::hooks::ClientIdentitySnapshot;
use crate::core::traffic::FlowDelta;
pub use crate::core::traffic::ScanItem;
pub use crate::core::traffic::StoredBucket;
use crate::core::traffic::Time;
use crate::core::traffic::coverage::Span;
use crate::core::traffic::coverage::UNRECORDED_REJECTION;
use crate::core::traffic::coverage::WanBucket;
use crate::core::traffic::coverage::merge_spans;
use crate::core::traffic::reports::TrafficScanSource;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::DateTime;
use chrono::Duration;
use flate2::Compression;
use flate2::bufread::GzDecoder as MemberDecoder;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::io::BufRead;
use std::io::BufReader;
use std::io::BufWriter;
use std::io::Read;
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;

/// Number of hourly journal files retained on disk (24-hour report window plus active hour).
pub const RETAIN_HOURS: i64 = 25;

/// Nanoseconds in one second.
pub const SECOND_NS: i64 = 1_000_000_000;
const MINUTE_NS: i64 = 60 * SECOND_NS;
const HOUR_NS: i64 = 60 * MINUTE_NS;

const JOURNAL_SUFFIX: &str = ".jsonl.gz";
const MAX_RECORDS: usize = 400_000;
const DISK_MAX_BYTES: u64 = 16 << 20;
const MEMBER_MAX_BYTES: u64 = 16 << 20;
const RAW_FORMAT_VERSION: u8 = 1;

/// Live raw traffic snapshot filename under `runtime_dir`.
pub const LIVE_RAW_FILENAME: &str = "traffic-raw.json";

/// Persistent compressed raw traffic snapshot filename under `state_dir`.
pub const SAVED_RAW_FILENAME: &str = "traffic-raw.json.gz";

/// Hourly journal directory name under `state_dir`.
pub const JOURNAL_DIR_NAME: &str = "traffic-raw.hours";

/// Return the compressed `.gz` companion path for `path`.
pub fn compressed_path(path: &Path) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(".gz");
    PathBuf::from(name)
}

/// Return the hourly journal directory path `<state_dir>/traffic-raw.hours`.
pub fn journal_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(JOURNAL_DIR_NAME)
}

/// Return the live raw snapshot path `<runtime_dir>/traffic-raw.json`.
pub fn live_raw_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(LIVE_RAW_FILENAME)
}

/// Return the persistent compressed raw snapshot path `<state_dir>/traffic-raw.json.gz`.
pub fn raw_archive_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SAVED_RAW_FILENAME)
}

/// Atomically write a file by syncing a temporary file in the same directory and renaming it.
pub fn atomic_write(path: &Path, write: impl FnOnce(&mut fs::File) -> Result<()>) -> Result<()> {
    let dir = path
        .parent()
        .context("atomic write target requires a parent directory")?;
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let mut next = tempfile::NamedTempFile::new_in(dir)?;
    write(next.as_file_mut())?;
    next.as_file().sync_all()?;
    next.persist(path)
        .with_context(|| format!("publish {}", path.display()))?;
    Ok(())
}

impl StoredBucket {
    fn record_count(&self) -> usize {
        self.bucket.flows.len() + self.bucket.coverage.len() + self.bucket.check_coverage.len() + 1
    }

    fn absorb(&mut self, other: Self) -> Result<()> {
        let other_reason = other
            .bucket
            .rejection
            .as_ref()
            .map(|record| record.reason.clone());
        let other_clients = other.bucket.rejection.as_ref().map_or_else(
            || other.bucket.attributed_totals(),
            |record| (record.client_rx_bytes, record.client_tx_bytes),
        );
        self.bucket.rx_bytes = self
            .bucket
            .rx_bytes
            .checked_add(other.bucket.rx_bytes)
            .context("overflow in saved WAN RX bytes")?;
        self.bucket.tx_bytes = self
            .bucket
            .tx_bytes
            .checked_add(other.bucket.tx_bytes)
            .context("overflow in saved WAN TX bytes")?;
        self.bucket.rx_limit = self
            .bucket
            .rx_limit
            .checked_add(other.bucket.rx_limit)
            .context("overflow in saved WAN RX limit")?;
        self.bucket.tx_limit = self
            .bucket
            .tx_limit
            .checked_add(other.bucket.tx_limit)
            .context("overflow in saved WAN TX limit")?;
        self.bucket.coverage.extend(other.bucket.coverage);
        merge_spans(&mut self.bucket.coverage);
        self.bucket
            .check_coverage
            .extend(other.bucket.check_coverage);
        merge_spans(&mut self.bucket.check_coverage);

        if !(self.bucket.complete && other.bucket.complete) {
            // The merged record keeps the first reason and the client totals of both sides,
            // like the interface counters above.
            self.bucket
                .mark_incomplete(other_reason.as_deref().unwrap_or(UNRECORDED_REJECTION));
            if let Some(record) = &mut self.bucket.rejection {
                record.client_rx_bytes = record
                    .client_rx_bytes
                    .checked_add(other_clients.0)
                    .context("overflow in rejected client RX bytes")?;
                record.client_tx_bytes = record
                    .client_tx_bytes
                    .checked_add(other_clients.1)
                    .context("overflow in rejected client TX bytes")?;
            }
        }
        let mut merged: BTreeMap<(IpAddr, IpAddr, u8), (u64, u64)> = BTreeMap::new();
        for flow in self.bucket.flows.drain(..).chain(other.bucket.flows) {
            let entry = merged
                .entry((flow.client_ip, flow.destination_ip, flow.protocol))
                .or_insert((0, 0));
            entry.0 = entry
                .0
                .checked_add(flow.rx_bytes)
                .context("overflow in merged flow RX bytes")?;
            entry.1 = entry
                .1
                .checked_add(flow.tx_bytes)
                .context("overflow in merged flow TX bytes")?;
        }
        self.bucket.flows = merged
            .into_iter()
            .map(
                |((client_ip, destination_ip, protocol), (rx_bytes, tx_bytes))| FlowDelta {
                    client_ip,
                    destination_ip,
                    protocol,
                    rx_bytes,
                    tx_bytes,
                },
            )
            .collect();
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum JournalLine {
    Identity(ClientIdentitySnapshot),
    Bucket(StoredBucket),
    Gap(Time),
}

#[derive(Serialize, Deserialize)]
struct RawSnapshot {
    version: u8,
    last_gap: Option<Time>,
    buckets: VecDeque<StoredBucket>,
    identities: VecDeque<ClientIdentitySnapshot>,
}

fn hour_file_name(at: Time) -> String {
    format!("{}{JOURNAL_SUFFIX}", at.format("%Y%m%dT%H"))
}

fn parse_hour_file_name(name: &str) -> Option<Time> {
    let stem = name.strip_suffix(JOURNAL_SUFFIX)?;
    let parsed =
        chrono::NaiveDateTime::parse_from_str(&format!("{stem}0000"), "%Y%m%dT%H%M%S").ok()?;
    Some(parsed.and_utc())
}

fn same_identity_content(a: &ClientIdentitySnapshot, b: &ClientIdentitySnapshot) -> bool {
    a.prefixes == b.prefixes && a.router == b.router && a.bindings == b.bindings
}

fn write_json_line(out: &mut impl Write, line: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *out, line)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Multi-WAN traffic history store with hourly gzip journal flushing and raw state compaction.
pub struct Store {
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    journal_path: PathBuf,
    max_link_mbps: u64,
    last_gap: Option<Time>,
    buckets: VecDeque<StoredBucket>,
    identities: VecDeque<ClientIdentitySnapshot>,
    journal_written: BTreeMap<String, HashSet<Time>>,
    journal_last_gap: Option<Time>,
}

impl Store {
    /// Open or initialize a traffic store backed by `state_dir` and `runtime_dir`.
    pub fn open(state_dir: &Path, runtime_dir: &Path, max_link_mbps: u64) -> Result<Self> {
        let journal_path = journal_dir(state_dir);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&journal_path)
            .with_context(|| format!("create {}", journal_path.display()))?;
        fs::create_dir_all(runtime_dir)
            .with_context(|| format!("create {}", runtime_dir.display()))?;

        let live = live_raw_path(runtime_dir);
        let archive = raw_archive_path(state_dir);
        let raw = if live.try_exists()? {
            Self::read_raw(&live, false)?
        } else if archive.try_exists()? {
            Self::read_raw(&archive, true)?
        } else {
            RawSnapshot {
                version: RAW_FORMAT_VERSION,
                last_gap: None,
                buckets: VecDeque::new(),
                identities: VecDeque::new(),
            }
        };

        Ok(Self {
            state_dir: state_dir.to_owned(),
            runtime_dir: runtime_dir.to_owned(),
            journal_path,
            max_link_mbps,
            last_gap: raw.last_gap,
            buckets: raw.buckets,
            identities: raw.identities,
            journal_written: BTreeMap::new(),
            journal_last_gap: None,
        })
    }

    fn read_raw(path: &Path, compressed: bool) -> Result<RawSnapshot> {
        let file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
        ensure!(
            file.metadata()?.len() <= DISK_MAX_BYTES,
            "raw traffic history exceeds 16 MiB"
        );
        let input: Box<dyn Read> = if compressed {
            Box::new(MultiGzDecoder::new(file))
        } else {
            Box::new(file)
        };
        let mut reader = BufReader::new(input.take(DISK_MAX_BYTES + 1));
        let raw: RawSnapshot = serde_json::from_reader(&mut reader)
            .with_context(|| format!("decode traffic snapshot {}", path.display()))?;
        ensure!(
            reader.get_ref().limit() > 0,
            "decoded raw traffic history exceeds 16 MiB"
        );
        ensure!(
            raw.version == RAW_FORMAT_VERSION,
            "unsupported raw traffic format version {}",
            raw.version
        );
        Ok(raw)
    }

    /// Return the configured link speed cap used for bucket validation.
    pub fn max_link_mbps(&self) -> u64 {
        self.max_link_mbps
    }

    /// Return the hourly journal directory path.
    pub fn journal_path(&self) -> &Path {
        &self.journal_path
    }

    /// Return the number of un-flushed buckets currently held in memory.
    pub fn pending_bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// Record a collection gap timestamp.
    pub fn record_gap(&mut self, at: Time) {
        self.last_gap = Some(at);
    }

    fn remember_identity(&mut self, identity: &ClientIdentitySnapshot) -> Time {
        if let Some(last) = self.identities.back()
            && same_identity_content(last, identity)
        {
            return last.at;
        }
        self.identities.push_back(identity.clone());
        identity.at
    }

    /// Record one collection interval's per-WAN buckets into the in-memory store.
    pub fn record_interval(
        &mut self,
        start: Time,
        end: Time,
        identity: &ClientIdentitySnapshot,
        wans: BTreeMap<String, WanBucket>,
    ) -> Result<()> {
        let interval_ns = (end - start)
            .num_nanoseconds()
            .context("invalid traffic interval duration")?;
        if interval_ns <= 0 {
            self.record_gap(end);
            return Ok(());
        }
        let identity_at = self.remember_identity(identity);
        for (_, mut bucket) in wans {
            if bucket.coverage.is_empty() {
                bucket.coverage.push(Span { start, end });
            }
            self.buckets.push_back(StoredBucket {
                start,
                interval_ns,
                identity_at,
                bucket,
            });
        }
        self.enforce_memory_budget(end)?;
        Ok(())
    }

    fn total_records(&self) -> usize {
        self.buckets
            .iter()
            .map(StoredBucket::record_count)
            .sum::<usize>()
            + self
                .identities
                .iter()
                .map(|id| id.bindings.len() + 1)
                .sum::<usize>()
    }

    fn enforce_memory_budget(&mut self, now: Time) -> Result<()> {
        if self.total_records() <= MAX_RECORDS {
            return Ok(());
        }
        self.compact(now, MINUTE_NS)?;
        if self.total_records() > MAX_RECORDS {
            self.compact(now, 5 * MINUTE_NS)?;
        }
        if self.total_records() > MAX_RECORDS {
            self.compact(now, HOUR_NS)?;
        }
        while self.total_records() > MAX_RECORDS && self.buckets.len() > 1 {
            let remove = (self.buckets.len() / 4).max(1);
            self.buckets.drain(..remove);
            self.prune_identities();
        }
        Ok(())
    }

    fn compact(&mut self, now: Time, minimum_ns: i64) -> Result<()> {
        let old_len = self.buckets.len();
        let oldest_keep = now - Duration::days(30);
        let mut hours = HashSet::new();
        let mut fives = HashSet::new();
        for bucket in &self.buckets {
            if bucket.interval_ns >= HOUR_NS {
                hours.insert(bucket.start.timestamp().div_euclid(3600));
            }
            if bucket.interval_ns >= 5 * MINUTE_NS {
                fives.insert(bucket.start.timestamp().div_euclid(300));
            }
        }
        let mut indices = HashMap::new();
        let mut dropped = false;
        for remaining in (0..old_len).rev() {
            let mut item = self
                .buckets
                .pop_front()
                .context("missing traffic bucket during compaction")?;
            if item.start + Duration::nanoseconds(item.interval_ns) < oldest_keep {
                dropped = true;
                continue;
            }
            let age = now - item.start;
            let target_interval = if age > Duration::days(7)
                || hours.contains(&item.start.timestamp().div_euclid(3600))
            {
                HOUR_NS
            } else if age > Duration::hours(25)
                || fives.contains(&item.start.timestamp().div_euclid(300))
            {
                5 * MINUTE_NS
            } else {
                MINUTE_NS
            };
            let interval_ns = target_interval.max(minimum_ns).max(item.interval_ns);
            if item.interval_ns < interval_ns {
                let seconds = interval_ns / SECOND_NS;
                item.start = DateTime::from_timestamp(
                    item.start.timestamp().div_euclid(seconds) * seconds,
                    0,
                )
                .context("invalid compacted bucket timestamp")?;
                item.interval_ns = interval_ns;
            }
            let key = (
                item.start,
                item.interval_ns,
                item.identity_at,
                item.bucket.wan.clone(),
                item.bucket.complete,
                item.bucket.attribution_source.clone(),
                // Keep rejected time separate for each reason.
                item.bucket
                    .rejection
                    .as_ref()
                    .map(|record| record.reason.clone()),
            );
            if let Some(&idx) = indices.get(&key) {
                self.buckets[remaining + idx].absorb(item)?;
            } else {
                indices.insert(key, self.buckets.len() - remaining);
                self.buckets.push_back(item);
            }
        }
        if dropped {
            self.prune_identities();
        }
        Ok(())
    }

    fn prune_identities(&mut self) {
        let referenced: HashSet<Time> = self.buckets.iter().map(|b| b.identity_at).collect();
        self.identities
            .retain(|identity| referenced.contains(&identity.at));
    }

    /// Flush completed minutes (or all buffered minutes when `flush_all` is true) into
    /// hourly gzip journal files under `<state_dir>/traffic-raw.hours/`, save live raw state,
    /// and optionally compact/compress raw state to `<state_dir>/traffic-raw.json.gz`.
    pub fn flush_minutes(
        &mut self,
        now: Time,
        flush_all: bool,
        persist_archive: bool,
    ) -> Result<u64> {
        self.compact(now, MINUTE_NS)?;
        let cutoff = if flush_all {
            Time::MAX_UTC
        } else {
            let minute = now.timestamp().div_euclid(60) * 60;
            Time::from_timestamp(minute, 0).context("invalid minute cutoff timestamp")?
        };
        let bytes = self.append_journal(cutoff, now)?;
        self.buckets.retain(|bucket| bucket.start >= cutoff);
        self.prune_identities();

        let live = live_raw_path(&self.runtime_dir);
        self.save_raw(&live)?;
        if persist_archive {
            let archive = raw_archive_path(&self.state_dir);
            atomic_write(&archive, |file| {
                let mut input = fs::File::open(&live)?;
                let mut encoder = GzEncoder::new(BufWriter::new(file), Compression::fast());
                let copied = io::copy(&mut input, &mut encoder)?;
                ensure!(
                    copied == input.metadata()?.len(),
                    "incomplete traffic archive copy"
                );
                encoder.finish()?.flush()?;
                Ok(())
            })?;
        }
        Ok(bytes)
    }

    fn append_journal(&mut self, cutoff: Time, now: Time) -> Result<u64> {
        let identities: HashMap<Time, &ClientIdentitySnapshot> = self
            .identities
            .iter()
            .map(|identity| (identity.at, identity))
            .collect();
        let mut by_file: BTreeMap<String, Vec<&StoredBucket>> = BTreeMap::new();
        for bucket in self.buckets.iter().filter(|bucket| bucket.start < cutoff) {
            by_file
                .entry(hour_file_name(bucket.start))
                .or_default()
                .push(bucket);
        }
        let new_gap = self
            .last_gap
            .filter(|&gap| self.journal_last_gap.is_none_or(|prev| gap > prev));
        if let Some(gap) = new_gap {
            by_file.entry(hour_file_name(gap)).or_default();
        }

        let mut written_bytes = 0u64;
        for (name, buckets) in by_file {
            let seen = self.journal_written.entry(name.clone()).or_default();
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            {
                let mut out = BufWriter::new(&mut encoder);
                for bucket in buckets {
                    if seen.insert(bucket.identity_at) {
                        let identity = identities
                            .get(&bucket.identity_at)
                            .context("missing client identity snapshot for traffic bucket")?;
                        write_json_line(&mut out, &JournalLine::Identity((*identity).clone()))?;
                    }
                    write_json_line(&mut out, &JournalLine::Bucket(bucket.clone()))?;
                }
                if let Some(gap) = new_gap.filter(|&at| hour_file_name(at) == name) {
                    write_json_line(&mut out, &JournalLine::Gap(gap))?;
                }
                out.flush()?;
            }
            let compressed = encoder.finish()?;
            let path = self.journal_path.join(&name);
            let mut file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&path)
                .with_context(|| format!("open {}", path.display()))?;
            file.write_all(&compressed)?;
            file.sync_data()?;
            written_bytes += compressed.len() as u64;
        }

        if let Some(gap) = new_gap {
            self.journal_last_gap = Some(gap);
        }
        while self.journal_written.len() > 2 {
            self.journal_written.pop_first();
        }
        self.prune_journal(now)?;
        Ok(written_bytes)
    }

    fn prune_journal(&self, now: Time) -> Result<()> {
        let oldest = now - Duration::hours(RETAIN_HOURS);
        for entry in fs::read_dir(&self.journal_path)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(hour) = parse_hour_file_name(&name.to_string_lossy())
                && hour + Duration::hours(1) <= oldest
            {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    fn save_raw(&self, path: &Path) -> Result<()> {
        let snapshot = RawSnapshot {
            version: RAW_FORMAT_VERSION,
            last_gap: self.last_gap,
            buckets: self.buckets.clone(),
            identities: self.identities.clone(),
        };
        atomic_write(path, |file| {
            let mut out = BufWriter::new(file);
            serde_json::to_writer(&mut out, &snapshot)?;
            out.flush()?;
            ensure!(
                out.get_ref().metadata()?.len() <= DISK_MAX_BYTES,
                "raw traffic snapshot exceeds 16 MiB"
            );
            Ok(())
        })
    }

    /// Visit all flushed hourly journal entries and in-memory buckets with `start` in `[start, end)`.
    pub fn scan_range(
        &self,
        start: Time,
        end: Time,
        visit: &mut dyn FnMut(ScanItem<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut files = Vec::new();
        if self.journal_path.try_exists()? {
            for entry in fs::read_dir(&self.journal_path)
                .with_context(|| format!("read {}", self.journal_path.display()))?
            {
                let entry = entry?;
                let name = entry.file_name();
                let Some(hour) = parse_hour_file_name(&name.to_string_lossy()) else {
                    continue;
                };
                if hour + Duration::hours(1) <= start || hour >= end {
                    continue;
                }
                let size = entry.metadata()?.len();
                ensure!(
                    size <= DISK_MAX_BYTES,
                    "{} exceeds 16 MiB",
                    entry.path().display()
                );
                files.push((entry.path(), size));
            }
        }
        files.sort();

        for (path, size) in files {
            let file = fs::File::open(&path).with_context(|| format!("read {}", path.display()))?;
            let mut reader = BufReader::new(file.take(size));
            let mut identities: HashMap<Time, ClientIdentitySnapshot> = HashMap::new();
            'members: while !reader.fill_buf()?.is_empty() {
                // Buffer decompressed bytes before JSON parsing; serde_json::from_reader on an
                // unbuffered GzDecoder reads one byte at a time across tens of MiB of JSON.
                let member = BufReader::with_capacity(
                    64 * 1024,
                    MemberDecoder::new(&mut reader).take(MEMBER_MAX_BYTES),
                );
                let mut member = member;
                let mut raw = String::new();
                loop {
                    raw.clear();
                    match member.read_line(&mut raw) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(err) => {
                            eprintln!(
                                "{}: ignoring trailing incomplete traffic journal record: {err}",
                                path.display()
                            );
                            break 'members;
                        }
                    }
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let line: JournalLine = match serde_json::from_str(trimmed) {
                        Ok(parsed) => parsed,
                        Err(err) => {
                            eprintln!(
                                "{}: ignoring trailing incomplete traffic journal record: {err}",
                                path.display()
                            );
                            break 'members;
                        }
                    };
                    match line {
                        JournalLine::Identity(snapshot) => {
                            identities.insert(snapshot.at, snapshot);
                        }
                        JournalLine::Gap(at) => {
                            if at >= start && at < end {
                                visit(ScanItem::Gap(at))?;
                            }
                        }
                        JournalLine::Bucket(bucket) => {
                            if bucket.start >= start && bucket.start < end {
                                let identity = identities.get(&bucket.identity_at);
                                visit(ScanItem::Bucket(&bucket, identity))?;
                            }
                        }
                    }
                }
            }
        }

        if let Some(gap) = self.last_gap
            && self.journal_last_gap.is_none_or(|prev| gap > prev)
            && gap >= start
            && gap < end
        {
            visit(ScanItem::Gap(gap))?;
        }
        let mem_identities: HashMap<Time, &ClientIdentitySnapshot> = self
            .identities
            .iter()
            .map(|identity| (identity.at, identity))
            .collect();
        for bucket in &self.buckets {
            if bucket.start >= start && bucket.start < end {
                let identity = mem_identities.get(&bucket.identity_at).copied();
                visit(ScanItem::Bucket(bucket, identity))?;
            }
        }
        Ok(())
    }
}

impl TrafficScanSource for Store {
    fn max_link_mbps(&self) -> u64 {
        Store::max_link_mbps(self)
    }

    fn scan_range(
        &self,
        start: Time,
        end: Time,
        visit: &mut dyn FnMut(ScanItem<'_>) -> Result<()>,
    ) -> Result<()> {
        Store::scan_range(self, start, end, visit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hooks::ClientBinding;
    use crate::core::traffic::ATTRIBUTION_SOURCE;
    use ipnet::IpNet;
    use std::net::Ipv4Addr;

    fn sample_identity(at: Time) -> Result<ClientIdentitySnapshot> {
        Ok(ClientIdentitySnapshot {
            at,
            prefixes: vec![IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24)?],
            router: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
            bindings: vec![ClientBinding {
                address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                mac: "aa:bb:cc:dd:ee:01".to_owned(),
                hostname: "workstation".to_owned(),
            }],
        })
    }

    #[test]
    fn hourly_journal_flush_and_reload_round_trip() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state_dir = root.path().join("state");
        let runtime_dir = root.path().join("run");

        let base = Time::from_timestamp(1_735_300_800, 0).context("base timestamp")?;
        let identity = sample_identity(base)?;

        let mut store = Store::open(&state_dir, &runtime_dir, 1_000)?;
        let span = Span {
            start: base,
            end: base + Duration::seconds(5),
        };
        let mut wans = BTreeMap::new();
        wans.insert(
            "wan1".to_owned(),
            WanBucket {
                wan: "wan1".to_owned(),
                attribution_source: ATTRIBUTION_SOURCE.to_owned(),
                complete: true,
                rx_bytes: 50_000,
                tx_bytes: 12_000,
                flows: vec![FlowDelta {
                    client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    destination_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    protocol: 6,
                    rx_bytes: 50_000,
                    tx_bytes: 12_000,
                }],
                coverage: vec![span],
                check_coverage: vec![span],
                rx_limit: 50_000,
                tx_limit: 12_000,
                rejection: None,
            },
        );
        store.record_interval(base, base + Duration::seconds(5), &identity, wans)?;
        assert_eq!(store.pending_bucket_count(), 1);

        // Flush completed minutes after advancing past the minute boundary.
        let flush_time = base + Duration::seconds(65);
        let written = store.flush_minutes(flush_time, false, true)?;
        assert!(written > 0);
        assert_eq!(store.pending_bucket_count(), 0);
        assert!(raw_archive_path(&state_dir).try_exists()?);
        assert!(
            journal_dir(&state_dir)
                .join(hour_file_name(base))
                .try_exists()?
        );

        // Reopen from state_dir with a fresh empty runtime_dir and verify journal scan.
        let fresh_runtime = root.path().join("run-reloaded");
        let reloaded = Store::open(&state_dir, &fresh_runtime, 1_000)?;
        let mut seen = Vec::new();
        reloaded.scan_range(base, base + Duration::hours(1), &mut |item| {
            if let ScanItem::Bucket(bucket, id) = item {
                seen.push((
                    bucket.bucket.wan.clone(),
                    bucket.bucket.rx_bytes,
                    bucket.bucket.tx_bytes,
                    id.map(|snap| snap.bindings.len()),
                ));
            }
            Ok(())
        })?;
        assert_eq!(seen, vec![("wan1".to_owned(), 50_000, 12_000, Some(1))]);
        Ok(())
    }

    #[test]
    fn incomplete_buckets_merge_and_preserve_flows_across_flush() -> Result<()> {
        use crate::core::traffic::coverage::CLIENTS_EXCEED_WAN;
        use crate::core::traffic::coverage::RejectionRecord;

        let root = tempfile::tempdir()?;
        let state_dir = root.path().join("state");
        let runtime_dir = root.path().join("run");

        let base = Time::from_timestamp(1_735_300_800, 0).context("base timestamp")?;
        let identity = sample_identity(base)?;
        let mut store = Store::open(&state_dir, &runtime_dir, 1_000)?;

        for offset in [0_i64, 5_i64] {
            let start = base + Duration::seconds(offset);
            let end = start + Duration::seconds(5);
            let span = Span { start, end };
            let mut bucket = WanBucket {
                wan: "wan1".to_owned(),
                attribution_source: ATTRIBUTION_SOURCE.to_owned(),
                complete: true,
                rx_bytes: 100_000,
                tx_bytes: 10_000,
                flows: vec![FlowDelta {
                    client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    destination_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    protocol: 6,
                    rx_bytes: 150_000,
                    tx_bytes: 10_000,
                }],
                coverage: vec![span],
                check_coverage: vec![span],
                rx_limit: 100_000,
                tx_limit: 10_000,
                rejection: None,
            };
            bucket.mark_incomplete(CLIENTS_EXCEED_WAN);
            let mut wans = BTreeMap::new();
            wans.insert("wan1".to_owned(), bucket);
            store.record_interval(start, end, &identity, wans)?;
        }

        store.flush_minutes(base + Duration::seconds(65), false, true)?;
        let reloaded = Store::open(&state_dir, &root.path().join("run-reloaded"), 1_000)?;
        let mut buckets = Vec::new();
        reloaded.scan_range(base, base + Duration::hours(1), &mut |item| {
            if let ScanItem::Bucket(stored, _) = item {
                buckets.push(stored.bucket.clone());
            }
            Ok(())
        })?;
        assert_eq!(buckets.len(), 1);
        let merged = &buckets[0];
        assert!(!merged.complete);
        assert_eq!(merged.rx_bytes, 200_000);
        assert_eq!(merged.tx_bytes, 20_000);
        assert_eq!(merged.flows.len(), 1);
        assert_eq!(merged.attributed_totals(), (300_000, 20_000));
        assert_eq!(
            merged.rejection,
            Some(RejectionRecord {
                reason: CLIENTS_EXCEED_WAN.to_owned(),
                client_rx_bytes: 300_000,
                client_tx_bytes: 20_000,
            })
        );
        Ok(())
    }
}
