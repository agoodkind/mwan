//! Atomic file writes, bounded incident diagnostic storage, and `.zip` bundler.

use crate::core::loss::incident::IncidentNotice;
use crate::core::loss::incident::IncidentNoticeKind;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::DateTime;
use chrono::NaiveDateTime;
use chrono::Utc;
use std::fs;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::io::BufWriter;
use std::io::Read;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;

/// Filename inside `StorageConfig.state_dir` storing the newest notice of an open incident.
const OPEN_INCIDENT_FILENAME: &str = "open-incident.json";

/// Filename inside `StorageConfig.state_dir` storing daily summary schedule and boot history.
const DAILY_STATE_FILENAME: &str = "daily-state.json";

/// Persisted daily summary schedule and recent router boot timestamps.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct DailyScheduleState {
    pub last_daily_date: Option<chrono::NaiveDate>,
    pub next_summary_epoch: i64,
    pub boot_id: String,
    pub restarts: Vec<i64>,
}

impl DailyScheduleState {
    /// Record the current boot ID and retain restarts from the last 48 hours.
    pub fn record_boot(&mut self, boot_id: &str, at: i64) {
        if !boot_id.is_empty() && self.boot_id != boot_id {
            self.boot_id = boot_id.to_owned();
            if self.restarts.last().copied() != Some(at) {
                self.restarts.push(at);
            }
        }
        self.restarts.retain(|&ts| ts > at - 2 * 86_400);
        if self.restarts.len() > 256 {
            let drop_count = self.restarts.len() - 256;
            self.restarts.drain(..drop_count);
        }
    }
}

/// Load persisted daily summary schedule state from `state_dir`.
pub fn load_daily_state(state_dir: &Path) -> Result<DailyScheduleState> {
    let path = state_dir.join(DAILY_STATE_FILENAME);
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .with_context(|| format!("parse daily state {}", path.display())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(DailyScheduleState::default()),
        Err(err) => Err(err).with_context(|| format!("read daily state {}", path.display())),
    }
}

/// Persist daily summary schedule state atomically into `state_dir`.
pub fn store_daily_state(state_dir: &Path, state: &DailyScheduleState) -> Result<()> {
    let path = state_dir.join(DAILY_STATE_FILENAME);
    let bytes = serde_json::to_vec_pretty(state).context("serialize daily state")?;
    atomic_write(&path, &bytes)
}

/// Subdirectory under `StorageConfig.state_dir` holding per-incident diagnostic bundles.
const INCIDENTS_SUBDIR: &str = "loss-incidents";

/// Strict UTC timestamp format for incident directory names (26 ASCII bytes).
const INCIDENT_STAMP_FORMAT: &str = "%Y%m%dT%H%M%S%.9fZ";

/// Maximum retained incident directories before oldest entries are pruned.
const MAX_INCIDENT_EVENTS: usize = 256;

/// Maximum retained bytes across all incident directories before oldest entries are pruned.
const MAX_INCIDENT_BYTES: u64 = 48 * 1024 * 1024;

/// Atomically write `bytes` to `path` via a same-directory temporary file, `fsync`, and rename.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write_with(path, |writer| {
        writer.write_all(bytes)?;
        Ok(())
    })
}

pub(crate) fn atomic_write_with(
    path: &Path,
    write: impl FnOnce(&mut BufWriter<File>) -> Result<()>,
) -> Result<()> {
    let parent = path.parent().context("missing parent directory")?;
    if !parent.as_os_str().is_empty() && !parent.try_exists()? {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("create parent directory {}", parent.display()))?;
    }
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create temp file in {}", parent.display()))?;
    let mut stream = BufWriter::new(temp.reopen()?);
    write(&mut stream)?;
    stream.flush()?;
    drop(stream);
    temp.as_file_mut().sync_all()?;
    temp.persist(path)
        .map_err(|err| err.error)
        .with_context(|| format!("persist {}", path.display()))?;
    Ok(())
}

/// Store the newest notice of an open incident in `state_dir` for the next monitor process.
///
/// A `Recovered` notice deletes the stored notice because the incident is closed.
pub fn store_incident_notice(state_dir: &Path, notice: &IncidentNotice) -> Result<()> {
    let path = state_dir.join(OPEN_INCIDENT_FILENAME);
    if notice.kind == IncidentNoticeKind::Recovered {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).with_context(|| format!("remove {}", path.display())),
        };
    }
    let bytes = serde_json::to_vec_pretty(notice).context("serialize open incident")?;
    atomic_write(&path, &bytes)
}

/// Load the notice of the incident that was open when the previous monitor process stopped.
pub fn load_open_incident(state_dir: &Path) -> Result<Option<IncidentNotice>> {
    let path = state_dir.join(OPEN_INCIDENT_FILENAME);
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .with_context(|| format!("parse open incident {}", path.display())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("read open incident {}", path.display())),
    }
}

/// List strictly timestamp-named incident directories under `incidents_dir` sorted oldest-first.
pub fn list_incidents(incidents_dir: &Path) -> Result<Vec<(DateTime<Utc>, PathBuf)>> {
    let mut out = Vec::new();
    if !incidents_dir.try_exists()? {
        return Ok(out);
    }
    for entry in fs::read_dir(incidents_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.len() != 26
            || !name.ends_with('Z')
            || name.as_bytes()[15] != b'.'
            || !name.as_bytes()[16..25].iter().all(u8::is_ascii_digit)
        {
            continue;
        }
        if let Ok(naive) = NaiveDateTime::parse_from_str(name, INCIDENT_STAMP_FORMAT) {
            out.push((naive.and_utc(), entry.path()));
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// Remove the oldest incident directories exceeding `max_events` or `max_bytes`.
pub fn prune_incidents(incidents_dir: &Path, max_events: usize, max_bytes: u64) -> Result<()> {
    let list = list_incidents(incidents_dir)?;
    let mut total = 0u64;
    for (index, (_, path)) in list.iter().rev().enumerate() {
        for entry in fs::read_dir(path)? {
            let file = entry?;
            if file.file_type()?.is_file() {
                total = total.saturating_add(file.metadata()?.len());
            }
        }
        if total > max_bytes || index >= max_events {
            fs::remove_dir_all(path)
                .with_context(|| format!("remove pruned incident {}", path.display()))?;
        }
    }
    Ok(())
}

/// Persist summary and deep diagnostics for an incident under `state_dir/loss-incidents/<stamp>`
/// and prune older incidents to at most 256 events and 48 MiB.
pub fn save_incident_diagnostics(
    state_dir: &Path,
    at: DateTime<Utc>,
    summary: &str,
    deep: &str,
) -> Result<PathBuf> {
    let incidents_dir = state_dir.join(INCIDENTS_SUBDIR);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&incidents_dir)
        .with_context(|| format!("create {}", incidents_dir.display()))?;

    let temp = tempfile::Builder::new()
        .prefix(".event-")
        .tempdir_in(&incidents_dir)?;
    let staging = temp.path();

    atomic_write(&staging.join("report.txt"), summary.as_bytes())?;
    atomic_write(&staging.join("deep.txt"), deep.as_bytes())?;

    let stamp = at.format(INCIDENT_STAMP_FORMAT).to_string();
    let dest = incidents_dir.join(stamp);
    fs::rename(staging, &dest)
        .with_context(|| format!("publish incident directory {}", dest.display()))?;

    prune_incidents(&incidents_dir, MAX_INCIDENT_EVENTS, MAX_INCIDENT_BYTES)?;
    Ok(dest)
}

/// Bundle files from `incident_dir` into a bounded `.zip` archive at `out_zip`.
pub fn build_diagnostics_zip(
    incident_dir: &Path,
    out_zip: &Path,
    max_bytes: usize,
) -> Result<PathBuf> {
    ensure!(
        incident_dir.is_dir(),
        "incident directory does not exist: {}",
        incident_dir.display()
    );

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(incident_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        files.push((name.to_owned(), entry.path()));
    }
    files.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let incident_name = incident_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("incident");

    atomic_write_with(out_zip, |writer| {
        let mut archive = zip::ZipWriter::new(writer);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);

        let mut manifest = format!("Diagnostics archive for {incident_name}\n");
        let mut remaining = u64::try_from(max_bytes).unwrap_or(u64::MAX);

        for (filename, path) in &files {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .with_context(|| format!("open diagnostic file {}", path.display()))?;
            let size = file.metadata()?.len();
            if size > remaining {
                manifest.push_str(&format!("{filename} skipped: exceeds archive budget\n"));
                continue;
            }
            let compression = if filename.ends_with(".gz") {
                zip::CompressionMethod::Stored
            } else {
                zip::CompressionMethod::Deflated
            };
            archive.start_file(
                format!("{incident_name}/{filename}"),
                options.compression_method(compression),
            )?;
            let copied = io::copy(&mut file.take(size), &mut archive)?;
            ensure!(copied == size, "truncated diagnostic file {filename}");
            remaining -= copied;
            manifest.push_str(&format!("{filename} ({copied} bytes)\n"));
        }

        archive.start_file("manifest.txt", options)?;
        archive.write_all(manifest.as_bytes())?;
        let inner = archive.finish()?;
        inner.flush()?;
        Ok(())
    })?;

    Ok(out_zip.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn utc(secs: i64, nanos: u32) -> DateTime<Utc> {
        let Some(dt) = Utc.timestamp_opt(secs, nanos).single() else {
            panic!("invalid test timestamp");
        };
        dt
    }

    #[test]
    fn atomic_write_replaces_content_and_preserves_on_failure() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("nested").join("state.json");
        atomic_write(&target, b"initial")?;
        assert_eq!(fs::read_to_string(&target)?, "initial");

        let failed = atomic_write_with(&target, |_| anyhow::bail!("simulated disk full"));
        assert!(failed.is_err());
        assert_eq!(fs::read_to_string(&target)?, "initial");

        atomic_write(&target, b"updated")?;
        assert_eq!(fs::read_to_string(&target)?, "updated");
        Ok(())
    }

    #[test]
    fn save_and_prune_incident_diagnostics_respects_count_and_size_limits() -> Result<()> {
        let state = tempfile::tempdir()?;
        let incidents = state.path().join(INCIDENTS_SUBDIR);

        let d1 = save_incident_diagnostics(state.path(), utc(1_700_000_000, 0), "s1", "d1")?;
        let d2 = save_incident_diagnostics(state.path(), utc(1_700_000_060, 0), "s2", "d2")?;
        let d3 = save_incident_diagnostics(state.path(), utc(1_700_000_120, 0), "s3", "d3")?;
        assert!(d1.join("report.txt").is_file());
        assert!(d2.join("deep.txt").is_file());
        assert!(d3.join("report.txt").is_file());

        // Non-timestamp directories must never be pruned.
        let manual = incidents.join("manual");
        fs::create_dir(&manual)?;
        fs::write(manual.join("keep.txt"), "keep")?;

        prune_incidents(&incidents, 2, 1024)?;
        assert!(manual.exists());
        assert!(!d1.exists());
        assert!(d2.exists());
        assert!(d3.exists());
        assert_eq!(list_incidents(&incidents)?.len(), 2);

        // Byte limit smaller than a single incident removes all timestamped incidents.
        prune_incidents(&incidents, 10, 1)?;
        assert!(list_incidents(&incidents)?.is_empty());
        assert!(manual.exists());
        Ok(())
    }

    #[test]
    fn build_diagnostics_zip_bundles_files_and_enforces_budget() -> Result<()> {
        let state = tempfile::tempdir()?;
        let at = utc(1_700_000_300, 123_456_789);
        let incident_dir = save_incident_diagnostics(
            state.path(),
            at,
            "summary report body",
            "deep diagnostic body",
        )?;
        let huge = incident_dir.join("large.log");
        fs::write(&huge, vec![b'x'; 2048])?;

        let out_zip = state.path().join("diagnostics.zip");
        let built = build_diagnostics_zip(&incident_dir, &out_zip, 512)?;
        assert_eq!(built, out_zip);

        let mut zip = zip::ZipArchive::new(File::open(&out_zip)?)?;
        let stamp = at.format(INCIDENT_STAMP_FORMAT).to_string();

        let mut summary = String::new();
        zip.by_name(&format!("{stamp}/report.txt"))?
            .read_to_string(&mut summary)?;
        assert_eq!(summary, "summary report body");

        let mut deep = String::new();
        zip.by_name(&format!("{stamp}/deep.txt"))?
            .read_to_string(&mut deep)?;
        assert_eq!(deep, "deep diagnostic body");

        assert!(zip.by_name(&format!("{stamp}/large.log")).is_err());

        let mut manifest = String::new();
        zip.by_name("manifest.txt")?.read_to_string(&mut manifest)?;
        assert!(manifest.contains("report.txt"));
        assert!(manifest.contains("deep.txt"));
        assert!(manifest.contains("large.log skipped: exceeds archive budget"));
        Ok(())
    }
}
