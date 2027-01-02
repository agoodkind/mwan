//! Traffic collector restart checkpointing and pidfd-supervised worker restart.

use super::traffic_history as history;
use crate::core::traffic::Time;
use crate::core::traffic::accounting::CounterSnapshot;
use crate::core::traffic::accounting::PendingSample;
use crate::core::traffic::accounting::Unmatched;
use crate::core::traffic::accounting::WanUplink;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fs;
use std::io::BufReader;
use std::io::BufWriter;
use std::io::ErrorKind;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

/// Maximum checkpoint file size accepted when loading restart state.
const MAX_CHECKPOINT_BYTES: u64 = 16 << 20;

/// Checkpoint filename persisted atomically inside `runtime_dir`.
pub const CHECKPOINT_FILENAME: &str = "traffic-unmatched.json";

/// Lock filename guarding single-writer checkpoint access inside `runtime_dir`.
pub const CHECKPOINT_LOCK_FILENAME: &str = "traffic-unmatched.lock";

/// Progress subdirectory name inside `runtime_dir`.
pub const PROGRESS_DIR_NAME: &str = "progress";

/// Worker liveness and progress record written to `<runtime_dir>/progress/{probe,traffic}.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerStatus {
    pub pid: u32,
    pub revision: String,
    pub iterations: u64,
    pub errors: u64,
}

/// Return `<runtime_dir>/progress/<name>.json`.
pub fn progress_path(runtime_dir: &Path, name: &str) -> PathBuf {
    runtime_dir
        .join(PROGRESS_DIR_NAME)
        .join(format!("{name}.json"))
}

/// Atomically publish `status` to `<runtime_dir>/progress/<name>.json`.
pub fn write_worker_status(runtime_dir: &Path, name: &str, status: &WorkerStatus) -> Result<()> {
    let path = progress_path(runtime_dir, name);
    history::atomic_write(&path, |file| {
        let mut out = BufWriter::new(file);
        serde_json::to_writer(&mut out, status)?;
        out.flush()?;
        Ok(())
    })
}

/// Read `<runtime_dir>/progress/<name>.json`, returning `Ok(None)` when absent.
pub fn read_worker_status(runtime_dir: &Path, name: &str) -> Result<Option<WorkerStatus>> {
    let path = progress_path(runtime_dir, name);
    let file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let status: WorkerStatus = serde_json::from_reader(BufReader::new(file))
        .with_context(|| format!("decode worker status {}", path.display()))?;
    Ok(Some(status))
}

#[cfg(target_os = "linux")]
fn read_verified_worker(runtime_dir: &Path, name: &str) -> Result<Option<WorkerStatus>> {
    let Some(status) = read_worker_status(runtime_dir, name)? else {
        return Ok(None);
    };
    ensure!(
        status.pid > 1 && status.revision == env!("MONITORING_REVISION"),
        "unexpected {name} worker pid={} revision={}",
        status.pid,
        status.revision
    );
    Ok(Some(status))
}

/// Return the current monotonic clock value in whole seconds.
pub fn monotonic_secs() -> Result<u64> {
    let ts = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
        .context("read CLOCK_MONOTONIC")?;
    u64::try_from(ts.tv_sec()).context("negative CLOCK_MONOTONIC seconds")
}

/// Per-WAN state persisted across a collector restart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanCheckpoint {
    pub ifindex: u32,
    pub uplink: WanUplink,
    pub unmatched: Unmatched,
}

/// Full restart checkpoint serialized to `<runtime_dir>/traffic-unmatched.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointState {
    pub boot_id: String,
    pub monotonic_secs: u64,
    pub saved_at: Time,
    pub wans: BTreeMap<String, WanCheckpoint>,
    #[serde(default)]
    pub connections: Vec<CounterSnapshot>,
    #[serde(default)]
    pub pending_samples: Vec<PendingSample>,
}

/// Validated restart checkpoint returned when `boot_id` and `offload_delay_secs` checks pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredCheckpoint {
    pub saved_at: Time,
    pub elapsed_secs: u64,
    pub expired: bool,
    pub wans: BTreeMap<String, WanCheckpoint>,
    pub connections: Vec<CounterSnapshot>,
    pub pending_samples: Vec<PendingSample>,
}

/// Atomic checkpoint manager for `<runtime_dir>/traffic-unmatched.json`.
pub struct Checkpoint {
    path: PathBuf,
    boot_id: String,
    offload_delay_secs: u64,
    _lock: fs::File,
}

impl Checkpoint {
    /// Open the traffic checkpoint in `runtime_dir` using the host kernel `boot_id`.
    pub fn open(runtime_dir: &Path, offload_delay_secs: u64) -> Result<Self> {
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .context("read /proc/sys/kernel/random/boot_id")?
            .trim()
            .to_owned();
        Self::open_with_boot_id(runtime_dir, boot_id, offload_delay_secs)
    }

    /// Open the traffic checkpoint in `runtime_dir` with an explicit `boot_id`.
    pub fn open_with_boot_id(
        runtime_dir: &Path,
        boot_id: String,
        offload_delay_secs: u64,
    ) -> Result<Self> {
        fs::create_dir_all(runtime_dir)
            .with_context(|| format!("create {}", runtime_dir.display()))?;
        let lock = fs::File::create(runtime_dir.join(CHECKPOINT_LOCK_FILENAME))
            .context("create traffic checkpoint lock")?;
        lock.try_lock().context("lock traffic accounting history")?;
        Ok(Self {
            path: runtime_dir.join(CHECKPOINT_FILENAME),
            boot_id,
            offload_delay_secs,
            _lock: lock,
        })
    }

    /// Return the boot identifier bound to this checkpoint handle.
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// Remove the checkpoint file if present.
    pub fn clear(&self) -> Result<()> {
        match fs::remove_file(&self.path) {
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            result => Ok(result?),
        }
    }

    /// Atomically save per-WAN unmatched windows, active connection counters, and
    /// unsettled pending samples.
    pub fn save(
        &self,
        monotonic_now_secs: u64,
        saved_at: Time,
        wans: BTreeMap<String, WanCheckpoint>,
        connections: Vec<CounterSnapshot>,
        pending_samples: Vec<PendingSample>,
    ) -> Result<()> {
        let state = CheckpointState {
            boot_id: self.boot_id.clone(),
            monotonic_secs: monotonic_now_secs,
            saved_at,
            wans,
            connections,
            pending_samples,
        };
        history::atomic_write(&self.path, |file| {
            let mut out = BufWriter::new(file);
            serde_json::to_writer(&mut out, &state)?;
            out.flush()?;
            Ok(())
        })
    }

    /// Load and validate a saved checkpoint against `boot_id`, `offload_delay_secs`, and
    /// current per-WAN interface indices.
    ///
    /// Expired checkpoints or mismatched `boot_id` files are discarded cleanly and return
    /// `Ok(None)`.
    pub fn load(
        &self,
        current_monotonic_secs: u64,
        current_ifindices: &HashMap<String, u32>,
    ) -> Result<Option<RestoredCheckpoint>> {
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        if file.metadata()?.len() > MAX_CHECKPOINT_BYTES {
            self.clear()?;
            return Ok(None);
        }
        let saved: CheckpointState = match serde_json::from_reader(BufReader::new(file)) {
            Ok(saved) => saved,
            Err(_) => {
                self.clear()?;
                return Ok(None);
            }
        };
        if saved.boot_id != self.boot_id {
            self.clear()?;
            return Ok(None);
        }
        let Some(elapsed_secs) = current_monotonic_secs.checked_sub(saved.monotonic_secs) else {
            self.clear()?;
            return Ok(None);
        };
        let wans: BTreeMap<String, WanCheckpoint> = saved
            .wans
            .into_iter()
            .filter(|(wan_name, entry)| current_ifindices.get(wan_name) == Some(&entry.ifindex))
            .collect();
        if elapsed_secs > self.offload_delay_secs {
            self.clear()?;
            if saved.pending_samples.is_empty() {
                return Ok(None);
            }
            return Ok(Some(RestoredCheckpoint {
                saved_at: saved.saved_at,
                elapsed_secs,
                expired: true,
                wans,
                connections: Vec::new(),
                pending_samples: saved.pending_samples,
            }));
        }
        Ok(Some(RestoredCheckpoint {
            saved_at: saved.saved_at,
            elapsed_secs,
            expired: false,
            wans,
            connections: saved.connections,
            pending_samples: saved.pending_samples,
        }))
    }
}

/// Pin the running traffic collector via `pidfd_open`, verify its `/proc` identity,
/// send `SIGTERM` via `pidfd_send_signal`, and wait up to 20 seconds for a new collector
/// PID to publish a clean sample while verifying the `probe` worker stays active.
#[cfg(target_os = "linux")]
pub fn restart_collector(runtime_dir: &Path) -> Result<()> {
    use rustix::process::Pid;
    use rustix::process::PidfdFlags;
    use rustix::process::Signal;
    use rustix::process::pidfd_open;
    use rustix::process::pidfd_send_signal;
    use std::os::unix::fs::MetadataExt;
    use std::time::Duration as Wait;
    use std::time::Instant;

    fs::create_dir_all(runtime_dir).with_context(|| format!("create {}", runtime_dir.display()))?;
    let lock = fs::File::create(runtime_dir.join("traffic-restart.lock"))
        .context("create traffic restart lock")?;
    lock.try_lock().context("lock traffic collector restart")?;

    let monitor = read_verified_worker(runtime_dir, "probe")?.context("missing ping monitor")?;
    let old = read_verified_worker(runtime_dir, "traffic")?.context("missing traffic collector")?;
    let pid = Pid::from_raw(old.pid.try_into()?).context("invalid traffic collector PID")?;

    // Pin the process before inspecting /proc so PID reuse cannot redirect SIGTERM.
    let fd = pidfd_open(pid, PidfdFlags::empty()).context("pin traffic collector pidfd")?;
    let proc_dir = PathBuf::from(format!("/proc/{}", old.pid));
    let image = fs::metadata(proc_dir.join("exe")).context("stat traffic collector exe")?;
    let installed = fs::metadata("/proc/self/exe").context("stat current executable")?;
    let cmdline = fs::read(proc_dir.join("cmdline")).context("read traffic collector cmdline")?;
    let status =
        fs::read_to_string(proc_dir.join("status")).context("read traffic collector status")?;
    let parent = status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .context("missing traffic collector parent PID")?
        .trim()
        .parse::<u32>()?;
    let args: Vec<&[u8]> = cmdline
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .collect();
    let is_traffic_watch = args
        .windows(2)
        .any(|window| window == [b"traffic".as_slice(), b"watch".as_slice()]);
    ensure!(
        parent == monitor.pid
            && (image.dev(), image.ino()) == (installed.dev(), installed.ino())
            && is_traffic_watch,
        "unexpected traffic collector process"
    );

    pidfd_send_signal(&fd, Signal::TERM).context("send SIGTERM to traffic collector")?;

    let deadline = Instant::now() + Wait::from_secs(20);
    while Instant::now() < deadline {
        ensure!(
            read_verified_worker(runtime_dir, "probe")?.is_some_and(|p| p.pid == monitor.pid),
            "ping monitor changed during traffic collector restart"
        );
        if let Some(new) = read_verified_worker(runtime_dir, "traffic")?
            && new.pid != old.pid
            && new.iterations > 0
        {
            ensure!(new.errors == 0, "new traffic collector reported an error");
            return Ok(());
        }
        std::thread::sleep(Wait::from_millis(100));
    }
    anyhow::bail!("traffic collector did not publish a sample within 20 seconds")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hooks::ClientIdentitySnapshot;
    use crate::core::traffic::FlowDelta;
    use crate::core::traffic::accounting::FlowKey;
    use crate::core::traffic::accounting::PendingWanSample;
    use std::collections::VecDeque;
    use std::net::IpAddr;
    use std::net::Ipv4Addr;

    fn sample_counter(id: u32) -> CounterSnapshot {
        CounterSnapshot {
            key: FlowKey {
                id,
                zones: [0, 0, 0],
                protocol: 6,
                source: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                destination: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                ports: [50_000, 443],
                icmp: (0, 0, 0),
            },
            reply: [
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            ],
            mark: 0,
            bytes: [10_000, 50_000],
            packets: [10, 50],
            baseline: false,
        }
    }

    fn sample_wans(at: Time) -> BTreeMap<String, WanCheckpoint> {
        let mut entries = VecDeque::new();
        entries.push_back((at, [1_200, 400]));
        let mut wans = BTreeMap::new();
        wans.insert(
            "wan1".to_owned(),
            WanCheckpoint {
                ifindex: 2,
                uplink: WanUplink {
                    iface: "eth0".to_owned(),
                    rx_bytes: 500_000,
                    tx_bytes: 100_000,
                },
                unmatched: Unmatched { entries },
            },
        );
        wans
    }

    fn sample_pending(at: Time) -> PendingSample {
        let mut wans = BTreeMap::new();
        wans.insert(
            "wan1".to_owned(),
            PendingWanSample {
                wan: "wan1".to_owned(),
                wan_rx: 50_000,
                wan_tx: 10_000,
                wan_remaining: [50_000, 10_000],
                flows: vec![FlowDelta {
                    client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    destination_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    protocol: 6,
                    rx_bytes: 50_000,
                    tx_bytes: 10_000,
                }],
                hard_rejection: None,
                uplink_invalid: false,
            },
        );
        PendingSample {
            start: at - chrono::Duration::seconds(5),
            end: at,
            identity: ClientIdentitySnapshot {
                at,
                prefixes: Vec::new(),
                router: Vec::new(),
                bindings: Vec::new(),
            },
            wans,
        }
    }

    #[test]
    fn checkpoint_round_trip_within_offload_delay_restores_unmatched_and_counters() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let saved_at = Time::from_timestamp(1_735_300_800, 0).context("saved timestamp")?;
        let checkpoint = Checkpoint::open_with_boot_id(dir.path(), "boot-a".to_owned(), 30)?;
        let wans = sample_wans(saved_at);
        let counters = vec![sample_counter(42)];
        let pending = vec![sample_pending(saved_at)];

        checkpoint.save(
            1_000,
            saved_at,
            wans.clone(),
            counters.clone(),
            pending.clone(),
        )?;

        let mut ifindices = HashMap::new();
        ifindices.insert("wan1".to_owned(), 2);

        let restored = checkpoint
            .load(1_025, &ifindices)?
            .context("expected valid checkpoint within 30s")?;
        assert_eq!(restored.elapsed_secs, 25);
        assert!(!restored.expired);
        assert_eq!(restored.saved_at, saved_at);
        assert_eq!(restored.wans, wans);
        assert_eq!(restored.connections, counters);
        assert_eq!(restored.pending_samples, pending);
        Ok(())
    }

    #[test]
    fn checkpoint_discards_expired_and_boot_id_mismatched_state() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let saved_at = Time::from_timestamp(1_735_300_800, 0).context("saved timestamp")?;
        let mut ifindices = HashMap::new();
        ifindices.insert("wan1".to_owned(), 2);

        // Expired (> 30s).
        {
            let checkpoint = Checkpoint::open_with_boot_id(dir.path(), "boot-a".to_owned(), 30)?;
            checkpoint.save(
                1_000,
                saved_at,
                sample_wans(saved_at),
                vec![sample_counter(1)],
                Vec::new(),
            )?;
            assert!(checkpoint.load(1_031, &ifindices)?.is_none());
            assert!(!dir.path().join(CHECKPOINT_FILENAME).exists());
        }

        // Mismatched boot_id.
        {
            let writer = Checkpoint::open_with_boot_id(dir.path(), "boot-a".to_owned(), 30)?;
            writer.save(
                1_000,
                saved_at,
                sample_wans(saved_at),
                vec![sample_counter(2)],
                vec![sample_pending(saved_at)],
            )?;
        }
        {
            let reader = Checkpoint::open_with_boot_id(dir.path(), "boot-b".to_owned(), 30)?;
            assert!(reader.load(1_005, &ifindices)?.is_none());
            assert!(!dir.path().join(CHECKPOINT_FILENAME).exists());
        }
        Ok(())
    }

    #[test]
    fn expired_same_boot_checkpoint_returns_pending_samples_for_sealing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let saved_at = Time::from_timestamp(1_735_300_800, 0).context("saved timestamp")?;
        let checkpoint = Checkpoint::open_with_boot_id(dir.path(), "boot-a".to_owned(), 30)?;
        let wans = sample_wans(saved_at);
        let pending = vec![sample_pending(saved_at)];

        checkpoint.save(
            1_000,
            saved_at,
            wans.clone(),
            vec![sample_counter(7)],
            pending.clone(),
        )?;

        let mut ifindices = HashMap::new();
        ifindices.insert("wan1".to_owned(), 2);

        let restored = checkpoint
            .load(1_120, &ifindices)?
            .context("expected expired same-boot pending samples")?;
        assert!(restored.expired);
        assert_eq!(restored.elapsed_secs, 120);
        assert!(restored.connections.is_empty());
        assert_eq!(restored.wans, wans);
        assert_eq!(restored.pending_samples, pending);
        assert!(!dir.path().join(CHECKPOINT_FILENAME).exists());
        Ok(())
    }

    #[test]
    fn worker_status_round_trips_atomically() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let status = WorkerStatus {
            pid: 1234,
            revision: "rev-1".to_owned(),
            iterations: 5,
            errors: 0,
        };
        write_worker_status(dir.path(), "traffic", &status)?;
        assert_eq!(read_worker_status(dir.path(), "traffic")?, Some(status));
        assert_eq!(read_worker_status(dir.path(), "probe")?, None);
        Ok(())
    }
}
