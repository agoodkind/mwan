//! Delivery gating and crash-safe persistent retry queue for outbound reports.

use crate::config::ProbeConfig;
use crate::config::ProbeTargetKind;
use crate::loss::probe::MinuteStats;
use crate::loss::storage;
use crate::mail;
use anyhow::Context;
use anyhow::Result;
use chrono::DateTime;
use chrono::Duration;
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;

/// Base backoff duration in seconds after the first failed delivery attempt.
const BASE_BACKOFF_SECS: i64 = 60;

/// Maximum backoff duration in seconds between repeated delivery attempts.
const MAX_BACKOFF_SECS: i64 = 900;

/// Filename inside `state_dir` storing the serialized pending report queue.
const QUEUE_FILENAME: &str = "pending-reports.json";

/// Advisory lock file guarding cross-process access to `pending-reports.json`.
const QUEUE_LOCK_FILENAME: &str = "pending-reports.lock";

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

/// Outbound report persisted until `send-email` accepts it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReport {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub subject: String,
    pub to_override: Option<String>,
    pub blocks: Vec<mail::Block>,
    pub files: Vec<PathBuf>,
    pub attempts: u32,
    pub next_retry_at: DateTime<Utc>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct QueueState {
    last_gate: DeliveryGate,
    reports: Vec<PendingReport>,
}

/// Crash-safe persistent queue of pending outbound reports with exponential backoff.
#[derive(Debug)]
pub struct PendingQueue {
    path: PathBuf,
    state: QueueState,
}

impl PendingQueue {
    /// Open or initialize the pending delivery queue under `state_dir`.
    pub fn open(state_dir: &Path) -> Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir)
            .with_context(|| format!("create queue state dir {}", state_dir.display()))?;
        let path = state_dir.join(QUEUE_FILENAME);
        let state = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("parse pending queue {}", path.display()))?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => QueueState::default(),
            Err(err) => {
                return Err(err).with_context(|| format!("read pending queue {}", path.display()));
            }
        };
        Ok(Self { path, state })
    }

    /// Execute `operation` against a freshly loaded `PendingQueue` while holding an exclusive
    /// advisory `flock` on `pending-reports.lock` inside `state_dir`.
    pub fn with_lock<T>(
        state_dir: &Path,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir)
            .with_context(|| format!("create queue state dir {}", state_dir.display()))?;
        let lock_path = state_dir.join(QUEUE_LOCK_FILENAME);
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .with_context(|| format!("open queue lock {}", lock_path.display()))?;
        rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::LockExclusive)
            .with_context(|| format!("lock queue {}", lock_path.display()))?;
        let mut queue = Self::open(state_dir)?;
        let result = operation(&mut queue);
        let _ = rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::Unlock);
        result
    }

    /// Compute the exponential backoff delay in seconds for a failed attempt count.
    ///
    /// Schedule: `60, 120, 240, 480, 900, 900, ...` seconds.
    pub const fn backoff_seconds(attempts: u32) -> i64 {
        let shift = if attempts > 4 { 4 } else { attempts };
        let delay = BASE_BACKOFF_SECS << shift;
        if delay > MAX_BACKOFF_SECS {
            MAX_BACKOFF_SECS
        } else {
            delay
        }
    }

    /// Return the number of reports currently queued.
    pub fn len(&self) -> usize {
        self.state.reports.len()
    }

    /// Return `true` when no reports are pending.
    pub fn is_empty(&self) -> bool {
        self.state.reports.is_empty()
    }

    /// Return all queued reports in insertion order.
    pub fn reports(&self) -> &[PendingReport] {
        &self.state.reports
    }

    /// Enqueue a report and persist the queue atomically.
    pub fn enqueue(&mut self, report: PendingReport) -> Result<()> {
        if let Some(existing) = self.state.reports.iter_mut().find(|r| r.id == report.id) {
            *existing = report;
        } else {
            self.state.reports.push(report);
        }
        self.persist()
    }

    /// Return references to all reports eligible for delivery at `now` given `gate`.
    pub fn due_reports(&self, now: DateTime<Utc>, gate: DeliveryGate) -> Vec<&PendingReport> {
        if !gate.can_deliver() {
            return Vec::new();
        }
        self.state
            .reports
            .iter()
            .filter(|report| now >= report.next_retry_at)
            .collect()
    }

    /// Remove a delivered report from the queue and persist atomically.
    pub fn mark_succeeded(&mut self, id: &str) -> Result<bool> {
        let before = self.state.reports.len();
        self.state.reports.retain(|report| report.id != id);
        let removed = self.state.reports.len() != before;
        if removed {
            self.persist()?;
        }
        Ok(removed)
    }

    /// Record a failed delivery attempt for `id`, advancing its exponential backoff schedule.
    pub fn mark_failed(&mut self, id: &str, now: DateTime<Utc>) -> Result<Option<DateTime<Utc>>> {
        let Some(report) = self.state.reports.iter_mut().find(|r| r.id == id) else {
            return Ok(None);
        };
        let wait_secs = Self::backoff_seconds(report.attempts);
        report.attempts = report.attempts.saturating_add(1);
        let next = now + Duration::seconds(wait_secs);
        report.next_retry_at = next;
        self.persist()?;
        Ok(Some(next))
    }

    /// Reset backoff timers for all queued reports when connectivity recovers or improves.
    ///
    /// Returns `true` when recovery triggered a backoff reset.
    pub fn reset_backoff_on_recovery(
        &mut self,
        now: DateTime<Utc>,
        gate: DeliveryGate,
    ) -> Result<bool> {
        let recovered = gate.can_deliver() && gate.improves_over(self.state.last_gate);
        let gate_changed = self.state.last_gate != gate;
        self.state.last_gate = gate;

        if recovered {
            for report in &mut self.state.reports {
                report.attempts = 0;
                report.next_retry_at = now;
            }
            self.persist()?;
            return Ok(true);
        }

        if gate_changed {
            self.persist()?;
        }
        Ok(false)
    }

    fn persist(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.state).context("serialize pending queue")?;
        storage::atomic_write(&self.path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loss::probe::Outcome;
    use crate::loss::probe::ProbeKind;
    use crate::loss::probe::TargetKey;
    use chrono::TimeZone;
    use std::time::Duration as StdDuration;

    fn utc(secs: i64) -> DateTime<Utc> {
        let Some(dt) = Utc.timestamp_opt(secs, 0).single() else {
            panic!("invalid test timestamp");
        };
        dt
    }

    fn sample_report(id: &str, created_at: DateTime<Utc>) -> PendingReport {
        PendingReport {
            id: id.to_owned(),
            created_at,
            subject: format!("Incident {id}"),
            to_override: Some("ops@example.com".to_owned()),
            blocks: vec![mail::Block::text("WAN packet loss detected")],
            files: vec![PathBuf::from("/tmp/example/report.png")],
            attempts: 0,
            next_retry_at: created_at,
        }
    }

    #[test]
    fn delivery_gate_requires_dns_and_external_reply() {
        let mut minute = MinuteStats::new(utc(1_700_000_000));
        let slow = StdDuration::from_millis(200);
        let reply = Outcome::Reply {
            rtt: StdDuration::from_millis(5),
        };

        // Gateway and internal replies alone must not open the gate.
        minute.record_dns(true, false);
        minute.record_probe(
            TargetKey {
                wan: "wan0".to_owned(),
                label: "gateway".to_owned(),
                v6: false,
                kind: ProbeKind::Fresh,
                internal: false,
            },
            reply,
            slow,
        );
        minute.record_probe(
            TargetKey {
                wan: "internal".to_owned(),
                label: "lan".to_owned(),
                v6: true,
                kind: ProbeKind::Fresh,
                internal: true,
            },
            reply,
            slow,
        );
        assert!(!DeliveryGate::from_minute(&minute).can_deliver());

        // Adding an external IPv6 reply with DNS working opens the gate.
        minute.record_probe(
            TargetKey {
                wan: "wan1".to_owned(),
                label: "cloudflare".to_owned(),
                v6: true,
                kind: ProbeKind::Fresh,
                internal: false,
            },
            reply,
            slow,
        );
        let gate = DeliveryGate::from_minute(&minute);
        assert!(gate.can_deliver());
        assert!(!gate.ipv4);
        assert!(gate.ipv6);
        assert!(gate.dns);

        // Without DNS resolution, even external replies keep the gate closed.
        minute.dns.ipv4_ok = 0;
        minute.dns.ipv6_ok = 0;
        assert!(!DeliveryGate::from_minute(&minute).can_deliver());
    }

    #[test]
    fn pending_queue_persists_across_reload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let t0 = utc(1_700_000_000);
        let report = sample_report("inc-1", t0);

        {
            let mut queue = PendingQueue::open(dir.path())?;
            queue.enqueue(report.clone())?;
            assert_eq!(queue.len(), 1);
        }

        let mut reloaded = PendingQueue::open(dir.path())?;
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded.reports(), &[report]);

        let online = DeliveryGate::new(true, false, true);
        assert_eq!(reloaded.due_reports(t0, online).len(), 1);
        assert!(reloaded.mark_succeeded("inc-1")?);
        assert!(reloaded.is_empty());

        let reloaded_again = PendingQueue::open(dir.path())?;
        assert!(reloaded_again.is_empty());
        Ok(())
    }

    #[test]
    fn backoff_schedule_and_reset_on_connectivity_recovery() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut queue = PendingQueue::open(dir.path())?;
        let mut now = utc(1_700_000_000);
        let ipv6_only = DeliveryGate::new(false, true, true);
        let dual_stack = DeliveryGate::new(true, true, true);
        let offline = DeliveryGate::new(false, false, false);

        // Establish initial IPv6-only baseline.
        assert!(queue.reset_backoff_on_recovery(now, ipv6_only)?);
        queue.enqueue(sample_report("inc-backoff", now))?;

        let expected_delays = [60, 120, 240, 480, 900, 900];
        let mut observed_delays = Vec::new();
        for expected in expected_delays {
            assert_eq!(queue.due_reports(now, ipv6_only).len(), 1);
            let Some(next) = queue.mark_failed("inc-backoff", now)? else {
                panic!("expected report to exist");
            };
            observed_delays.push((next - now).num_seconds());
            assert!(
                queue
                    .due_reports(next - Duration::seconds(1), ipv6_only)
                    .is_empty()
            );
            assert_eq!(queue.due_reports(next, ipv6_only).len(), 1);
            assert!(!queue.reset_backoff_on_recovery(now, ipv6_only)?);
            now = next;
            assert_eq!(observed_delays.last().copied(), Some(expected));
        }
        assert_eq!(observed_delays, expected_delays);

        // Fail once more to enter a 900-second wait, then recover IPv4.
        let Some(next_wait) = queue.mark_failed("inc-backoff", now)? else {
            panic!("expected report to exist");
        };
        assert_eq!((next_wait - now).num_seconds(), 900);
        let recovery_time = now + Duration::seconds(10);
        assert!(queue.due_reports(recovery_time, ipv6_only).is_empty());
        assert!(queue.reset_backoff_on_recovery(recovery_time, dual_stack)?);
        assert_eq!(queue.due_reports(recovery_time, dual_stack).len(), 1);
        assert_eq!(queue.reports()[0].attempts, 0);

        // Fail again, drop offline, then come back online to confirm outage recovery resets backoff.
        queue.mark_failed("inc-backoff", recovery_time)?;
        assert_eq!(queue.reports()[0].attempts, 1);
        assert!(!queue.reset_backoff_on_recovery(recovery_time + Duration::seconds(5), offline)?);
        let back_online = recovery_time + Duration::seconds(20);
        assert!(queue.due_reports(back_online, offline).is_empty());
        assert!(queue.reset_backoff_on_recovery(back_online, ipv6_only)?);
        assert_eq!(queue.due_reports(back_online, ipv6_only).len(), 1);
        assert_eq!(queue.reports()[0].attempts, 0);
        Ok(())
    }
}
