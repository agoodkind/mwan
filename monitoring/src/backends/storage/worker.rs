//! Isolated `--report-worker <task>` child protocol executed inside `Subgroup::Reports`.

use crate::backends::otlp;
use crate::backends::rrd;
use crate::backends::smtp as mail;
use crate::backends::storage::journal;
use crate::backends::storage::load_usage_store;
use crate::backends::storage::materialize_email;
use crate::config::Config;
use crate::core::hooks::CgroupManager;
use crate::core::hooks::DaemonSnapshot;
use crate::core::hooks::DefaultReportHooks;
use crate::core::hooks::OtlpMinuteBatch;
use crate::core::hooks::ReportHooks;
use crate::core::hooks::Subgroup;
use crate::core::loss::graph::ChartRange;
use crate::core::loss::incident::IncidentNotice;
use crate::core::loss::report::DailyReportContext;
use crate::core::loss::report::ReportInput;
use crate::core::loss::report::build_daily_report_with_hooks;
use crate::core::loss::report::build_incident_report;
use crate::core::traffic::reports::WanDeviceTraffic;
use crate::core::traffic::reports::WanTopTalkers;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::io::Read;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;

/// Maximum JSON request size accepted on stdin by `--report-worker`.
const MAX_REQUEST_BYTES: u64 = 4 * 1024 * 1024;

/// Default filename under `storage.state_dir` for persisted WAN byte usage history.
const USAGE_FILENAME: &str = "usage.json";

/// JSON request payload for `--report-worker record`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordRequest {
    pub timestamp: i64,
    #[serde(default)]
    pub wans: BTreeMap<String, rrd::WanSample>,
    #[serde(default)]
    pub host: Option<rrd::HostSample>,
    #[serde(default)]
    pub system: Option<rrd::SystemSample>,
    #[serde(default)]
    pub dns: Option<rrd::DnsSample>,
    #[serde(default)]
    pub daemon: Option<DaemonSnapshot>,
    #[serde(default)]
    pub otlp: Option<OtlpMinuteBatch>,
}

/// JSON request payload for `--report-worker daily`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DailyRequest {
    pub wans: Vec<String>,
    #[serde(default)]
    pub wan_interfaces: BTreeMap<String, String>,
    pub range: ChartRange,
    pub core_count: usize,
    #[serde(default)]
    pub top_talkers: BTreeMap<String, WanTopTalkers>,
    #[serde(default)]
    pub device_traffic: BTreeMap<String, WanDeviceTraffic>,
    #[serde(default)]
    pub restarts: Vec<i64>,
    #[serde(default)]
    pub daemon: Option<DaemonSnapshot>,
    #[serde(default)]
    pub usage_path: Option<PathBuf>,
    #[serde(default)]
    pub to_override: Option<String>,
}

/// JSON request payload for `--report-worker incident`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentRequest {
    pub notice: IncidentNotice,
    pub wans: Vec<String>,
    pub range: ChartRange,
    pub core_count: usize,
    #[serde(default)]
    pub top_talkers: BTreeMap<String, WanTopTalkers>,
    #[serde(default)]
    pub daemon: Option<DaemonSnapshot>,
    #[serde(default)]
    pub usage_path: Option<PathBuf>,
    #[serde(default)]
    pub to_override: Option<String>,
}

/// JSON status payload written to stdout by `--report-worker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum WorkerStatus {
    Ok,
    Error { message: String },
}

/// Run the `--report-worker <task>` child entrypoint on standard input and output.
///
/// Joins `Subgroup::Reports` before reading stdin or touching RRD/report state.
pub fn run(task: &str, cfg: &Config, cgroup: &dyn CgroupManager) -> Result<()> {
    run_with_hooks(task, cfg, cgroup, &DefaultReportHooks)
}

/// Run the `--report-worker <task>` child entrypoint with custom `ReportHooks`.
pub fn run_with_hooks(
    task: &str,
    cfg: &Config,
    cgroup: &dyn CgroupManager,
    hooks: &dyn ReportHooks,
) -> Result<()> {
    // Lower CPU scheduling priority for RRD writes and report rendering so active probing
    // keeps normal priority under load.
    #[cfg(target_os = "linux")]
    let _ = rustix::process::setpriority_process(None, 10);
    run_with_io_and_hooks(
        task,
        cfg,
        cgroup,
        hooks,
        io::stdin().lock(),
        io::stdout().lock(),
    )
}

/// Execute a report worker task against explicit `reader` and `writer` streams.
pub fn run_with_io(
    task: &str,
    cfg: &Config,
    cgroup: &dyn CgroupManager,
    reader: impl Read,
    writer: impl Write,
) -> Result<()> {
    run_with_io_and_hooks(task, cfg, cgroup, &DefaultReportHooks, reader, writer)
}

/// Execute a report worker task against explicit `reader` and `writer` streams with custom hooks.
pub fn run_with_io_and_hooks(
    task: &str,
    cfg: &Config,
    cgroup: &dyn CgroupManager,
    hooks: &dyn ReportHooks,
    reader: impl Read,
    mut writer: impl Write,
) -> Result<()> {
    cgroup
        .join(Subgroup::Reports, &cfg.limits)
        .context("join reports cgroup subgroup")?;

    let mut input = Vec::new();
    let limit = MAX_REQUEST_BYTES + 1;
    reader
        .take(limit)
        .read_to_end(&mut input)
        .context("read report worker request from stdin")?;

    let status = if input.len() as u64 > MAX_REQUEST_BYTES {
        WorkerStatus::Error {
            message: format!("report worker request exceeds {MAX_REQUEST_BYTES} byte limit"),
        }
    } else {
        match execute(task, cfg, hooks, &input) {
            Ok(()) => WorkerStatus::Ok,
            Err(err) => WorkerStatus::Error {
                message: format!("{err:#}"),
            },
        }
    };

    serde_json::to_writer(&mut writer, &status).context("write report worker status")?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

/// Build the `--report-worker <task>` child command, forwarding `--config` when specified.
pub fn build_worker_command(task: &str, config_path: Option<&Path>) -> Result<Command> {
    // Re-exec the running binary image even if deployment replaced the path on disk.
    #[cfg(target_os = "linux")]
    let mut command = Command::new("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let mut command = Command::new(std::env::current_exe().context("resolve current executable")?);

    if let Some(path) = config_path {
        command.arg("--config").arg(path);
    }
    command
        .args(["--report-worker", task])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());

    #[cfg(target_os = "linux")]
    monitoring_ffi::system::signal_on_parent_exit(&mut command, libc::SIGKILL);

    Ok(command)
}

/// Spawn a `--report-worker <task>` child process, deliver `payload` on stdin, and parse its status.
pub fn spawn_task<T: Serialize>(task: &str, config_path: Option<&Path>, payload: &T) -> Result<()> {
    let mut command = build_worker_command(task, config_path)?;

    let mut child = command.spawn().context("spawn report worker")?;
    let stdin = child
        .stdin
        .take()
        .context("report worker stdin unavailable")?;
    let written = serde_json::to_writer(stdin, payload).context("write report worker payload");
    let output = child
        .wait_with_output()
        .context("wait for report worker exit")?;

    ensure!(
        output.status.success(),
        "report worker failed ({})",
        output.status
    );
    written?;

    let status: WorkerStatus =
        serde_json::from_slice(&output.stdout).context("parse report worker status JSON")?;
    match status {
        WorkerStatus::Ok => Ok(()),
        WorkerStatus::Error { message } => bail!("report worker task \"{task}\" failed: {message}"),
    }
}

fn execute(task: &str, cfg: &Config, hooks: &dyn ReportHooks, input: &[u8]) -> Result<()> {
    match task {
        "record" => {
            let req: RecordRequest =
                serde_json::from_slice(input).context("parse record request JSON")?;
            let store = rrd::Store::open(&cfg.storage.rrd_dir)?;
            for (wan, sample) in &req.wans {
                store.record_wan(wan, req.timestamp, sample)?;
            }
            if let Some(host) = &req.host {
                store.record_host(req.timestamp, host)?;
            }
            if let Some(system) = &req.system {
                store.record_system(req.timestamp, system)?;
            }
            if let Some(dns) = &req.dns {
                store.record_dns(req.timestamp, dns)?;
            }
            store.record_daemon(req.timestamp, req.daemon.as_ref())?;
            if let Some(batch) = &req.otlp
                && let Err(err) = otlp::export_minute(&cfg.metrics, batch)
            {
                eprintln!("OTLP metrics export failed: {err:#}");
            }
            Ok(())
        }
        "daily" => {
            let req: DailyRequest =
                serde_json::from_slice(input).context("parse daily request JSON")?;
            let store = rrd::Store::open(&cfg.storage.rrd_dir)?;
            let usage_path = req
                .usage_path
                .unwrap_or_else(|| cfg.storage.state_dir.join(USAGE_FILENAME));
            let usage = load_usage_store(&usage_path, &cfg.alerts.timezone)?;
            let journal_summary =
                journal::aggregate(cfg.storage.journal_dir(), req.range.start, req.range.end)?;
            let work_root = cfg.storage.work_dir();
            fs::create_dir_all(work_root)
                .with_context(|| format!("create report work root {}", work_root.display()))?;
            let work = tempfile::Builder::new()
                .prefix("mwan-report-")
                .tempdir_in(work_root)?;
            let ctx = DailyReportContext {
                config: cfg,
                wans: &req.wans,
                wan_interfaces: &req.wan_interfaces,
                rrd: &store,
                usage: &usage,
                journal: &journal_summary,
                top_talkers: &req.top_talkers,
                device_traffic: &req.device_traffic,
                restarts: &req.restarts,
                daemon: req.daemon.as_ref(),
                core_count: req.core_count,
                range: req.range,
            };
            let email_bytes = build_daily_report_with_hooks(&ctx, hooks)?;
            let email = materialize_email(email_bytes, work.path())?;
            mail::send(
                &cfg.mail,
                req.to_override.as_deref(),
                &email.subject,
                &email.blocks,
                &email.files,
            )
        }
        "incident" => {
            let req: IncidentRequest =
                serde_json::from_slice(input).context("parse incident request JSON")?;
            let store = rrd::Store::open(&cfg.storage.rrd_dir)?;
            let usage_path = req
                .usage_path
                .unwrap_or_else(|| cfg.storage.state_dir.join(USAGE_FILENAME));
            let usage = load_usage_store(&usage_path, &cfg.alerts.timezone)?;
            fs::create_dir_all(&cfg.storage.runtime_dir).with_context(|| {
                format!("create runtime dir {}", cfg.storage.runtime_dir.display())
            })?;
            let work = tempfile::Builder::new()
                .prefix("mwan-report-")
                .tempdir_in(&cfg.storage.runtime_dir)?;
            let report_input = ReportInput {
                wans: &req.wans,
                rrd: &store,
                usage: &usage,
                top_talkers: &req.top_talkers,
                daemon: req.daemon.as_ref(),
                core_count: req.core_count,
                range: req.range,
            };
            let email_bytes = build_incident_report(&req.notice, &report_input)?;
            let email = materialize_email(email_bytes, work.path())?;
            mail::send(
                &cfg.mail,
                req.to_override.as_deref(),
                &email.subject,
                &email.blocks,
                &email.files,
            )
        }
        other => bail!("unknown report worker task \"{other}\""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AlertsConfig;
    use crate::config::CgroupMode;
    use crate::config::IdentityMode;
    use crate::config::LimitsConfig;
    use crate::config::MailConfig;
    use crate::config::PlatformConfig;
    use crate::config::ProbeConfig;
    use crate::config::ProbeTargetConfig;
    use crate::config::ProbeTargetKind;
    use crate::config::SourceConfig;
    use crate::config::SourceMode;
    use crate::config::StaticWanConfig;
    use crate::config::StorageConfig;
    use crate::config::TrafficConfig;
    use crate::core::loss::incident::IncidentNoticeKind;
    use crate::core::loss::incident::WanIncidentDetail;
    use chrono::DateTime;
    use chrono::Utc;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    struct RecordingCgroup {
        joined: Mutex<Vec<Subgroup>>,
    }

    impl RecordingCgroup {
        fn new() -> Self {
            Self {
                joined: Mutex::new(Vec::new()),
            }
        }

        fn joined_subgroups(&self) -> Result<Vec<Subgroup>> {
            let guard = self
                .joined
                .lock()
                .map_err(|_| anyhow::anyhow!("cgroup lock poisoned"))?;
            Ok(guard.clone())
        }
    }

    impl CgroupManager for RecordingCgroup {
        fn confine(&self, _limit_bytes: u64) -> Result<()> {
            Ok(())
        }

        fn join(&self, subgroup: Subgroup, _limits: &LimitsConfig) -> Result<()> {
            let mut guard = self
                .joined
                .lock()
                .map_err(|_| anyhow::anyhow!("cgroup lock poisoned"))?;
            guard.push(subgroup);
            Ok(())
        }

        fn limit_thread(&self, _name: &str, _cpu_max: &str) -> Result<()> {
            Ok(())
        }
    }

    fn test_config(root: &Path) -> Result<(Config, PathBuf)> {
        let state_dir = root.join("state");
        let runtime_dir = root.join("run");
        let rrd_dir = root.join("rrd");
        let capture_path = root.join("captured.eml");
        let stub_path = root.join("stub-send-email.sh");
        let key_path = root.join("api.key");
        let recipients_path = root.join("recipients.txt");

        fs::write(&key_path, "worker-secret\n")?;
        fs::write(&recipients_path, "ops@example.com\n")?;
        fs::write(
            &stub_path,
            format!("#!/bin/sh\ncat > '{}'\n", capture_path.display()),
        )?;
        let mut perms = fs::metadata(&stub_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&stub_path, perms)?;

        let cfg = Config {
            platform: PlatformConfig {
                cgroup_mode: CgroupMode::None,
                identity_mode: IdentityMode::Netlink,
            },
            source: SourceConfig {
                mode: SourceMode::Static,
                socket_path: None,
                tcp_addr: None,
                poll_interval_secs: 5,
                wans: vec![StaticWanConfig {
                    name: "sonic".to_owned(),
                    interface: Some("eth0".to_owned()),
                }],
            },
            storage: StorageConfig {
                state_dir,
                runtime_dir,
                rrd_dir,
                journal_dir: None,
                traffic_dir: None,
                work_dir: None,
                checkpoint_interval_secs: 900,
            },
            probe: ProbeConfig {
                targets: vec![ProbeTargetConfig {
                    label: "quad9".to_owned(),
                    kind: ProbeTargetKind::External,
                    v4: Some("9.9.9.9".to_owned()),
                    v6: None,
                }],
                dns_name: "dns.quad9.net".to_owned(),
                interval_ms: 1000,
                timeout_ms: 800,
                slow_ms: 200,
            },
            traffic: TrafficConfig {
                enabled: false,
                internal_interfaces: Vec::new(),
                sample_interval_secs: 5,
                max_link_mbps: 1000,
                offload_delay_secs: 15,
                dhcp_leases_path: None,
            },
            alerts: AlertsConfig {
                boot_grace_secs: 300,
                window_mins: 5,
                recover_secs: 900,
                daily_summary_hour: 20,
                timezone: "UTC".to_owned(),
            },
            mail: MailConfig {
                sendmail_path: stub_path,
                api_key_file: key_path,
                recipients_file: recipients_path,
                caller: "mwan-monitoring".to_owned(),
            },
            limits: LimitsConfig {
                monitor_mib: 128,
                health_mib: 32,
                report_mib: 48,
                health_cpu_max: "10000 50000".to_owned(),
                report_cpu_max: "5000 50000".to_owned(),
                address_cpu_max: "5000 50000".to_owned(),
                traffic_cpu_max: "10000 50000".to_owned(),
            },
            daily_report: crate::config::DailyReportConfig::default(),
            metrics: crate::config::MetricsConfig::default(),
        };
        Ok((cfg, capture_path))
    }

    #[test]
    fn worker_joins_reports_cgroup_and_handles_record_daily_incident_and_unknown() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (cfg, capture_path) = test_config(dir.path())?;
        let cgroup = RecordingCgroup::new();
        let base = 1_700_000_040i64;

        // 1. Record task writes RRD samples.
        for step in 1..=3i64 {
            let mut wans = BTreeMap::new();
            wans.insert(
                "sonic".to_owned(),
                rrd::WanSample {
                    rx_bps: Some(120_000_000.0),
                    tx_bps: Some(30_000_000.0),
                    gw4_loss: Some(0.0),
                    ext4_loss: Some(0.5),
                    gw4_rtt: Some(1.5),
                    ext4_rtt: Some(9.0),
                    drops: Some(0.0),
                    ..rrd::WanSample::default()
                },
            );
            let req = RecordRequest {
                timestamp: base + step * 60,
                wans,
                host: Some(rrd::HostSample {
                    overall_cpu: Some(28.0),
                    core_cpu: vec![Some(24.0), Some(32.0)],
                    mem_used: Some(50.0),
                }),
                system: None,
                dns: Some(rrd::DnsSample {
                    fail_pct: Some(0.0),
                    udp_drops: Some(0.0),
                    send_errors: Some(0.0),
                }),
                daemon: None,
                otlp: None,
            };
            let payload = serde_json::to_vec(&req)?;
            let mut out = Vec::new();
            run_with_io("record", &cfg, &cgroup, &payload[..], &mut out)?;
            let status: WorkerStatus = serde_json::from_slice(&out)?;
            assert_eq!(status, WorkerStatus::Ok);
        }

        let store = rrd::Store::open(&cfg.storage.rrd_dir)?;
        assert!(store.wan_path("sonic")?.exists());
        assert!(store.host_path().exists());
        assert!(store.dns_path().exists());

        // 2. Daily task renders charts and invokes send-email.
        let daily_req = DailyRequest {
            wans: vec!["sonic".to_owned()],
            wan_interfaces: BTreeMap::new(),
            range: ChartRange {
                start: base,
                end: base + 180,
            },
            core_count: 2,
            top_talkers: BTreeMap::new(),
            device_traffic: BTreeMap::new(),
            restarts: Vec::new(),
            daemon: None,
            usage_path: None,
            to_override: None,
        };
        let mut daily_out = Vec::new();
        run_with_io(
            "daily",
            &cfg,
            &cgroup,
            &serde_json::to_vec(&daily_req)?[..],
            &mut daily_out,
        )?;
        assert_eq!(
            serde_json::from_slice::<WorkerStatus>(&daily_out)?,
            WorkerStatus::Ok
        );
        let daily_eml = fs::read_to_string(&capture_path)?;
        assert!(daily_eml.contains("Subject: Daily network summary"));

        // 3. Incident task renders incident report and invokes send-email.
        let at = DateTime::from_timestamp(base + 180, 0).context("valid timestamp")?;
        let incident_req = IncidentRequest {
            notice: IncidentNotice {
                kind: IncidentNoticeKind::Opened,
                at,
                affected_wans: vec![WanIncidentDetail {
                    wan: "sonic".to_owned(),
                    reasons: vec!["quad9 loss".to_owned()],
                    affected_since: DateTime::from_timestamp(base + 60, 0)
                        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH),
                    recovered_at: None,
                }],
                comparison_wans: Vec::new(),
                gateway_faults: Vec::new(),
            },
            wans: vec!["sonic".to_owned()],
            range: ChartRange {
                start: base,
                end: base + 180,
            },
            core_count: 2,
            top_talkers: BTreeMap::new(),
            daemon: None,
            usage_path: None,
            to_override: None,
        };
        let mut inc_out = Vec::new();
        run_with_io(
            "incident",
            &cfg,
            &cgroup,
            &serde_json::to_vec(&incident_req)?[..],
            &mut inc_out,
        )?;
        assert_eq!(
            serde_json::from_slice::<WorkerStatus>(&inc_out)?,
            WorkerStatus::Ok
        );
        let inc_eml = fs::read_to_string(&capture_path)?;
        assert!(inc_eml.contains("Subject: Network incident opened: sonic"));
        assert!(inc_eml.contains("Current incident"));

        // 4. Unknown task returns structured JSON error on stdout.
        let mut err_out = Vec::new();
        run_with_io("bogus", &cfg, &cgroup, &b"{}"[..], &mut err_out)?;
        let err_status: WorkerStatus = serde_json::from_slice(&err_out)?;
        assert!(matches!(err_status, WorkerStatus::Error { .. }));

        // Verify every invocation joined Subgroup::Reports.
        assert_eq!(cgroup.joined_subgroups()?, vec![Subgroup::Reports; 6]);
        Ok(())
    }
}
