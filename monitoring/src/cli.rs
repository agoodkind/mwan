use crate::backends::clock::OsPlatformEnv;
use crate::backends::clock::SystemClock;
use crate::backends::otlp::HttpOtlpExporter;
use crate::backends::platform::debian::NetlinkIdentitySource;
use crate::backends::platform::debian::SystemdCgroupManager;
#[cfg(feature = "grpc")]
use crate::backends::platform::mwan::DEFAULT_RPC_TIMEOUT;
#[cfg(feature = "grpc")]
use crate::backends::platform::mwan::Endpoint;
#[cfg(feature = "grpc")]
use crate::backends::platform::mwan::MwanDaemonSource;
#[cfg(feature = "grpc")]
use crate::backends::platform::mwan::telemetry::MwanTelemetry;
use crate::backends::platform::openwrt::DnsmasqIdentitySource;
use crate::backends::platform::openwrt::ProcdCgroupManager;
use crate::backends::platform::openwrt::StaticWanSource;
use crate::backends::probe::MultiWanProber;
use crate::backends::rrd::Store as RrdStore;
use crate::backends::smtp as mail;
use crate::backends::smtp::SendmailSender;
use crate::backends::storage::Sampler;
use crate::backends::storage::default_enricher;
use crate::backends::storage::delivery::PendingQueue;
use crate::backends::storage::files as storage;
use crate::backends::storage::journal;
use crate::backends::storage::load_usage_store;
use crate::backends::storage::materialize_email;
use crate::backends::storage::save_usage_store;
use crate::backends::storage::traffic_collector;
use crate::backends::storage::traffic_history;
use crate::backends::storage::traffic_restart;
use crate::backends::storage::traffic_restart::WorkerStatus;
use crate::backends::storage::traffic_restart::read_worker_status;
use crate::backends::storage::traffic_restart::write_worker_status;
use crate::backends::storage::worker;
use crate::backends::storage::worker::IncidentRequest;
use crate::backends::storage::worker::RecordRequest;
use crate::config::CgroupMode;
use crate::config::Config;
use crate::config::IdentityMode;
use crate::config::ProbeTargetKind;
use crate::config::SourceMode;
use crate::core::hooks::CgroupManager;
use crate::core::hooks::ClientIdentitySource;
use crate::core::hooks::Clock;
use crate::core::hooks::DaemonSnapshot;
use crate::core::hooks::DefaultReportHooks;
use crate::core::hooks::DnsSample;
use crate::core::hooks::HostSample;
use crate::core::hooks::MailSender;
use crate::core::hooks::NoopCgroupManager;
use crate::core::hooks::OtlpExporter;
use crate::core::hooks::OtlpMinuteBatch;
use crate::core::hooks::OtlpProbeMetric;
use crate::core::hooks::PlatformEnv;
use crate::core::hooks::PreparedEmail;
use crate::core::hooks::ProviderInfo;
use crate::core::hooks::ReportHooks;
use crate::core::hooks::Subgroup;
use crate::core::hooks::TelemetrySource;
use crate::core::hooks::WanSample;
use crate::core::hooks::WanSource;
use crate::core::loss::ChartRange;
use crate::core::loss::DailyReportContext;
use crate::core::loss::DeliveryGate;
use crate::core::loss::IncidentNoticeKind;
use crate::core::loss::IncidentTracker;
use crate::core::loss::MinuteStats;
use crate::core::loss::PendingReport;
use crate::core::loss::ProbeKind;
use crate::core::loss::ReportInput;
use crate::core::loss::RingBuffer;
use crate::core::loss::TargetStats;
use crate::core::loss::build_daily_report_with_hooks;
use crate::core::loss::build_incident_report;
use crate::core::loss::journal::RouterCounters;
use crate::core::traffic::reports as traffic_reports;
use crate::core::traffic::reports::WanDeviceTraffic;
use crate::core::traffic::reports::WanTopTalkers;
use crate::install_signal_handlers;
use crate::request_shutdown;
use crate::running;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use chrono::DateTime;
use chrono::Duration as ChronoDuration;
use chrono::Utc;
use rustix::process::Pid;
use rustix::process::Signal;
use rustix::process::kill_process;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;
use std::time::Instant;

const REVISION: &str = env!("MONITORING_REVISION");
const USAGE_FILENAME: &str = "usage.json";
const PENDING_DIR_NAME: &str = "pending";
const DAILY_WINDOW_SECS: i64 = 24 * 3600;
const INCIDENT_WINDOW_SECS: i64 = 6 * 3600;
const TOP_TALKERS_LIMIT: usize = 10;
const TRAFFIC_CRASH_BACKOFF_SECS: u64 = 30;
const CHILD_STOP_WAIT_TICKS: usize = 50;

const COMMANDS: &[(&str, &str)] = &[
    (
        "watch",
        "Run continuous multi-WAN probing, host sampling, reporting, and traffic supervision.",
    ),
    (
        "summary-email [FLAGS] [ADDRESS]",
        "Render and send a summary (--window DUR, --align-hour, --queue-on-failure).",
    ),
    (
        "diagnostic-report",
        "Print current host, WAN, worker, and telemetry diagnostics.",
    ),
    (
        "traffic watch",
        "Run the supervised multi-WAN conntrack traffic collector.",
    ),
    (
        "traffic restart",
        "Restart the traffic collector via pidfd while ping monitoring continues.",
    ),
    (
        "usage",
        "Print per-WAN hourly, daily, and monthly usage totals.",
    ),
    (
        "--report-worker TASK",
        "Internal isolated report worker (record, daily, incident).",
    ),
    (
        "--check-libraries",
        "Verify runtime shared library bindings such as librrd.",
    ),
    ("--version", "Print the mwan-monitoring revision."),
    ("--help", "Print command usage."),
];

/// Concrete platform backends constructed once at startup from validated `Config`.
pub struct Backends {
    pub cgroup: Box<dyn CgroupManager>,
    pub wan_source: Box<dyn WanSource>,
    pub telemetry: Option<Box<dyn TelemetrySource>>,
    pub identity: Box<dyn ClientIdentitySource>,
    pub clock: Box<dyn Clock>,
    pub env: Box<dyn PlatformEnv>,
    pub mail: Box<dyn MailSender>,
    pub otlp: Box<dyn OtlpExporter>,
}

/// Options controlling on-demand or externally scheduled `summary-email` execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SummaryEmailOptions {
    pub window_secs: i64,
    pub align_hour: bool,
    pub queue_on_failure: bool,
}

impl Default for SummaryEmailOptions {
    fn default() -> Self {
        Self {
            window_secs: DAILY_WINDOW_SECS,
            align_hour: false,
            queue_on_failure: false,
        }
    }
}

/// Parse a positive duration string (`30m`, `12h`, `24h`, `7d`) into seconds.
pub fn parse_window_secs(spec: &str) -> Result<i64> {
    let trimmed = spec.trim();
    ensure!(!trimmed.is_empty(), "window duration must not be empty");
    let (digits, mult) = if let Some(v) = trimmed.strip_suffix('d') {
        (v, 86_400_i64)
    } else if let Some(v) = trimmed.strip_suffix('h') {
        (v, 3600_i64)
    } else if let Some(v) = trimmed.strip_suffix('m') {
        (v, 60_i64)
    } else if let Some(v) = trimmed.strip_suffix('s') {
        (v, 1_i64)
    } else {
        bail!("invalid window duration \"{spec}\" (use e.g. 24h, 7d, 30m)");
    };
    let count: i64 = digits
        .parse()
        .with_context(|| format!("invalid window duration \"{spec}\""))?;
    ensure!(count > 0, "window duration must be greater than zero");
    count
        .checked_mul(mult)
        .context("window duration overflows i64")
}

/// Parse `summary-email` flags (`--window`, `--align-hour`, `--queue-on-failure`) and optional address.
pub fn parse_summary_email_args(args: &[String]) -> Result<(Option<String>, SummaryEmailOptions)> {
    let mut options = SummaryEmailOptions::default();
    let mut address: Option<String> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--align-hour" => {
                options.align_hour = true;
                idx += 1;
            }
            "--queue-on-failure" => {
                options.queue_on_failure = true;
                idx += 1;
            }
            "--window" => {
                let value = args
                    .get(idx + 1)
                    .context("missing duration value after --window")?;
                options.window_secs = parse_window_secs(value)?;
                idx += 2;
            }
            arg if arg.starts_with("--window=") => {
                let value = arg.trim_start_matches("--window=");
                options.window_secs = parse_window_secs(value)?;
                idx += 1;
            }
            arg if arg.starts_with('-') => {
                bail!("unknown summary-email flag \"{arg}\"");
            }
            value => {
                ensure!(
                    !value.trim().is_empty(),
                    "summary-email address must not be empty"
                );
                ensure!(
                    address.is_none(),
                    "unexpected extra argument \"{value}\" for summary-email"
                );
                address = Some(value.to_owned());
                idx += 1;
            }
        }
    }
    Ok((address, options))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CommandAction {
    Version,
    Help {
        prefix: Vec<String>,
    },
    CheckLibraries,
    Watch,
    SummaryEmail {
        address: Option<String>,
        options: SummaryEmailOptions,
    },
    DiagnosticReport,
    TrafficWatch,
    TrafficRestart,
    Usage,
    ReportWorker {
        task: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedCli {
    config_path: Option<PathBuf>,
    action: CommandAction,
}

fn parse_args(raw_args: &[String]) -> Result<ParsedCli> {
    let mut config_path: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::with_capacity(raw_args.len());
    let mut index = 0;

    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--config" {
            let value = raw_args
                .get(index + 1)
                .context("missing path after --config")?;
            ensure!(!value.trim().is_empty(), "--config path must not be empty");
            config_path = Some(PathBuf::from(value));
            index += 2;
        } else if let Some(value) = arg.strip_prefix("--config=") {
            ensure!(!value.trim().is_empty(), "--config path must not be empty");
            config_path = Some(PathBuf::from(value));
            index += 1;
        } else {
            rest.push(arg.clone());
            index += 1;
        }
    }

    if let Some(help_pos) = rest.iter().position(|arg| arg == "--help" || arg == "-h") {
        return Ok(ParsedCli {
            config_path,
            action: CommandAction::Help {
                prefix: rest[..help_pos].to_vec(),
            },
        });
    }

    let refs: Vec<&str> = rest.iter().map(String::as_str).collect();
    let action = match refs.as_slice() {
        [] => CommandAction::Help { prefix: Vec::new() },
        ["help", tail @ ..] => CommandAction::Help {
            prefix: tail.iter().map(|part| (*part).to_owned()).collect(),
        },
        ["--version" | "-V"] => CommandAction::Version,
        ["--check-libraries"] => CommandAction::CheckLibraries,
        ["watch"] => CommandAction::Watch,
        ["summary-email", tail @ ..] => {
            let owned: Vec<String> = tail.iter().map(|s| (*s).to_owned()).collect();
            let (address, options) = parse_summary_email_args(&owned)?;
            CommandAction::SummaryEmail { address, options }
        }
        ["diagnostic-report"] => CommandAction::DiagnosticReport,
        ["traffic"] => CommandAction::Help {
            prefix: vec!["traffic".to_owned()],
        },
        ["traffic", "watch"] => CommandAction::TrafficWatch,
        ["traffic", "restart"] => CommandAction::TrafficRestart,
        ["usage"] => CommandAction::Usage,
        ["--report-worker"] => bail!("missing task after --report-worker"),
        ["--report-worker", task] => CommandAction::ReportWorker {
            task: (*task).to_owned(),
        },
        _ => bail!(
            "unknown command \"{}\". Run mwan-monitoring --help",
            rest.join(" ")
        ),
    };

    Ok(ParsedCli {
        config_path,
        action,
    })
}

fn format_help(prefix: &[String]) -> Result<String> {
    let filter = prefix.join(" ");
    let mut lines = Vec::new();
    if filter.is_empty() {
        lines.push(format!("mwan-monitoring {REVISION}"));
        lines.push("Usage: mwan-monitoring [--config PATH] <command>".to_owned());
        lines.push(String::new());
    }
    let mut matched = 0usize;
    for &(usage, detail) in COMMANDS {
        if filter.is_empty()
            || usage == filter
            || usage
                .strip_prefix(&filter)
                .is_some_and(|tail| tail.starts_with(' '))
        {
            lines.push(format!("  mwan-monitoring {usage:<26} {detail}"));
            matched += 1;
        }
    }
    ensure!(
        matched > 0,
        "unknown command \"{filter}\". Run mwan-monitoring --help"
    );
    Ok(lines.join("\n"))
}

fn load_config(config_path: Option<&Path>) -> Result<Config> {
    match config_path {
        Some(path) => Config::load(path),
        None => Config::load_default(),
    }
}

fn build_cgroup_manager(cfg: &Config) -> Result<Box<dyn CgroupManager>> {
    match cfg.platform.cgroup_mode {
        CgroupMode::Systemd => Ok(Box::new(SystemdCgroupManager::new()?)),
        CgroupMode::Procd => Ok(Box::new(ProcdCgroupManager::new()?)),
        CgroupMode::None => Ok(Box::new(NoopCgroupManager)),
    }
}

pub fn build_backends(cfg: &Config) -> Result<Backends> {
    let cgroup = build_cgroup_manager(cfg)?;

    let (wan_source, telemetry): (Box<dyn WanSource>, Option<Box<dyn TelemetrySource>>) = match cfg
        .source
        .mode
    {
        SourceMode::Static => (
            Box::new(StaticWanSource::new(cfg.source.wans.clone())),
            None,
        ),
        SourceMode::MwanDaemon => {
            #[cfg(feature = "grpc")]
            {
                let endpoint = Endpoint::from_source_config(&cfg.source)?;
                let wan = MwanDaemonSource::new(endpoint.clone(), DEFAULT_RPC_TIMEOUT)?;
                let telem = MwanTelemetry::new(endpoint, DEFAULT_RPC_TIMEOUT)?;
                (Box::new(wan), Some(Box::new(telem)))
            }
            #[cfg(not(feature = "grpc"))]
            {
                bail!(
                    "source.mode = \"mwan-daemon\" requires building mwan-monitoring with the grpc feature"
                );
            }
        }
    };

    let identity: Box<dyn ClientIdentitySource> = match cfg.platform.identity_mode {
        IdentityMode::Netlink => Box::new(NetlinkIdentitySource::new(
            cfg.traffic.internal_interfaces.clone(),
        )),
        IdentityMode::Dnsmasq => {
            let leases_path = cfg.traffic.dhcp_leases_path.clone().context(
                "platform.identity_mode = \"dnsmasq\" requires traffic.dhcp_leases_path",
            )?;
            Box::new(DnsmasqIdentitySource::new(
                leases_path,
                cfg.traffic.internal_interfaces.clone(),
            ))
        }
    };

    Ok(Backends {
        cgroup,
        wan_source,
        telemetry,
        identity,
        clock: Box::new(SystemClock),
        env: Box::new(OsPlatformEnv),
        mail: Box::new(SendmailSender::new(cfg.mail.clone())),
        otlp: Box::new(HttpOtlpExporter::new(cfg.metrics.clone())),
    })
}

pub fn check_libraries() -> Result<String> {
    let rrd = monitoring_ffi::librrd::Rrd::open()?;
    Ok(format!("librrd: {}", rrd.abi_name()))
}

fn build_traffic_watch_command(config_path: Option<&Path>) -> Result<Command> {
    #[cfg(target_os = "linux")]
    let mut cmd = Command::new("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let mut cmd = Command::new(env::current_exe().context("resolve current executable")?);

    if let Some(path) = config_path {
        cmd.arg("--config").arg(path);
    }
    cmd.args(["traffic", "watch"]);

    #[cfg(target_os = "linux")]
    monitoring_ffi::system::signal_on_parent_exit(&mut cmd, libc::SIGTERM);

    Ok(cmd)
}

fn stop_child_gracefully(child: &mut std::process::Child) -> Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    let raw_pid = i32::try_from(child.id()).context("child PID exceeds i32")?;
    if let Some(pid) = Pid::from_raw(raw_pid) {
        let _ = kill_process(pid, Signal::TERM);
    }
    for _ in 0..CHILD_STOP_WAIT_TICKS {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    Ok(())
}

fn supervise_traffic_child(config_path: Option<PathBuf>) -> Result<()> {
    'supervise: while running() {
        let mut cmd = build_traffic_watch_command(config_path.as_deref())?;
        let mut child = cmd.spawn().context("start traffic collector child")?;

        while running() {
            if let Some(status) = child.try_wait()? {
                // A clean exit (such as `traffic restart`) must respawn immediately
                // before the 30-second conntrack counter checkpoint expires.
                if status.success() {
                    continue 'supervise;
                }
                eprintln!("traffic collector exited with {status}");
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }

        if !running() {
            stop_child_gracefully(&mut child)?;
            return Ok(());
        }

        for _ in 0..TRAFFIC_CRASH_BACKOFF_SECS {
            if !running() {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
    }
    Ok(())
}

fn read_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|raw| raw.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned())
}

fn detect_core_count(ring: Option<&RingBuffer>) -> usize {
    if let Some(latest) = ring.and_then(RingBuffer::latest)
        && !latest.core_cpu_pct.is_empty()
    {
        return latest.core_cpu_pct.len();
    }
    if let Ok(raw) = fs::read_to_string("/proc/stat")
        && let Ok(stat) = crate::core::loss::history::parse_proc_stat(&raw)
        && !stat.cores.is_empty()
    {
        return stat.cores.len();
    }
    thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
}

fn load_top_talkers(
    cfg: &Config,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> BTreeMap<String, WanTopTalkers> {
    if !cfg.traffic.enabled {
        return BTreeMap::new();
    }
    match traffic_history::Store::open(
        cfg.storage.traffic_dir(),
        &cfg.storage.runtime_dir,
        cfg.traffic.max_link_mbps,
    ) {
        Ok(store) => traffic_reports::per_wan_top_talkers(&store, start, end, TOP_TALKERS_LIMIT),
        Err(err) => {
            eprintln!("top talkers unavailable: {err:#}");
            BTreeMap::new()
        }
    }
}

fn load_device_traffic(
    cfg: &Config,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> BTreeMap<String, WanDeviceTraffic> {
    if !cfg.traffic.enabled {
        return BTreeMap::new();
    }
    match traffic_history::Store::open(
        cfg.storage.traffic_dir(),
        &cfg.storage.runtime_dir,
        cfg.traffic.max_link_mbps,
    ) {
        Ok(store) => {
            let enricher = default_enricher();
            traffic_reports::per_wan_device_traffic(
                &store,
                start,
                end,
                TOP_TALKERS_LIMIT,
                enricher.as_ref(),
            )
        }
        Err(err) => {
            eprintln!("device traffic unavailable: {err:#}");
            BTreeMap::new()
        }
    }
}

fn build_record_request(
    minute: &MinuteStats,
    providers: &[ProviderInfo],
    cfg: &Config,
    ring: &RingBuffer,
    daemon: Option<&DaemonSnapshot>,
) -> (RecordRequest, BTreeMap<String, (u64, u64)>) {
    let minute_start = minute.minute;
    let minute_end = minute_start + ChronoDuration::seconds(60);

    let gateway_labels: BTreeSet<&str> = cfg
        .probe
        .targets
        .iter()
        .filter(|target| target.kind == ProbeTargetKind::Gateway)
        .map(|target| target.label.as_str())
        .collect();
    let external_labels: BTreeSet<&str> = cfg
        .probe
        .targets
        .iter()
        .filter(|target| target.kind == ProbeTargetKind::External)
        .map(|target| target.label.as_str())
        .collect();

    let mut wans = BTreeMap::new();
    let mut wan_drops = BTreeMap::new();

    for provider in providers {
        let mut gw4 = TargetStats::default();
        let mut gw6 = TargetStats::default();
        let mut ext4 = TargetStats::default();
        let mut ext6 = TargetStats::default();

        for (key, &stats) in &minute.targets {
            if key.internal || key.wan != provider.name {
                continue;
            }
            if gateway_labels.contains(key.label.as_str()) {
                if key.v6 {
                    gw6.merge(stats);
                } else {
                    gw4.merge(stats);
                }
            } else if external_labels.contains(key.label.as_str()) {
                if key.v6 {
                    ext6.merge(stats);
                } else {
                    ext4.merge(stats);
                }
            }
        }

        let iface_delta = ring.interface_delta(&provider.interface_name, minute_start, minute_end);
        let (rx_bps, tx_bps, drops) = match iface_delta {
            Some(delta) => {
                let total_drops = delta.total_drops();
                let total_packets = delta.rx_packets.saturating_add(delta.tx_packets);
                wan_drops.insert(provider.name.clone(), (total_drops, total_packets));
                (
                    Some((delta.rx_bytes as f64) * 8.0 / 60.0),
                    Some((delta.tx_bytes as f64) * 8.0 / 60.0),
                    Some(total_drops as f64),
                )
            }
            None => (None, None, None),
        };

        wans.insert(
            provider.name.clone(),
            WanSample {
                rx_bps,
                tx_bps,
                gw4_loss: gw4.loss_percent(),
                gw6_loss: gw6.loss_percent(),
                ext4_loss: ext4.loss_percent(),
                ext6_loss: ext6.loss_percent(),
                gw4_rtt: gw4.avg_rtt_us().map(|us| us / 1000.0),
                gw6_rtt: gw6.avg_rtt_us().map(|us| us / 1000.0),
                ext4_rtt: ext4.avg_rtt_us().map(|us| us / 1000.0),
                ext6_rtt: ext6.avg_rtt_us().map(|us| us / 1000.0),
                drops,
            },
        );
    }

    let (overall_cpu, core_cpu, mem_used) = ring.minute_averages(minute_end);
    let host = if core_cpu.is_empty() {
        None
    } else {
        Some(HostSample {
            overall_cpu,
            core_cpu,
            mem_used,
        })
    };

    let dns_fail_pct = (minute.dns.attempts > 0)
        .then(|| 100.0 * f64::from(minute.dns.failures) / f64::from(minute.dns.attempts));
    let dns = Some(DnsSample {
        fail_pct: dns_fail_pct,
        udp_drops: Some(minute.dns.udp_drops as f64),
        send_errors: Some(minute.dns.send_errors as f64),
    });
    let system = ring.minute_system_averages(minute_end);
    let otlp = if cfg.metrics.active_otlp_endpoint().is_some() {
        let probes = minute
            .targets
            .iter()
            .filter(|(k, _)| k.kind == ProbeKind::Fresh)
            .map(|(k, s)| OtlpProbeMetric {
                wan: k.wan.clone(),
                target: k.label.clone(),
                ip_family: if k.v6 { "ipv6" } else { "ipv4" }.to_owned(),
                internal: k.internal,
                loss_ratio: s.loss_percent().map(|pct| pct / 100.0),
                rtt_avg_ms: s.avg_rtt_us().map(|us| us / 1000.0),
                rtt_min_ms: s.min_rtt_ms(),
                rtt_max_ms: s.max_rtt_ms(),
                sent: s.sent,
                lost: s.lost,
                not_sent: s.not_sent,
                failed: s.probe_failed,
            })
            .collect();
        let latest = ring.latest();
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|s| s.trim().to_owned())
            .unwrap_or_default();
        Some(OtlpMinuteBatch {
            timestamp_secs: minute_end.timestamp(),
            hostname,
            probes,
            wans: wans.clone(),
            host: host.clone(),
            system,
            dns,
            dns_attempts: minute.dns.attempts,
            dns_failures: minute.dns.failures,
            conntrack_count: latest.map(|s| s.conntrack_count),
            softnet_drops: latest.map(|s| s.softnet_drops),
            device_traffic: Vec::new(),
        })
    } else {
        None
    };

    let req = RecordRequest {
        timestamp: minute_end.timestamp(),
        wans,
        host,
        system,
        dns,
        daemon: daemon.cloned(),
        otlp,
    };
    (req, wan_drops)
}

fn enqueue_prepared_report(
    queue: &mut PendingQueue,
    state_dir: &Path,
    id: &str,
    now: DateTime<Utc>,
    to_override: Option<String>,
    prepared: PreparedEmail,
) -> Result<()> {
    let pending_dir = state_dir.join(PENDING_DIR_NAME).join(id);
    fs::create_dir_all(&pending_dir)
        .with_context(|| format!("create pending report dir {}", pending_dir.display()))?;

    let mut persisted_files = Vec::with_capacity(prepared.files.len());
    for file in &prepared.files {
        if let Some(name) = file.file_name() {
            let dest = pending_dir.join(name);
            if file != &dest {
                fs::copy(file, &dest).with_context(|| {
                    format!(
                        "persist attachment {} -> {}",
                        file.display(),
                        dest.display()
                    )
                })?;
            }
            persisted_files.push(dest);
        }
    }

    queue.enqueue(PendingReport {
        id: id.to_owned(),
        created_at: now,
        subject: prepared.subject,
        to_override,
        blocks: prepared.blocks,
        files: persisted_files,
        attempts: 0,
        next_retry_at: now,
    })
}

fn drain_pending_queue(cfg: &Config, now: DateTime<Utc>, gate: DeliveryGate) {
    let due_reports = match PendingQueue::with_lock(&cfg.storage.state_dir, |queue| {
        if let Err(err) = queue.reset_backoff_on_recovery(now, gate) {
            eprintln!("failed to update pending queue delivery gate: {err:#}");
        }
        Ok(queue
            .due_reports(now, gate)
            .into_iter()
            .cloned()
            .collect::<Vec<_>>())
    }) {
        Ok(reports) => reports,
        Err(err) => {
            eprintln!("failed to read pending queue: {err:#}");
            return;
        }
    };

    for report in due_reports {
        let id = report.id.clone();
        // Release the queue lock before network delivery so external summary-email
        // invocations can enqueue without waiting on SMTP timeouts.
        match mail::send(
            &cfg.mail,
            report.to_override.as_deref(),
            &report.subject,
            &report.blocks,
            &report.files,
        ) {
            Ok(()) => {
                if let Err(err) = PendingQueue::with_lock(&cfg.storage.state_dir, |queue| {
                    queue.mark_succeeded(&id)
                }) {
                    eprintln!("failed to clear delivered report {id}: {err:#}");
                }
                let pending_dir = cfg.storage.state_dir.join(PENDING_DIR_NAME).join(&id);
                let _ = fs::remove_dir_all(pending_dir);
            }
            Err(err) => {
                eprintln!("pending report {id} delivery failed: {err:#}");
                if let Err(mark_err) = PendingQueue::with_lock(&cfg.storage.state_dir, |queue| {
                    queue.mark_failed(&id, now)
                }) {
                    eprintln!("failed to record retry backoff for {id}: {mark_err:#}");
                }
            }
        }
    }
}

fn deliver_or_queue_incident(
    cfg: &Config,
    config_path: Option<&Path>,
    gate: DeliveryGate,
    req: &IncidentRequest,
    now: DateTime<Utc>,
) {
    if gate.can_deliver() {
        match worker::spawn_task("incident", config_path, req) {
            Ok(()) => return,
            Err(err) => {
                eprintln!("incident report worker failed; queueing for retry: {err:#}");
            }
        }
    }

    let id = format!("incident-{}", now.timestamp());
    let work_dir = cfg.storage.state_dir.join(PENDING_DIR_NAME).join(&id);
    let usage_path = cfg.storage.state_dir.join(USAGE_FILENAME);
    let prepared = (|| -> Result<PreparedEmail> {
        let rrd = RrdStore::open(&cfg.storage.rrd_dir)?;
        let usage = load_usage_store(&usage_path, &cfg.alerts.timezone)?;
        let input = ReportInput {
            wans: &req.wans,
            rrd: &rrd,
            usage: &usage,
            top_talkers: &req.top_talkers,
            daemon: req.daemon.as_ref(),
            core_count: req.core_count,
            range: req.range,
        };
        let email_bytes = build_incident_report(&req.notice, &input)?;
        materialize_email(email_bytes, &work_dir)
    })();

    match prepared {
        Ok(email) => {
            if let Err(err) = PendingQueue::with_lock(&cfg.storage.state_dir, |queue| {
                enqueue_prepared_report(
                    queue,
                    &cfg.storage.state_dir,
                    &id,
                    now,
                    req.to_override.clone(),
                    email,
                )
            }) {
                eprintln!("failed to enqueue incident report {id}: {err:#}");
            }
        }
        Err(err) => {
            eprintln!("failed to build queued incident report {id}: {err:#}");
        }
    }
}

pub fn run_watch(cfg: &Config, config_path: Option<&Path>, backends: Backends) -> Result<()> {
    run_watch_with_hooks(cfg, config_path, backends, &DefaultReportHooks)
}

/// Run the monitoring watch loop with custom `ReportHooks` for daily summary composition.
pub fn run_watch_with_hooks(
    cfg: &Config,
    config_path: Option<&Path>,
    mut backends: Backends,
    _hooks: &dyn ReportHooks,
) -> Result<()> {
    backends.cgroup.confine(cfg.limits.monitor_bytes())?;
    backends.cgroup.join(Subgroup::LossWatch, &cfg.limits)?;

    let mut probe_status = WorkerStatus {
        pid: std::process::id(),
        revision: REVISION.to_owned(),
        iterations: 0,
        errors: 0,
    };
    write_worker_status(&cfg.storage.runtime_dir, "probe", &probe_status)?;

    let traffic_supervisor = if cfg.traffic.enabled {
        let cfg_path_owned = config_path.map(Path::to_path_buf);
        let handle = thread::Builder::new()
            .name("traffic-supervisor".to_owned())
            .spawn(move || {
                let result = supervise_traffic_child(cfg_path_owned);
                if result.is_err() {
                    request_shutdown();
                }
                result
            })
            .context("spawn traffic supervisor thread")?;
        Some(handle)
    } else {
        None
    };

    let watch_result = run_watch_loop(cfg, config_path, &mut backends, &mut probe_status);
    request_shutdown();

    if let Some(handle) = traffic_supervisor {
        handle
            .join()
            .map_err(|_| anyhow::anyhow!("traffic supervisor thread panicked"))??;
    }

    watch_result
}

fn run_watch_loop(
    cfg: &Config,
    config_path: Option<&Path>,
    backends: &mut Backends,
    probe_status: &mut WorkerStatus,
) -> Result<()> {
    let started_at = Utc::now();
    let boot_id = read_boot_id();
    let usage_path = cfg.storage.state_dir.join(USAGE_FILENAME);

    let mut sampler = Sampler::new();
    let mut ring = RingBuffer::default();
    let mut prober = MultiWanProber::new(cfg.probe.clone())?;
    let mut incident_tracker =
        IncidentTracker::new(cfg.alerts.clone(), started_at).with_slow_ms(cfg.probe.slow_ms);
    // A restart must not drop an open incident, because its "opened" report then never
    // receives a "recovered" report.
    if let Some(notice) = storage::load_open_incident(&cfg.storage.state_dir)? {
        incident_tracker = incident_tracker.resume(&notice);
    }
    let mut usage_store = load_usage_store(&usage_path, &cfg.alerts.timezone)?;
    let mut daily_state = storage::load_daily_state(&cfg.storage.state_dir)?;
    daily_state.record_boot(&boot_id, started_at.timestamp());
    if let Err(err) = storage::store_daily_state(&cfg.storage.state_dir, &daily_state) {
        eprintln!("failed to save initial daily state: {err:#}");
    }

    let mut providers = match backends.wan_source.providers() {
        Ok(list) => list,
        Err(err) => {
            eprintln!("initial WAN provider poll failed: {err:#}");
            Vec::new()
        }
    };
    prober.update_providers(providers.clone());

    let mut latest_daemon: Option<DaemonSnapshot> = None;
    let poll_interval = Duration::from_secs(cfg.source.poll_interval_secs);
    let tick_interval = Duration::from_millis(cfg.probe.interval_ms);
    let mut next_source_poll = Instant::now();
    let mut last_checkpoint = Instant::now();
    let checkpoint_interval = Duration::from_secs(cfg.storage.checkpoint_interval_secs.max(60));
    let mut usage_dirty = false;
    let mut incident_started_at: Option<i64> = None;

    while running() {
        let tick_start = Instant::now();
        let now = Utc::now();

        if tick_start >= next_source_poll {
            match backends.wan_source.providers() {
                Ok(updated) => {
                    if updated != providers {
                        providers = updated;
                        prober.update_providers(providers.clone());
                    }
                }
                Err(err) => {
                    probe_status.errors = probe_status.errors.saturating_add(1);
                    eprintln!("WAN provider poll failed: {err:#}");
                }
            }

            if let Some(telemetry) = &mut backends.telemetry {
                match telemetry.poll_telemetry() {
                    Ok(Some(snapshot)) => latest_daemon = Some(snapshot),
                    Ok(None) => {}
                    Err(err) => {
                        probe_status.errors = probe_status.errors.saturating_add(1);
                        eprintln!("telemetry poll failed: {err:#}");
                    }
                }
            }

            next_source_poll = tick_start + poll_interval;
        }

        let monitored_ifaces: Vec<String> = providers
            .iter()
            .map(|provider| provider.interface_name.clone())
            .collect();
        match sampler.sample(now, &monitored_ifaces) {
            Ok(sample) => ring.push(sample),
            Err(err) => {
                probe_status.errors = probe_status.errors.saturating_add(1);
                eprintln!("host sampler failed: {err:#}");
            }
        }

        if let Err(err) = prober.dispatch_tick(now) {
            probe_status.errors = probe_status.errors.saturating_add(1);
            eprintln!("probe dispatch failed: {err:#}");
        }

        let tick_deadline = tick_start + tick_interval;
        while running() {
            let remaining = tick_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let slice = remaining.min(Duration::from_millis(100));
            if let Err(err) = prober.poll(slice) {
                probe_status.errors = probe_status.errors.saturating_add(1);
                eprintln!("probe poll failed: {err:#}");
                break;
            }
        }

        probe_status.iterations = probe_status.iterations.saturating_add(1);
        if let Err(err) = write_worker_status(&cfg.storage.runtime_dir, "probe", probe_status) {
            eprintln!("failed to publish probe worker status: {err:#}");
        }

        let flush_now = Utc::now();
        let completed = prober.flush_completed_minutes(flush_now);
        for minute in completed {
            let (record_req, wan_drops) =
                build_record_request(&minute, &providers, cfg, &ring, latest_daemon.as_ref());

            if let Err(err) = worker::spawn_task("record", config_path, &record_req) {
                probe_status.errors = probe_status.errors.saturating_add(1);
                eprintln!("report worker record failed: {err:#}");
            }

            if let Some(latest_sample) = ring.latest() {
                let mut usage_changed = false;
                for provider in &providers {
                    if let Some(counters) = latest_sample.interfaces.get(&provider.interface_name) {
                        match usage_store.record(
                            &provider.name,
                            &provider.interface_name,
                            &boot_id,
                            flush_now,
                            counters.rx_bytes,
                            counters.tx_bytes,
                        ) {
                            Ok(_) => usage_changed = true,
                            Err(err) => {
                                eprintln!("usage record failed for {}: {err:#}", provider.name)
                            }
                        }
                    }
                }
                if usage_changed {
                    usage_dirty = true;
                }
            }

            let gate = DeliveryGate::from_minute_with_config(&minute, &cfg.probe);

            let wan_names: Vec<String> = providers.iter().map(|p| p.name.clone()).collect();
            let core_count = detect_core_count(Some(&ring));

            let notice = incident_tracker.evaluate_minute(
                flush_now,
                &minute,
                &wan_drops,
                latest_daemon.as_ref(),
            );
            let incident_opened = notice
                .as_ref()
                .is_some_and(|n| n.kind == IncidentNoticeKind::Opened);
            if incident_opened {
                incident_started_at = Some(flush_now.timestamp());
            }
            let incident_duration_mins = incident_started_at
                .map(|start| (flush_now.timestamp() - start).max(0) / 60)
                .unwrap_or(0);
            if notice
                .as_ref()
                .is_some_and(|n| n.kind == IncidentNoticeKind::Recovered)
            {
                incident_started_at = None;
            }

            let total_iface_drops: u64 = wan_drops
                .values()
                .fold(0u64, |sum, (drops, _)| sum.saturating_add(*drops));
            let router_counters = RouterCounters {
                interface_drops: total_iface_drops,
                dns_udp_drops: minute.dns.udp_drops,
                udp_send_errors: minute.dns.send_errors,
            };
            if let Err(err) = journal::record_minute(
                cfg.storage.journal_dir(),
                &minute,
                router_counters,
                incident_opened,
                incident_duration_mins,
            ) {
                probe_status.errors = probe_status.errors.saturating_add(1);
                eprintln!("failed to append minute journal: {err:#}");
            }

            let mut urgent_flush = false;
            if let Some(notice) = &notice
                && let Err(err) = storage::store_incident_notice(&cfg.storage.state_dir, notice)
            {
                probe_status.errors = probe_status.errors.saturating_add(1);
                eprintln!("failed to store open incident state: {err:#}");
            }
            if let Some(notice) = notice
                && !wan_names.is_empty()
            {
                urgent_flush = true;
                let end_epoch = flush_now.timestamp();
                let start_epoch = end_epoch - INCIDENT_WINDOW_SECS;
                let top_talkers = load_top_talkers(
                    cfg,
                    flush_now - ChronoDuration::seconds(INCIDENT_WINDOW_SECS),
                    flush_now,
                );
                let incident_req = IncidentRequest {
                    notice,
                    wans: wan_names,
                    range: ChartRange {
                        start: start_epoch,
                        end: end_epoch,
                    },
                    core_count,
                    top_talkers,
                    daemon: latest_daemon.clone(),
                    usage_path: Some(usage_path.clone()),
                    to_override: None,
                };
                deliver_or_queue_incident(cfg, config_path, gate, &incident_req, flush_now);
            }

            if urgent_flush || last_checkpoint.elapsed() >= checkpoint_interval {
                if usage_dirty {
                    if let Err(err) = save_usage_store(&usage_store, &usage_path) {
                        eprintln!("failed to save usage store: {err:#}");
                    } else {
                        usage_dirty = false;
                    }
                }
                if let Err(err) = storage::store_daily_state(&cfg.storage.state_dir, &daily_state) {
                    eprintln!("failed to save daily state: {err:#}");
                }
                last_checkpoint = Instant::now();
            }

            drain_pending_queue(cfg, flush_now, gate);
        }
    }

    if usage_dirty && let Err(err) = save_usage_store(&usage_store, &usage_path) {
        eprintln!("failed to flush usage store on shutdown: {err:#}");
    }
    if let Err(err) = storage::store_daily_state(&cfg.storage.state_dir, &daily_state) {
        eprintln!("failed to flush daily state on shutdown: {err:#}");
    }

    Ok(())
}

pub fn run_summary_email(cfg: &Config, backends: Backends, address: Option<&str>) -> Result<()> {
    run_summary_email_with_options(
        cfg,
        backends,
        address,
        SummaryEmailOptions::default(),
        &DefaultReportHooks,
    )
}

/// Render and send a daily summary email immediately with custom `ReportHooks`.
pub fn run_summary_email_with_hooks(
    cfg: &Config,
    backends: Backends,
    address: Option<&str>,
    hooks: &dyn ReportHooks,
) -> Result<()> {
    run_summary_email_with_options(
        cfg,
        backends,
        address,
        SummaryEmailOptions::default(),
        hooks,
    )
}

/// Render and send a summary email with explicit window, alignment, queue fallback, and hooks.
pub fn run_summary_email_with_options(
    cfg: &Config,
    mut backends: Backends,
    address: Option<&str>,
    options: SummaryEmailOptions,
    hooks: &dyn ReportHooks,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    let _ = rustix::process::setpriority_process(None, 10);
    let _ = backends.cgroup.join(Subgroup::Reports, &cfg.limits);

    let now = Utc::now();
    let raw_end = now.timestamp();
    let end_epoch = if options.align_hour {
        raw_end - raw_end.rem_euclid(3600)
    } else {
        raw_end
    };
    let start_epoch = end_epoch - options.window_secs;
    let usage_path = cfg.storage.state_dir.join(USAGE_FILENAME);

    let rrd = RrdStore::open(&cfg.storage.rrd_dir)?;
    let usage = load_usage_store(&usage_path, &cfg.alerts.timezone)?;
    let daily_state = storage::load_daily_state(&cfg.storage.state_dir)?;
    let journal_summary = journal::aggregate(cfg.storage.journal_dir(), start_epoch, end_epoch)?;

    let mut wan_interfaces: BTreeMap<String, String> = BTreeMap::new();
    let mut wans: Vec<String> = match backends.wan_source.providers() {
        Ok(providers) if !providers.is_empty() => providers
            .into_iter()
            .map(|provider| {
                wan_interfaces.insert(provider.name.clone(), provider.interface_name);
                provider.name
            })
            .collect(),
        _ => usage.wans.keys().cloned().collect(),
    };
    if wans.is_empty() {
        wans = cfg
            .source
            .wans
            .iter()
            .map(|wan| {
                if let Some(iface) = &wan.interface {
                    wan_interfaces.insert(wan.name.clone(), iface.clone());
                }
                wan.name.clone()
            })
            .collect();
    }
    ensure!(
        !wans.is_empty(),
        "no WAN providers available for summary-email"
    );

    let daemon = match &mut backends.telemetry {
        Some(telemetry) => telemetry.poll_telemetry().ok().flatten(),
        None => None,
    };
    let end_dt = DateTime::from_timestamp(end_epoch, 0).unwrap_or(now);
    let start_dt = DateTime::from_timestamp(start_epoch, 0).unwrap_or(now);
    let device_traffic = load_device_traffic(cfg, start_dt, end_dt);
    let top_talkers = BTreeMap::new();
    let core_count = detect_core_count(None);

    let work_root = cfg.storage.work_dir();
    fs::create_dir_all(work_root)
        .with_context(|| format!("create report work root {}", work_root.display()))?;
    let work = tempfile::Builder::new()
        .prefix("mwan-summary-")
        .tempdir_in(work_root)?;

    let ctx = DailyReportContext {
        config: cfg,
        wans: &wans,
        wan_interfaces: &wan_interfaces,
        rrd: &rrd,
        usage: &usage,
        journal: &journal_summary,
        top_talkers: &top_talkers,
        device_traffic: &device_traffic,
        restarts: &daily_state.restarts,
        daemon: daemon.as_ref(),
        core_count,
        range: ChartRange {
            start: start_epoch,
            end: end_epoch,
        },
    };
    let email_bytes = build_daily_report_with_hooks(&ctx, hooks)?;
    let email = materialize_email(email_bytes, work.path())?;
    match mail::send(
        &cfg.mail,
        address,
        &email.subject,
        &email.blocks,
        &email.files,
    ) {
        Ok(()) => Ok(()),
        Err(err) if options.queue_on_failure => {
            eprintln!("summary-email delivery failed; queueing for retry: {err:#}");
            let id = format!("summary-{}", now.timestamp());
            PendingQueue::with_lock(&cfg.storage.state_dir, |queue| {
                enqueue_prepared_report(
                    queue,
                    &cfg.storage.state_dir,
                    &id,
                    now,
                    address.map(str::to_owned),
                    email,
                )
            })
            .context("enqueue failed summary-email for retry")?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

pub fn run_diagnostic_report(cfg: &Config, mut backends: Backends) -> Result<()> {
    let now = Utc::now();
    println!("mwan-monitoring diagnostics ({REVISION})");
    println!("Timestamp: {}", now.format("%Y-%m-%d %H:%M:%S UTC"));
    println!("Source mode: {:?}", cfg.source.mode);
    println!(
        "Platform: cgroup={:?}, identity={:?}",
        cfg.platform.cgroup_mode, cfg.platform.identity_mode
    );

    let providers = match backends.wan_source.providers() {
        Ok(list) => {
            println!("WAN providers ({}):", list.len());
            for provider in &list {
                println!(
                    "  {} ({}): link_up={} v4_healthy={} v6_healthy={}",
                    provider.name,
                    provider.interface_name,
                    provider.link_up,
                    provider.ipv4_healthy,
                    provider.ipv6_healthy
                );
            }
            list
        }
        Err(err) => {
            println!("WAN providers: unavailable ({err:#})");
            Vec::new()
        }
    };

    for name in ["probe", "traffic"] {
        match read_worker_status(&cfg.storage.runtime_dir, name) {
            Ok(Some(status)) => println!(
                "Worker {name}: pid={} revision={} iterations={} errors={}",
                status.pid, status.revision, status.iterations, status.errors
            ),
            Ok(None) => println!("Worker {name}: not running"),
            Err(err) => println!("Worker {name}: unreadable ({err:#})"),
        }
    }

    let ifaces: Vec<String> = providers.iter().map(|p| p.interface_name.clone()).collect();
    let mut sampler = Sampler::new();
    match sampler.sample(now, &ifaces) {
        Ok(sample) => {
            println!(
                "Host: cores={} mem_used={:.1}% load_1m={:.2} softnet_drops={} conntrack={}",
                sample.core_cpu_pct.len(),
                sample.mem_used_pct,
                sample.load_1m,
                sample.softnet_drops,
                sample.conntrack_count
            );
        }
        Err(err) => println!("Host sampler: unavailable ({err:#})"),
    }

    if let Some(telemetry) = &mut backends.telemetry {
        match telemetry.poll_telemetry() {
            Ok(Some(snapshot)) => {
                println!(
                    "Daemon telemetry: role={} dataplane={} forwarding_v4={:?} forwarding_v6={:?}",
                    snapshot.role,
                    snapshot.dataplane,
                    snapshot.forwarding.ipv4,
                    snapshot.forwarding.ipv6
                );
                if let Some(bgp) = &snapshot.bgp {
                    println!(
                        "  BGP: announcing={} all_established={} peers={}",
                        bgp.announcing,
                        bgp.all_established,
                        bgp.peers.len()
                    );
                }
                if let Some(card) = &snapshot.card_metrics {
                    println!(
                        "  Card: bridge={} available={} offloaded={}/{} chip_share={}% alerts={}",
                        card.bridge,
                        card.available,
                        card.dp_flows_offloaded,
                        card.dp_flows_total,
                        card.chip_share_percent,
                        card.active_alerts.len()
                    );
                }
            }
            Ok(None) => println!("Daemon telemetry: none"),
            Err(err) => println!("Daemon telemetry: unavailable ({err:#})"),
        }
    }

    Ok(())
}

pub fn run_traffic_watch(cfg: &Config, mut backends: Backends) -> Result<()> {
    backends.cgroup.join(Subgroup::Traffic, &cfg.limits)?;
    let wans = backends.wan_source.providers()?;
    traffic_collector::watch(cfg, &wans, backends.identity.as_ref())
}

pub fn run_traffic_restart(cfg: &Config) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        traffic_restart::restart_collector(&cfg.storage.runtime_dir)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        bail!("traffic restart requires Linux")
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let val = bytes as f64;
    if val >= TIB {
        format!("{:.2} TiB", val / TIB)
    } else if val >= GIB {
        format!("{:.2} GiB", val / GIB)
    } else if val >= MIB {
        format!("{:.1} MiB", val / MIB)
    } else if val >= KIB {
        format!("{:.1} KiB", val / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn run_usage(cfg: &Config) -> Result<()> {
    let usage_path = cfg.storage.state_dir.join(USAGE_FILENAME);
    let store = load_usage_store(&usage_path, &cfg.alerts.timezone)?;
    let now = Utc::now();

    if store.wans.is_empty() {
        println!("No usage history recorded.");
        return Ok(());
    }

    for (wan, entry) in &store.wans {
        println!("WAN {wan} (interface: {}):", entry.interface);
        if let Some(summary) = store.summary(wan, now)? {
            println!(
                "  Last 24h:      {} down / {} up",
                format_bytes(summary.last_24h_rx),
                format_bytes(summary.last_24h_tx)
            );
            println!(
                "  Last 7d:       {} down / {} up",
                format_bytes(summary.last_7d_rx),
                format_bytes(summary.last_7d_tx)
            );
            println!(
                "  Last 30d:      {} down / {} up",
                format_bytes(summary.last_30d_rx),
                format_bytes(summary.last_30d_tx)
            );
            println!(
                "  Month to date: {} down / {} up",
                format_bytes(summary.month_to_date_rx),
                format_bytes(summary.month_to_date_tx)
            );
        }
        println!(
            "  Buckets: {} hourly, {} daily, {} monthly",
            entry.hours.len(),
            entry.days.len(),
            entry.months.len()
        );
    }

    Ok(())
}

pub fn run(raw_args: &[String]) -> Result<()> {
    let parsed = parse_args(raw_args)?;
    match parsed.action {
        CommandAction::Version => {
            println!("mwan-monitoring {REVISION}");
            Ok(())
        }
        CommandAction::Help { prefix } => {
            println!("{}", format_help(&prefix)?);
            Ok(())
        }
        CommandAction::CheckLibraries => {
            println!("{}", check_libraries()?);
            Ok(())
        }
        CommandAction::Watch => {
            let cfg = load_config(parsed.config_path.as_deref())?;
            let backends = build_backends(&cfg)?;
            run_watch(&cfg, parsed.config_path.as_deref(), backends)
        }
        CommandAction::SummaryEmail { address, options } => {
            let cfg = load_config(parsed.config_path.as_deref())?;
            let backends = build_backends(&cfg)?;
            run_summary_email_with_options(
                &cfg,
                backends,
                address.as_deref(),
                options,
                &DefaultReportHooks,
            )
        }
        CommandAction::DiagnosticReport => {
            let cfg = load_config(parsed.config_path.as_deref())?;
            let backends = build_backends(&cfg)?;
            run_diagnostic_report(&cfg, backends)
        }
        CommandAction::TrafficWatch => {
            let cfg = load_config(parsed.config_path.as_deref())?;
            let backends = build_backends(&cfg)?;
            run_traffic_watch(&cfg, backends)
        }
        CommandAction::TrafficRestart => {
            let cfg = load_config(parsed.config_path.as_deref())?;
            run_traffic_restart(&cfg)
        }
        CommandAction::Usage => {
            let cfg = load_config(parsed.config_path.as_deref())?;
            run_usage(&cfg)
        }
        CommandAction::ReportWorker { task } => {
            let cfg = load_config(parsed.config_path.as_deref())?;
            let cgroup = build_cgroup_manager(&cfg)?;
            worker::run(&task, &cfg, cgroup.as_ref())
        }
    }
}

pub fn main() -> ExitCode {
    if let Err(err) = install_signal_handlers() {
        eprintln!("mwan-monitoring: failed to install signal handlers: {err}");
        return ExitCode::FAILURE;
    }

    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("mwan-monitoring: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    const PROFILE_MWAN_SYSTEMD: &str = r#"
[platform]
cgroup_mode = "systemd"
identity_mode = "netlink"

[source]
mode = "mwan-daemon"
socket_path = "/run/mwan/daemon.sock"
poll_interval_secs = 5

[storage]
state_dir = "/var/lib/mwan-monitoring"
runtime_dir = "/run/mwan-monitoring"
rrd_dir = "/var/lib/mwan-monitoring/rrd"

[probe]
dns_name = "one.one.one.one"
interval_ms = 1000
timeout_ms = 800
slow_ms = 250

[[probe.targets]]
label = "cloudflare"
kind = "external"
v4 = "1.1.1.1"
v6 = "2606:4700:4700::1111"

[traffic]
enabled = true
internal_interfaces = ["lan0", "vlan10"]
sample_interval_secs = 5
max_link_mbps = 10000
offload_delay_secs = 30

[alerts]
boot_grace_secs = 120
window_mins = 5
recover_secs = 60
daily_summary_hour = 8
timezone = "America/Los_Angeles"

[mail]
sendmail_path = "/usr/local/bin/sendmail"
api_key_file = "/etc/mwan/smtp2go.key"
recipients_file = "/etc/mwan/recipients.txt"
caller = "mwan-monitoring"

[limits]
monitor_mib = 128
health_mib = 32
report_mib = 48
health_cpu_max = "10000 50000"
report_cpu_max = "5000 50000"
address_cpu_max = "5000 50000"
traffic_cpu_max = "10000 50000"
"#;

    const PROFILE_STATIC_SYSTEMD: &str = r#"
[platform]
cgroup_mode = "systemd"
identity_mode = "netlink"

[source]
mode = "static"
poll_interval_secs = 5

[[source.wans]]
name = "sonic"
interface = "eth0"

[[source.wans]]
name = "backup"
interface = "eth2"

[storage]
state_dir = "/var/lib/mwan-monitoring"
runtime_dir = "/run/mwan-monitoring"
rrd_dir = "/var/lib/mwan-monitoring/rrd"

[probe]
dns_name = "dns.quad9.net"
interval_ms = 1000
timeout_ms = 800
slow_ms = 200

[[probe.targets]]
label = "quad9"
kind = "external"
v4 = "9.9.9.9"

[traffic]
enabled = true
internal_interfaces = ["eth1"]
sample_interval_secs = 5
max_link_mbps = 1000
offload_delay_secs = 15

[alerts]
boot_grace_secs = 120
window_mins = 5
recover_secs = 60
daily_summary_hour = 8
timezone = "UTC"

[mail]
sendmail_path = "/usr/local/bin/sendmail"
api_key_file = "/etc/mwan/smtp2go.key"
recipients_file = "/etc/mwan/recipients.txt"
caller = "mwan-monitoring"

[limits]
monitor_mib = 128
health_mib = 32
report_mib = 48
health_cpu_max = "10000 50000"
report_cpu_max = "5000 50000"
address_cpu_max = "5000 50000"
traffic_cpu_max = "10000 50000"
"#;

    const PROFILE_STATIC_PROCD_DNSMASQ: &str = r#"
[platform]
cgroup_mode = "procd"
identity_mode = "dnsmasq"

[source]
mode = "static"
poll_interval_secs = 5

[[source.wans]]
name = "sonic"
interface = "eth0"

[storage]
state_dir = "/etc/mwan-monitoring"
runtime_dir = "/tmp/mwan-monitoring"
rrd_dir = "/etc/mwan-monitoring/rrd"

[probe]
dns_name = "dns.quad9.net"
interval_ms = 1000
timeout_ms = 900
slow_ms = 200

[[probe.targets]]
label = "opendns"
kind = "external"
v4 = "208.67.222.222"

[traffic]
enabled = true
internal_interfaces = ["eth1"]
sample_interval_secs = 5
max_link_mbps = 1000
offload_delay_secs = 15
dhcp_leases_path = "/tmp/dhcp.leases"

[alerts]
boot_grace_secs = 90
window_mins = 5
recover_secs = 45
daily_summary_hour = 7
timezone = "America/Los_Angeles"

[mail]
sendmail_path = "/usr/local/bin/sendmail"
api_key_file = "/etc/mwan-monitoring/smtp2go.key"
recipients_file = "/etc/mwan-monitoring/recipients"
caller = "openwrt"

[limits]
monitor_mib = 96
health_mib = 32
report_mib = 48
health_cpu_max = "10000 50000"
report_cpu_max = "5000 50000"
address_cpu_max = "5000 50000"
traffic_cpu_max = "10000 50000"
"#;

    #[test]
    fn cli_parses_version_help_flags_and_subcommands() -> Result<()> {
        assert_eq!(
            parse_args(&args(&["--version"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::Version,
            }
        );
        assert_eq!(
            parse_args(&args(&["-V"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::Version,
            }
        );
        assert_eq!(
            parse_args(&args(&["--help"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::Help { prefix: Vec::new() },
            }
        );
        assert_eq!(
            parse_args(&args(&["-h"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::Help { prefix: Vec::new() },
            }
        );
        assert_eq!(
            parse_args(&args(&[]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::Help { prefix: Vec::new() },
            }
        );
        assert_eq!(
            parse_args(&args(&["--check-libraries"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::CheckLibraries,
            }
        );
        assert_eq!(
            parse_args(&args(&["--config", "/tmp/a.toml", "watch"]))?,
            ParsedCli {
                config_path: Some(PathBuf::from("/tmp/a.toml")),
                action: CommandAction::Watch,
            }
        );
        assert_eq!(
            parse_args(&args(&["--config=/tmp/b.toml", "summary-email", "a@b.com"]))?,
            ParsedCli {
                config_path: Some(PathBuf::from("/tmp/b.toml")),
                action: CommandAction::SummaryEmail {
                    address: Some("a@b.com".to_owned()),
                    options: SummaryEmailOptions::default(),
                },
            }
        );
        assert_eq!(
            parse_args(&args(&["summary-email"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::SummaryEmail {
                    address: None,
                    options: SummaryEmailOptions::default(),
                },
            }
        );
        assert_eq!(
            parse_args(&args(&["diagnostic-report"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::DiagnosticReport,
            }
        );
        assert_eq!(
            parse_args(&args(&["traffic", "watch"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::TrafficWatch,
            }
        );
        assert_eq!(
            parse_args(&args(&["traffic", "restart"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::TrafficRestart,
            }
        );
        assert_eq!(
            parse_args(&args(&["usage"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::Usage,
            }
        );
        assert_eq!(
            parse_args(&args(&[
                "--config",
                "/etc/x.toml",
                "--report-worker",
                "daily"
            ]))?,
            ParsedCli {
                config_path: Some(PathBuf::from("/etc/x.toml")),
                action: CommandAction::ReportWorker {
                    task: "daily".to_owned(),
                },
            }
        );
        Ok(())
    }

    #[test]
    fn cli_rejects_unknown_commands_and_missing_flag_values() {
        assert!(parse_args(&args(&["unknown"])).is_err());
        assert!(parse_args(&args(&["traffic", "bogus"])).is_err());
        assert!(parse_args(&args(&["--config"])).is_err());
        assert!(parse_args(&args(&["--config="])).is_err());
        assert!(parse_args(&args(&["--report-worker"])).is_err());
    }

    #[test]
    fn cli_dispatch_handles_version_help_check_libraries_and_missing_config() -> Result<()> {
        run(&args(&["--version"]))?;
        run(&args(&["--help"]))?;
        run(&args(&["traffic", "--help"]))?;
        run(&args(&["--check-libraries"]))?;
        assert!(run(&args(&["bogus-command"])).is_err());

        let dir = tempfile::tempdir()?;
        let missing = dir.path().join("does-not-exist.toml");
        let missing_str = missing.to_string_lossy().into_owned();
        let err = run(&args(&["--config", &missing_str, "usage"]));
        assert!(err.is_err());
        Ok(())
    }

    #[test]
    fn child_commands_forward_config_flag_when_specified() -> Result<()> {
        let cfg_path = Path::new("/etc/mwan/custom.toml");

        let traffic_with = build_traffic_watch_command(Some(cfg_path))?;
        let traffic_args: Vec<&str> = traffic_with
            .get_args()
            .filter_map(|arg| arg.to_str())
            .collect();
        assert_eq!(
            traffic_args,
            vec!["--config", "/etc/mwan/custom.toml", "traffic", "watch"]
        );

        let traffic_without = build_traffic_watch_command(None)?;
        let traffic_args_no_cfg: Vec<&str> = traffic_without
            .get_args()
            .filter_map(|arg| arg.to_str())
            .collect();
        assert_eq!(traffic_args_no_cfg, vec!["traffic", "watch"]);

        let worker_with = worker::build_worker_command("record", Some(cfg_path))?;
        let worker_args: Vec<&str> = worker_with
            .get_args()
            .filter_map(|arg| arg.to_str())
            .collect();
        assert_eq!(
            worker_args,
            vec![
                "--config",
                "/etc/mwan/custom.toml",
                "--report-worker",
                "record"
            ]
        );

        let worker_without = worker::build_worker_command("daily", None)?;
        let worker_args_no_cfg: Vec<&str> = worker_without
            .get_args()
            .filter_map(|arg| arg.to_str())
            .collect();
        assert_eq!(worker_args_no_cfg, vec!["--report-worker", "daily"]);
        Ok(())
    }

    #[cfg(feature = "grpc")]
    #[test]
    fn build_backends_wires_mwan_systemd_profile() -> Result<()> {
        let cfg = Config::parse_str(PROFILE_MWAN_SYSTEMD)?;
        let backends = build_backends(&cfg)?;
        assert!(backends.telemetry.is_some());
        Ok(())
    }

    #[cfg(not(feature = "grpc"))]
    #[test]
    fn mwan_systemd_profile_requires_grpc_feature() {
        assert!(Config::parse_str(PROFILE_MWAN_SYSTEMD).is_err());
    }

    #[test]
    fn build_backends_wires_static_systemd_profile() -> Result<()> {
        let cfg = Config::parse_str(PROFILE_STATIC_SYSTEMD)?;
        let mut backends = build_backends(&cfg)?;
        assert!(backends.telemetry.is_none());
        let providers = backends.wan_source.providers()?;
        assert_eq!(providers.len(), 2);
        assert_eq!(providers[0].name, "sonic");
        assert_eq!(providers[0].interface_name, "eth0");
        assert_eq!(providers[1].name, "backup");
        assert_eq!(providers[1].interface_name, "eth2");
        Ok(())
    }

    #[test]
    fn build_backends_wires_static_procd_dnsmasq_profile() -> Result<()> {
        let cfg = Config::parse_str(PROFILE_STATIC_PROCD_DNSMASQ)?;
        let mut backends = build_backends(&cfg)?;
        assert!(backends.telemetry.is_none());
        let providers = backends.wan_source.providers()?;
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].name, "sonic");
        assert_eq!(providers[0].interface_name, "eth0");
        Ok(())
    }

    #[test]
    fn summary_email_parses_window_align_queue_and_address() -> Result<()> {
        assert_eq!(parse_window_secs("30m")?, 1800);
        assert_eq!(parse_window_secs("12h")?, 12 * 3600);
        assert_eq!(parse_window_secs("24h")?, 24 * 3600);
        assert_eq!(parse_window_secs("7d")?, 7 * 86_400);
        assert!(parse_window_secs("0h").is_err());
        assert!(parse_window_secs("-5m").is_err());
        assert!(parse_window_secs("24").is_err());
        assert!(parse_window_secs("").is_err());

        assert_eq!(
            parse_args(&args(&[
                "summary-email",
                "--window",
                "7d",
                "--align-hour",
                "--queue-on-failure",
                "ops@example.com",
            ]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::SummaryEmail {
                    address: Some("ops@example.com".to_owned()),
                    options: SummaryEmailOptions {
                        window_secs: 7 * 86_400,
                        align_hour: true,
                        queue_on_failure: true,
                    },
                },
            }
        );

        assert_eq!(
            parse_args(&args(&["summary-email", "--window=12h"]))?,
            ParsedCli {
                config_path: None,
                action: CommandAction::SummaryEmail {
                    address: None,
                    options: SummaryEmailOptions {
                        window_secs: 12 * 3600,
                        align_hour: false,
                        queue_on_failure: false,
                    },
                },
            }
        );

        assert!(parse_args(&args(&["summary-email", "--window"])).is_err());
        assert!(parse_args(&args(&["summary-email", "--bogus"])).is_err());
        assert!(parse_args(&args(&["summary-email", "a@b.com", "c@d.com"])).is_err());
        Ok(())
    }
}
