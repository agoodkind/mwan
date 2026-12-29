//! Platform-agnostic daily summary and incident email report builders.

pub mod worker;

use crate::config::Config;
use crate::config::DailySection;
use crate::config::ProbeTargetKind;
use crate::config::UsageTableStyle;
use crate::loss::graph;
use crate::loss::graph::ChartRange;
use crate::loss::graph::DeviceTrafficSeries;
use crate::loss::graph::PingStripRow;
use crate::loss::graph::RenderedChart;
use crate::loss::incident::GatewayFault;
use crate::loss::incident::IncidentNotice;
use crate::loss::incident::IncidentNoticeKind;
use crate::loss::journal::DailyJournalSummary;
use crate::loss::journal::JournalPathKey;
use crate::loss::rrd;
use crate::loss::usage;
use crate::loss::usage::UsageStore;
use crate::mail;
use crate::platform::DaemonSnapshot;
use crate::platform::ForwardingState;
use crate::traffic::reports::ClientSummary;
use crate::traffic::reports::Coverage;
use crate::traffic::reports::DeviceSummary;
use crate::traffic::reports::WanDeviceTraffic;
use crate::traffic::reports::WanTopTalkers;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::DateTime;
use chrono::Utc;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

const KIB: f64 = 1024.0;
const MIB: f64 = 1024.0 * 1024.0;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
const NANOS_PER_SECOND: i64 = 1_000_000_000;

/// Smallest share of a report window, in percent, that the top talkers table must miss
/// before the report states its coverage.
const COVERAGE_NOTE_PERCENT: i64 = 1;

/// Rendered email subject, structured content blocks, and attached file paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedEmail {
    pub subject: String,
    pub blocks: Vec<mail::Block>,
    pub files: Vec<PathBuf>,
}

/// Shared data inputs for daily summary and incident report generation.
pub struct ReportInput<'a> {
    pub wans: &'a [String],
    pub rrd: &'a rrd::Store,
    pub usage: &'a UsageStore,
    pub top_talkers: &'a BTreeMap<String, WanTopTalkers>,
    pub daemon: Option<&'a DaemonSnapshot>,
    pub core_count: usize,
    pub range: ChartRange,
    pub work_dir: &'a Path,
}

/// Full context passed to composable daily summary section builders and `ReportHooks`.
pub struct DailyReportContext<'a> {
    pub config: &'a Config,
    pub wans: &'a [String],
    pub wan_interfaces: &'a BTreeMap<String, String>,
    pub rrd: &'a rrd::Store,
    pub usage: &'a UsageStore,
    pub journal: &'a DailyJournalSummary,
    pub top_talkers: &'a BTreeMap<String, WanTopTalkers>,
    pub device_traffic: &'a BTreeMap<String, WanDeviceTraffic>,
    pub restarts: &'a [i64],
    pub daemon: Option<&'a DaemonSnapshot>,
    pub core_count: usize,
    pub range: ChartRange,
    pub work_dir: &'a Path,
}

/// Extension hooks allowing embedded callers to customize or extend daily summary emails.
pub trait ReportHooks {
    /// Optionally replace the entire daily report composition with a custom builder.
    fn compose_daily(&self, _ctx: &DailyReportContext<'_>) -> Option<Result<PreparedEmail>> {
        None
    }

    /// Optionally append host-specific blocks after the configured `daily_report.sections`.
    fn extra_daily_blocks(&self, _ctx: &DailyReportContext<'_>) -> Result<Vec<mail::Block>> {
        Ok(Vec::new())
    }
}

/// Default empty `ReportHooks` implementation used by standalone `mwan-monitoring`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultReportHooks;

impl ReportHooks for DefaultReportHooks {}

/// Format the daily summary subject using `daily_report.subject_prefix` and `alerts.timezone`.
pub fn daily_subject(ctx: &DailyReportContext<'_>) -> String {
    let end_utc = utc_from_epoch(ctx.range.end);
    let tz = &ctx.config.alerts.timezone;
    let zone = usage::local_zone_abbrev(end_utc, tz).unwrap_or("UTC");
    let local_date = usage::local_datetime(end_utc, tz)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|_| end_utc.format("%Y-%m-%d").to_string());
    if let Some(prefix) = ctx
        .config
        .daily_report
        .subject_prefix
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        format!("{prefix} {local_date}")
    } else {
        format!("Daily network summary ({local_date} {zone})")
    }
}

/// Build the local-timezone daily summary heading text block.
pub fn daily_header_block(ctx: &DailyReportContext<'_>) -> mail::Block {
    let end_utc = utc_from_epoch(ctx.range.end);
    let tz = &ctx.config.alerts.timezone;
    let zone = usage::local_zone_abbrev(end_utc, tz).unwrap_or("UTC");
    let end_local = usage::local_datetime(end_utc, tz)
        .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|_| end_utc.format("%Y-%m-%d %H:%M").to_string());
    if ctx.wans.len() == 1 {
        mail::Block::text(&format!("DAILY SUMMARY\nThrough {end_local} {zone}"))
    } else {
        mail::Block::text(&format!(
            "DAILY SUMMARY\nThrough {end_local} {zone}\nMonitored WANs: {}",
            ctx.wans.join(", ")
        ))
    }
}

fn format_comma_u64(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn host_prefix<'a>(ctx: &DailyReportContext<'a>) -> &'a str {
    ctx.config
        .daily_report
        .host_label
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Host")
}

/// Render per-WAN ping latency and packet loss strip charts from the minute journal.
///
/// Falls back gracefully if the journal has not yet recorded ping paths.
pub fn append_ping_strip_section(
    ctx: &DailyReportContext<'_>,
    blocks: &mut Vec<mail::Block>,
    files: &mut Vec<PathBuf>,
) -> Result<()> {
    if ctx.journal.paths.is_empty() {
        return Ok(());
    }
    let tz = &ctx.config.alerts.timezone;
    let mut target_order: Vec<(String, bool)> = Vec::new();
    for target in &ctx.config.probe.targets {
        if target.kind == ProbeTargetKind::Gateway {
            target_order.push((target.label.clone(), false));
        }
    }
    for target in &ctx.config.probe.targets {
        if target.kind == ProbeTargetKind::External {
            target_order.push((target.label.clone(), false));
        }
    }
    for target in &ctx.config.probe.targets {
        if target.kind == ProbeTargetKind::Internal {
            target_order.push((target.label.clone(), true));
        }
    }

    let multi_wan = ctx.wans.len() > 1;
    for (wan_idx, wan) in ctx.wans.iter().enumerate() {
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();

        for (label, internal) in &target_order {
            if *internal && wan_idx > 0 {
                continue;
            }
            for v6 in [false, true] {
                let lookup_wan = if *internal { "" } else { wan.as_str() };
                let key = JournalPathKey {
                    wan: lookup_wan.to_owned(),
                    label: label.clone(),
                    v6,
                    internal: *internal,
                };
                if let Some(&totals) = ctx.journal.paths.get(&key) {
                    let points = ctx.journal.series.get(&key).cloned().unwrap_or_default();
                    rows.push(PingStripRow {
                        label: key.display_label(),
                        internal: key.internal,
                        totals,
                        points,
                    });
                    seen.insert(key);
                }
            }
        }

        for (key, &totals) in &ctx.journal.paths {
            if seen.contains(key) {
                continue;
            }
            let belongs = if key.internal {
                wan_idx == 0
            } else {
                key.wan == *wan
            };
            if belongs {
                let points = ctx.journal.series.get(key).cloned().unwrap_or_default();
                rows.push(PingStripRow {
                    label: key.display_label(),
                    internal: key.internal,
                    totals,
                    points,
                });
            }
        }

        if rows.is_empty() {
            continue;
        }
        let title = if multi_wan {
            format!("Ping latency and packet loss: {wan}")
        } else {
            "Ping latency and packet loss".to_owned()
        };
        let filename = if multi_wan {
            format!("ping-strip-{wan_idx}.png")
        } else {
            "loss.png".to_owned()
        };
        let dns_slice = if wan_idx == 0 {
            ctx.journal.dns_drops.as_slice()
        } else {
            &[]
        };
        let chart = graph::render_ping_strip(
            &title,
            &rows,
            dns_slice,
            ctx.range,
            tz,
            &ctx.work_dir.join(filename),
        )?;
        push_chart(blocks, files, chart)?;
    }
    Ok(())
}

/// Build the `Incident summary` table from minute journal totals.
pub fn incident_summary_block(journal: &DailyJournalSummary) -> mail::Block {
    mail::Block::table(
        "Incident summary",
        &["Incidents", "Affected", "Longest incident"],
        vec![vec![
            journal.incidents.to_string(),
            format!("{} min", journal.affected),
            format!("{} min", journal.longest_incident_minutes),
        ]],
    )
}

/// Build the `Monitoring gaps` table when any probe path had unsent probes or probe errors.
pub fn monitoring_gaps_block(journal: &DailyJournalSummary) -> Option<mail::Block> {
    let rows: Vec<Vec<String>> = journal
        .paths
        .iter()
        .filter(|(_, stats)| stats.not_sent > 0 || stats.probe_failed > 0)
        .map(|(key, stats)| {
            let label = key
                .display_label()
                .replace("ISP gateway", "ISP default gateway");
            vec![
                label,
                format_comma_u64(u64::from(stats.measured)),
                stats.not_sent.to_string(),
                stats.probe_failed.to_string(),
            ]
        })
        .collect();
    if rows.is_empty() {
        return None;
    }
    Some(mail::Block::table(
        "Monitoring gaps",
        &["Path", "Measured", "Unsent", "Probe errors"],
        rows,
    ))
}

/// Build the minute coverage, DNS failure, and router restart summary text block.
pub fn minute_summary_block(ctx: &DailyReportContext<'_>) -> Option<mail::Block> {
    if ctx.journal.minutes == 0 && ctx.restarts.is_empty() {
        return None;
    }
    let tz = &ctx.config.alerts.timezone;
    let mut note = format!(
        "{} recorded minutes, {} partial minutes, {} minutes with loss.",
        ctx.journal.minutes, ctx.journal.partial, ctx.journal.loss_minutes
    );
    if ctx.journal.dns_failures > 0 {
        note.push_str(&format!(
            "\nFailed DNS lookups: {}",
            ctx.journal.dns_failures
        ));
    }
    let expected_minutes = ((ctx.range.end - ctx.range.start).max(0) / 60) as u32;
    let missing = expected_minutes.saturating_sub(ctx.journal.minutes);
    if missing > 0 {
        note.push_str(&format!(
            "\nMinutes without verified measurements: {missing}"
        ));
    }
    for &boot in ctx
        .restarts
        .iter()
        .filter(|&&at| at > ctx.range.start && at <= ctx.range.end)
    {
        let utc = utc_from_epoch(boot);
        let zone = usage::local_zone_abbrev(utc, tz).unwrap_or("UTC");
        let stamp = usage::local_datetime(utc, tz)
            .map(|dt| dt.format("%F %T").to_string())
            .unwrap_or_else(|_| utc.format("%F %T").to_string());
        note.push_str(&format!("\nRouter restart: {stamp} {zone}"));
    }
    Some(mail::Block::text(&note))
}

/// Build the `Router counters` table from minute journal totals.
pub fn router_counters_block(journal: &DailyJournalSummary) -> mail::Block {
    mail::Block::table(
        "Router counters",
        &["Counter", "Count"],
        vec![
            vec![
                "Interface drops, monitored ports".to_owned(),
                journal.counters.interface_drops.to_string(),
            ],
            vec![
                "UDP receive drops (DNS queries)".to_owned(),
                journal.counters.dns_udp_drops.to_string(),
            ],
            vec![
                "UDP send failures".to_owned(),
                journal.counters.udp_send_errors.to_string(),
            ],
        ],
    )
}

/// Build the data usage table in either `PerPeriod` or `PerWan` style.
pub fn build_usage_table_for_style(ctx: &DailyReportContext<'_>) -> Result<Option<mail::Block>> {
    let end_dt = utc_from_epoch(ctx.range.end);
    if ctx.config.daily_report.usage_table_style == UsageTableStyle::PerPeriod
        && ctx.wans.len() == 1
    {
        let wan = &ctx.wans[0];
        let Some(summary) = ctx.usage.summary(wan, end_dt)? else {
            return Ok(None);
        };
        let iface = ctx
            .wan_interfaces
            .get(wan)
            .map(String::as_str)
            .unwrap_or(wan.as_str());
        let cal = usage::calendar_label(&ctx.config.alerts.timezone).unwrap_or("UTC");
        let rows = vec![
            vec![
                "Last 24 hours".to_owned(),
                format_bytes(summary.last_24h_rx),
                format_bytes(summary.last_24h_tx),
            ],
            vec![
                "Last 7 days".to_owned(),
                format_bytes(summary.last_7d_rx),
                format_bytes(summary.last_7d_tx),
            ],
            vec![
                "Last 30 days".to_owned(),
                format_bytes(summary.last_30d_rx),
                format_bytes(summary.last_30d_tx),
            ],
            vec![
                "Month to date".to_owned(),
                format_bytes(summary.month_to_date_rx),
                format_bytes(summary.month_to_date_tx),
            ],
        ];
        return Ok(Some(mail::Block::table(
            &format!("Usage on {iface} ({cal})"),
            &["Period", "Down", "Up"],
            rows,
        )));
    }
    build_usage_table(ctx.usage, ctx.wans, end_dt)
}

/// Render bidirectional per-device traffic charts for each WAN with device traffic data.
pub fn append_device_traffic_charts(
    ctx: &DailyReportContext<'_>,
    blocks: &mut Vec<mail::Block>,
    files: &mut Vec<PathBuf>,
) -> Result<()> {
    let tz = &ctx.config.alerts.timezone;
    let host = host_prefix(ctx);
    let multi_wan = ctx.wans.len() > 1;
    for (idx, wan) in ctx.wans.iter().enumerate() {
        let Some(traffic) = ctx.device_traffic.get(wan) else {
            continue;
        };
        if traffic.devices.is_empty() && traffic.total_down_mbps.iter().all(Option::is_none) {
            continue;
        }
        let mut series = Vec::with_capacity(traffic.devices.len() + 2);
        for dev in &traffic.devices {
            let label = if dev.hostname.is_empty() {
                dev.key.clone()
            } else {
                dev.hostname.clone()
            };
            series.push(DeviceTrafficSeries {
                label,
                down_mbps: dev.down_mbps.clone(),
                up_mbps: dev.up_mbps.clone(),
            });
        }
        series.push(DeviceTrafficSeries {
            label: "Other".to_owned(),
            down_mbps: traffic.other_down_mbps.clone(),
            up_mbps: traffic.other_up_mbps.clone(),
        });
        series.push(DeviceTrafficSeries {
            label: "Total".to_owned(),
            down_mbps: traffic.total_down_mbps.clone(),
            up_mbps: traffic.total_up_mbps.clone(),
        });
        let title = if multi_wan {
            format!("{host} traffic by device: {wan} (down + / up -)")
        } else {
            format!("{host} traffic by device (down + / up -)")
        };
        let filename = if multi_wan {
            format!("talkers-{idx}.png")
        } else {
            "talkers.png".to_owned()
        };
        let chart = graph::render_device_traffic(
            &title,
            &series,
            ctx.range,
            tz,
            &ctx.work_dir.join(filename),
        )?;
        push_chart(blocks, files, chart)?;
        blocks.push(mail::Block::text(
            "Legend rates combine download and upload.",
        ));
    }
    Ok(())
}

fn format_device_name(dev: &DeviceSummary) -> String {
    if dev.hostname.is_empty() {
        dev.key.clone()
    } else {
        format!("{} ({})", dev.hostname, dev.key)
    }
}

/// Append MAC-grouped `Top talkers, last 24 hours` tables (falling back to `top_talkers` if empty).
pub fn append_device_top_talkers_section(
    ctx: &DailyReportContext<'_>,
    blocks: &mut Vec<mail::Block>,
) {
    if ctx.device_traffic.is_empty() {
        append_top_talkers(blocks, ctx.wans, ctx.top_talkers);
        return;
    }
    let multi_wan = ctx.wans.len() > 1;
    for wan in ctx.wans {
        let Some(traffic) = ctx.device_traffic.get(wan) else {
            continue;
        };
        let partial = coverage_is_partial(&traffic.coverage);
        if partial {
            let mut note = format!(
                "Top talkers for {} include only verified intervals from the last {}. The table below separates verified, rejected, and unsampled time.",
                traffic.wan,
                format_duration_ns(traffic.coverage.window_ns)
            );
            if traffic.coverage.history_unreadable {
                note.push_str(" The report could not read part of the stored traffic history.");
            }
            blocks.push(mail::Block::text(&note));
            blocks.push(coverage_table(&traffic.wan, &traffic.coverage));
        }
        if traffic.devices.is_empty() {
            continue;
        }
        let caption = if multi_wan {
            format!("Top talkers, last 24 hours: {wan}")
        } else {
            "Top talkers, last 24 hours".to_owned()
        };
        let rows = traffic
            .devices
            .iter()
            .map(|dev| {
                let addresses = dev
                    .addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                vec![
                    format_device_name(dev),
                    addresses,
                    dev.mac_vendor.clone(),
                    format_bytes(dev.rx_bytes),
                    format_bytes(dev.tx_bytes),
                ]
            })
            .collect();
        blocks.push(mail::Block::table(
            &caption,
            &["Device", "Addresses", "MAC vendor", "Down", "Up"],
            rows,
        ));
    }
}

/// Append separate `Top destinations by device` tables for each WAN with device traffic data.
pub fn append_device_top_destinations_section(
    ctx: &DailyReportContext<'_>,
    blocks: &mut Vec<mail::Block>,
) {
    let multi_wan = ctx.wans.len() > 1;
    for wan in ctx.wans {
        let Some(traffic) = ctx.device_traffic.get(wan) else {
            continue;
        };
        let mut rows = Vec::new();
        for dev in &traffic.devices {
            let name = format_device_name(dev);
            for dest in &dev.top_destinations {
                rows.push(vec![
                    name.clone(),
                    dest.address.to_string(),
                    dest.reverse_dns.clone(),
                    dest.network.clone(),
                    format_bytes(dest.rx_bytes),
                    format_bytes(dest.tx_bytes),
                ]);
            }
        }
        if rows.is_empty() {
            continue;
        }
        let caption = if multi_wan {
            format!("Top destinations by device: {wan}")
        } else {
            "Top destinations by device".to_owned()
        };
        blocks.push(mail::Block::table(
            &caption,
            &[
                "Device",
                "Destination",
                "Reverse DNS",
                "Network",
                "Down",
                "Up",
            ],
            rows,
        ));
    }
}

/// Build a composable daily summary email driven by `ctx.config.daily_report.sections` and `hooks`.
pub fn build_daily_report_with_hooks(
    ctx: &DailyReportContext<'_>,
    hooks: &dyn ReportHooks,
) -> Result<PreparedEmail> {
    ensure!(!ctx.wans.is_empty(), "report requires at least one WAN");
    ensure!(
        ctx.range.end >= ctx.range.start,
        "report chart range end must not precede start"
    );
    fs::create_dir_all(ctx.work_dir)
        .with_context(|| format!("create report work dir {}", ctx.work_dir.display()))?;

    if let Some(custom) = hooks.compose_daily(ctx) {
        return custom;
    }

    let tz = &ctx.config.alerts.timezone;
    let host = host_prefix(ctx);
    let no_incidents = BTreeSet::new();
    let mut blocks = vec![daily_header_block(ctx)];
    let mut files = Vec::new();

    for section in &ctx.config.daily_report.sections {
        match section {
            DailySection::PingStrip => {
                append_ping_strip_section(ctx, &mut blocks, &mut files)?;
            }
            DailySection::IncidentSummary => {
                blocks.push(incident_summary_block(ctx.journal));
            }
            DailySection::MonitoringGaps => {
                if let Some(table) = monitoring_gaps_block(ctx.journal) {
                    blocks.push(table);
                }
            }
            DailySection::CpuThreads => {
                let chart = graph::render_cpu_threads(
                    ctx.rrd,
                    ctx.core_count,
                    ctx.range,
                    &format!("{host} CPU and threads"),
                    tz,
                    &ctx.work_dir.join("cpu.png"),
                )?;
                push_chart(&mut blocks, &mut files, chart)?;
            }
            DailySection::MemoryBreakdown => {
                let chart = graph::render_memory_breakdown(
                    ctx.rrd,
                    ctx.range,
                    &format!("{host} memory"),
                    tz,
                    &ctx.work_dir.join("memory.png"),
                )?;
                push_chart(&mut blocks, &mut files, chart)?;
            }
            DailySection::DataUsageChart => {
                let chart = graph::render_usage_in_tz(
                    ctx.usage,
                    ctx.wans,
                    tz,
                    &ctx.work_dir.join("usage.png"),
                )?;
                push_chart(&mut blocks, &mut files, chart)?;
            }
            DailySection::DataUsageTable => {
                if let Some(table) = build_usage_table_for_style(ctx)? {
                    blocks.push(table);
                }
            }
            DailySection::WanThroughput => {
                let chart = graph::render_speed_in_tz(
                    ctx.rrd,
                    ctx.wans,
                    ctx.range,
                    &no_incidents,
                    tz,
                    &ctx.work_dir.join("speed.png"),
                )?;
                push_chart(&mut blocks, &mut files, chart)?;
            }
            DailySection::LatencyChart => {
                let chart = graph::render_latency(
                    ctx.rrd,
                    ctx.wans,
                    ctx.range,
                    &no_incidents,
                    &ctx.work_dir.join("latency.png"),
                )?;
                push_chart(&mut blocks, &mut files, chart)?;
            }
            DailySection::PacketLossChart => {
                let chart = graph::render_packet_loss(
                    ctx.rrd,
                    ctx.wans,
                    ctx.range,
                    &no_incidents,
                    &ctx.work_dir.join("loss-rrd.png"),
                )?;
                push_chart(&mut blocks, &mut files, chart)?;
            }
            DailySection::CpuRamChart => {
                let chart = graph::render_cpu_ram(
                    ctx.rrd,
                    ctx.core_count,
                    ctx.range,
                    &ctx.work_dir.join("cpu-ram.png"),
                )?;
                push_chart(&mut blocks, &mut files, chart)?;
            }
            DailySection::DeviceTrafficChart => {
                append_device_traffic_charts(ctx, &mut blocks, &mut files)?;
            }
            DailySection::TopTalkers => {
                append_device_top_talkers_section(ctx, &mut blocks);
            }
            DailySection::TopDestinations => {
                append_device_top_destinations_section(ctx, &mut blocks);
            }
            DailySection::MinuteSummary => {
                if let Some(block) = minute_summary_block(ctx) {
                    blocks.push(block);
                }
            }
            DailySection::RouterCounters => {
                blocks.push(router_counters_block(ctx.journal));
            }
            DailySection::MwanOffload => {
                if let Some(chart) = graph::render_mwan_offload_in_tz(
                    ctx.rrd,
                    ctx.range,
                    tz,
                    &ctx.work_dir.join("mwan-offload.png"),
                )? {
                    push_chart(&mut blocks, &mut files, chart)?;
                }
            }
            DailySection::MwanTelemetry => {
                if let Some(snapshot) = ctx.daemon {
                    blocks.push(build_mwan_telemetry_table(snapshot));
                }
            }
        }
    }

    blocks.extend(hooks.extra_daily_blocks(ctx)?);

    Ok(PreparedEmail {
        subject: daily_subject(ctx),
        blocks,
        files,
    })
}

/// Build the daily summary email with usage, throughput, latency, loss, CPU/RAM,
/// optional MWAN offload charts, per-WAN top talkers, and optional MWAN telemetry.
pub fn build_daily_report(input: &ReportInput<'_>) -> Result<PreparedEmail> {
    validate_input(input)?;
    fs::create_dir_all(input.work_dir)
        .with_context(|| format!("create report work dir {}", input.work_dir.display()))?;

    let no_incidents = BTreeSet::new();
    let mut blocks = Vec::new();
    let mut files = Vec::new();

    let end_dt = utc_from_epoch(input.range.end);
    let subject = format!("Daily network summary ({})", end_dt.format("%Y-%m-%d UTC"));
    blocks.push(mail::Block::text(&format!(
        "Daily network summary\nWindow: {} to {} UTC\nMonitored WANs: {}",
        format_utc_timestamp(input.range.start),
        format_utc_timestamp(input.range.end),
        input.wans.join(", ")
    )));

    let usage_chart =
        graph::render_usage(input.usage, input.wans, &input.work_dir.join("usage.png"))?;
    push_chart(&mut blocks, &mut files, usage_chart)?;

    if let Some(usage_table) = build_usage_table(input.usage, input.wans, end_dt)? {
        blocks.push(usage_table);
    }

    let speed_chart = graph::render_speed(
        input.rrd,
        input.wans,
        input.range,
        &no_incidents,
        &input.work_dir.join("speed.png"),
    )?;
    push_chart(&mut blocks, &mut files, speed_chart)?;

    let latency_chart = graph::render_latency(
        input.rrd,
        input.wans,
        input.range,
        &no_incidents,
        &input.work_dir.join("latency.png"),
    )?;
    push_chart(&mut blocks, &mut files, latency_chart)?;

    let loss_chart = graph::render_packet_loss(
        input.rrd,
        input.wans,
        input.range,
        &no_incidents,
        &input.work_dir.join("loss.png"),
    )?;
    push_chart(&mut blocks, &mut files, loss_chart)?;

    let cpu_chart = graph::render_cpu_ram(
        input.rrd,
        input.core_count,
        input.range,
        &input.work_dir.join("cpu-ram.png"),
    )?;
    push_chart(&mut blocks, &mut files, cpu_chart)?;

    if let Some(offload_chart) = graph::render_mwan_offload(
        input.rrd,
        input.range,
        &input.work_dir.join("mwan-offload.png"),
    )? {
        push_chart(&mut blocks, &mut files, offload_chart)?;
    }

    append_top_talkers(&mut blocks, input.wans, input.top_talkers);

    if let Some(snapshot) = input.daemon {
        blocks.push(build_mwan_telemetry_table(snapshot));
    }

    Ok(PreparedEmail {
        subject,
        blocks,
        files,
    })
}

/// Build an incident email with the current incident first, an optional comparison
/// section for unaffected WANs, host resource charts, and optional MWAN telemetry.
pub fn build_incident_report(
    notice: &IncidentNotice,
    input: &ReportInput<'_>,
) -> Result<PreparedEmail> {
    validate_input(input)?;
    fs::create_dir_all(input.work_dir)
        .with_context(|| format!("create report work dir {}", input.work_dir.display()))?;

    let mut blocks = Vec::new();
    let mut files = Vec::new();

    let incident_wans: BTreeSet<String> = notice
        .affected_wans
        .iter()
        .map(|detail| detail.wan.clone())
        .collect();
    let affected_wan_list: Vec<String> = notice
        .affected_wans
        .iter()
        .map(|detail| detail.wan.clone())
        .collect();

    let subject = incident_subject(notice);

    blocks.push(mail::Block::text(&incident_overview(notice)));

    if !notice.affected_wans.is_empty() {
        let rows = notice
            .affected_wans
            .iter()
            .map(|detail| {
                let status = if detail.recovered_at.is_some() {
                    "Recovered"
                } else {
                    "Active"
                };
                let recovered = detail.recovered_at.map_or_else(
                    || "Ongoing".to_owned(),
                    |ts| ts.format("%Y-%m-%d %H:%M UTC").to_string(),
                );
                vec![
                    detail.wan.clone(),
                    status.to_owned(),
                    detail
                        .affected_since
                        .format("%Y-%m-%d %H:%M UTC")
                        .to_string(),
                    recovered,
                    detail.reasons.join("; "),
                ]
            })
            .collect();
        blocks.push(mail::Block::table(
            "Current incident: affected WANs",
            &[
                "WAN",
                "Status",
                "Affected since (UTC)",
                "Recovered (UTC)",
                "Reasons",
            ],
            rows,
        ));
    }

    if !notice.gateway_faults.is_empty() {
        let rows = notice
            .gateway_faults
            .iter()
            .map(|fault| vec![format_gateway_fault(fault)])
            .collect();
        blocks.push(mail::Block::table(
            "Current incident: gateway faults",
            &["Fault"],
            rows,
        ));
    }

    if notice.comparison_wans.is_empty() {
        let loss_chart = graph::render_packet_loss(
            input.rrd,
            input.wans,
            input.range,
            &incident_wans,
            &input.work_dir.join("loss.png"),
        )?;
        push_chart(&mut blocks, &mut files, loss_chart)?;

        let latency_chart = graph::render_latency(
            input.rrd,
            input.wans,
            input.range,
            &incident_wans,
            &input.work_dir.join("latency.png"),
        )?;
        push_chart(&mut blocks, &mut files, latency_chart)?;

        let speed_chart = graph::render_speed(
            input.rrd,
            input.wans,
            input.range,
            &incident_wans,
            &input.work_dir.join("speed.png"),
        )?;
        push_chart(&mut blocks, &mut files, speed_chart)?;
    } else {
        if !affected_wan_list.is_empty() {
            let incident_loss = graph::render_packet_loss(
                input.rrd,
                &affected_wan_list,
                input.range,
                &incident_wans,
                &input.work_dir.join("incident-loss.png"),
            )?;
            push_chart(&mut blocks, &mut files, incident_loss)?;

            let incident_latency = graph::render_latency(
                input.rrd,
                &affected_wan_list,
                input.range,
                &incident_wans,
                &input.work_dir.join("incident-latency.png"),
            )?;
            push_chart(&mut blocks, &mut files, incident_latency)?;
        }

        blocks.push(comparison_divider());
        blocks.push(mail::Block::text(&format!(
            "Other WANs for comparison\nUnaffected WANs: {}\nOverlaid charts below mark incident WANs with [incident].",
            notice.comparison_wans.join(", ")
        )));

        let comparison_loss = graph::render_packet_loss(
            input.rrd,
            input.wans,
            input.range,
            &incident_wans,
            &input.work_dir.join("comparison-loss.png"),
        )?;
        push_chart(&mut blocks, &mut files, comparison_loss)?;

        let comparison_latency = graph::render_latency(
            input.rrd,
            input.wans,
            input.range,
            &incident_wans,
            &input.work_dir.join("comparison-latency.png"),
        )?;
        push_chart(&mut blocks, &mut files, comparison_latency)?;

        let comparison_speed = graph::render_speed(
            input.rrd,
            input.wans,
            input.range,
            &incident_wans,
            &input.work_dir.join("comparison-speed.png"),
        )?;
        push_chart(&mut blocks, &mut files, comparison_speed)?;
    }

    let cpu_chart = graph::render_cpu_ram(
        input.rrd,
        input.core_count,
        input.range,
        &input.work_dir.join("cpu-ram.png"),
    )?;
    push_chart(&mut blocks, &mut files, cpu_chart)?;

    if let Some(offload_chart) = graph::render_mwan_offload(
        input.rrd,
        input.range,
        &input.work_dir.join("mwan-offload.png"),
    )? {
        push_chart(&mut blocks, &mut files, offload_chart)?;
    }

    if let Some(snapshot) = input.daemon {
        blocks.push(build_mwan_telemetry_table(snapshot));
    }

    Ok(PreparedEmail {
        subject,
        blocks,
        files,
    })
}

fn validate_input(input: &ReportInput<'_>) -> Result<()> {
    ensure!(!input.wans.is_empty(), "report requires at least one WAN");
    ensure!(
        input.range.end >= input.range.start,
        "report chart range end must not precede start"
    );
    Ok(())
}

fn push_chart(
    blocks: &mut Vec<mail::Block>,
    files: &mut Vec<PathBuf>,
    chart: RenderedChart,
) -> Result<()> {
    let block = mail::Block::sized_image(&chart.path, &chart.alt, (chart.width, chart.height))?;
    blocks.push(block);
    files.push(chart.path);
    Ok(())
}

fn comparison_divider() -> mail::Block {
    mail::Block::Html {
        html: "<hr style=\"border:0;border-top:2px solid #555;margin:24px 0\">".to_owned(),
        text: "------------------------------------------------------------".to_owned(),
    }
}

fn incident_subject(notice: &IncidentNotice) -> String {
    let event = match notice.kind {
        IncidentNoticeKind::Opened => "Network incident opened",
        IncidentNoticeKind::Updated => "Network incident updated",
        IncidentNoticeKind::Recovered => "Network incident recovered",
    };
    let mut parts = Vec::new();
    if !notice.affected_wans.is_empty() {
        let wans: Vec<&str> = notice
            .affected_wans
            .iter()
            .map(|detail| detail.wan.as_str())
            .collect();
        parts.push(wans.join(", "));
    }
    if !notice.gateway_faults.is_empty() {
        let faults: Vec<String> = notice
            .gateway_faults
            .iter()
            .map(format_gateway_fault)
            .collect();
        parts.push(faults.join(", "));
    }
    if parts.is_empty() {
        event.to_owned()
    } else {
        format!("{event}: {}", parts.join("; "))
    }
}

fn incident_overview(notice: &IncidentNotice) -> String {
    let state = match notice.kind {
        IncidentNoticeKind::Opened => "Opened",
        IncidentNoticeKind::Updated => "Updated",
        IncidentNoticeKind::Recovered => "Recovered",
    };
    let at = notice.at.format("%Y-%m-%d %H:%M UTC");
    let affected = if notice.affected_wans.is_empty() {
        "none".to_owned()
    } else {
        notice
            .affected_wans
            .iter()
            .map(|detail| detail.wan.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let faults = if notice.gateway_faults.is_empty() {
        "none".to_owned()
    } else {
        notice
            .gateway_faults
            .iter()
            .map(format_gateway_fault)
            .collect::<Vec<_>>()
            .join("; ")
    };
    format!(
        "Current incident\nState: {state}\nTime: {at}\nAffected WANs: {affected}\nGateway faults: {faults}"
    )
}

fn format_gateway_fault(fault: &GatewayFault) -> String {
    match fault {
        GatewayFault::SendReceiveBufferError(detail) => format!("Socket buffer error: {detail}"),
        GatewayFault::BgpNotAnnouncing => "BGP not announcing".to_owned(),
        GatewayFault::CardAlert(alert) => format!("Card alert: {alert}"),
    }
}

fn build_usage_table(
    usage: &UsageStore,
    wans: &[String],
    now: DateTime<Utc>,
) -> Result<Option<mail::Block>> {
    let mut rows = Vec::new();
    for wan in wans {
        if let Some(summary) = usage.summary(wan, now)? {
            rows.push(vec![
                wan.clone(),
                format_rx_tx(summary.last_24h_rx, summary.last_24h_tx),
                format_rx_tx(summary.last_7d_rx, summary.last_7d_tx),
                format_rx_tx(summary.last_30d_rx, summary.last_30d_tx),
                format_rx_tx(summary.month_to_date_rx, summary.month_to_date_tx),
            ]);
        }
    }
    if rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(mail::Block::table(
        "Data usage summary",
        &[
            "WAN",
            "Last 24h (down / up)",
            "Last 7d (down / up)",
            "Last 30d (down / up)",
            "Month to date (down / up)",
        ],
        rows,
    )))
}

fn append_top_talkers(
    blocks: &mut Vec<mail::Block>,
    wans: &[String],
    top_talkers: &BTreeMap<String, WanTopTalkers>,
) {
    let mut seen = BTreeSet::new();
    for wan in wans {
        seen.insert(wan.as_str());
        if let Some(talkers) = top_talkers.get(wan) {
            append_wan_top_talkers(blocks, talkers);
        }
    }
    for (wan, talkers) in top_talkers {
        if !seen.contains(wan.as_str()) {
            append_wan_top_talkers(blocks, talkers);
        }
    }
}

/// Return true when the report must state the coverage of the top talkers table.
///
/// Each start of the traffic collector loses a few seconds of samples. The report states
/// the coverage only when the table misses at least `COVERAGE_NOTE_PERCENT` of the window.
fn coverage_is_partial(coverage: &Coverage) -> bool {
    let missing_ns = coverage.window_ns.saturating_sub(coverage.verified_ns);
    let threshold_ns = (coverage.window_ns / 100)
        .saturating_mul(COVERAGE_NOTE_PERCENT)
        .max(1);
    coverage.history_unreadable || missing_ns >= threshold_ns
}

fn count_units(count: i64, unit: &str) -> String {
    if count == 1 {
        format!("1 {unit}")
    } else {
        format!("{count} {unit}s")
    }
}

fn format_duration_ns(duration_ns: i64) -> String {
    let seconds = duration_ns.max(0).saturating_add(NANOS_PER_SECOND / 2) / NANOS_PER_SECOND;
    let (hours, minutes, rest) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    let mut parts = Vec::new();
    if hours > 0 {
        parts.push(count_units(hours, "hour"));
    }
    if minutes > 0 {
        parts.push(count_units(minutes, "minute"));
    }
    if hours == 0 && (rest > 0 || minutes == 0) {
        parts.push(count_units(rest, "second"));
    }
    parts.join(" ")
}

/// Build the table that splits one WAN's report window into verified, rejected, and
/// unsampled time.
fn coverage_table(wan: &str, coverage: &Coverage) -> mail::Block {
    let mut rejected: Vec<_> = coverage.rejected.iter().collect();
    rejected.sort_by(|(a_reason, a), (b_reason, b)| {
        b.duration_ns
            .cmp(&a.duration_ns)
            .then_with(|| a_reason.cmp(b_reason))
    });
    let (rejected_rx, rejected_tx) = rejected.iter().fold((0_u64, 0_u64), |(rx, tx), row| {
        (
            rx.saturating_add(row.1.wan_rx_bytes),
            tx.saturating_add(row.1.wan_tx_bytes),
        )
    });

    let mut rows = vec![vec![
        "Verified".to_owned(),
        format_duration_ns(coverage.verified_ns),
        format_bytes(coverage.wan_rx_bytes.saturating_sub(rejected_rx)),
        format_bytes(coverage.wan_tx_bytes.saturating_sub(rejected_tx)),
        format_bytes(coverage.verified_rx_bytes),
        format_bytes(coverage.verified_tx_bytes),
    ]];
    for (reason, totals) in rejected {
        rows.push(vec![
            format!("Rejected: {reason}"),
            format_duration_ns(totals.duration_ns),
            format_bytes(totals.wan_rx_bytes),
            format_bytes(totals.wan_tx_bytes),
            format_bytes(totals.client_rx_bytes),
            format_bytes(totals.client_tx_bytes),
        ]);
    }
    if coverage.unsampled_ns() >= NANOS_PER_SECOND {
        let mut row = vec![
            "Not sampled".to_owned(),
            format_duration_ns(coverage.unsampled_ns()),
        ];
        row.resize(6, String::new());
        rows.push(row);
    }
    mail::Block::table(
        &format!("Top talkers coverage: {wan}"),
        &[
            "Traffic",
            "Time",
            "WAN download",
            "WAN upload",
            "Client download",
            "Client upload",
        ],
        rows,
    )
}

fn append_wan_top_talkers(blocks: &mut Vec<mail::Block>, talkers: &WanTopTalkers) {
    let partial = coverage_is_partial(&talkers.coverage);
    if partial {
        let mut note = format!(
            "Top talkers for {} include only verified intervals from the last {}. The table below separates verified, rejected, and unsampled time.",
            talkers.wan,
            format_duration_ns(talkers.coverage.window_ns)
        );
        if talkers.coverage.history_unreadable {
            note.push_str(" The report could not read part of the stored traffic history.");
        }
        blocks.push(mail::Block::text(&note));
        blocks.push(coverage_table(&talkers.wan, &talkers.coverage));
    }
    if talkers.clients.is_empty() {
        if !partial {
            blocks.push(mail::Block::text(&format!(
                "Top talkers for {}: no attributed client traffic recorded in this window.",
                talkers.wan
            )));
        }
        return;
    }

    let caption = if partial {
        format!("Top talkers: {} (verified intervals only)", talkers.wan)
    } else {
        format!("Top talkers: {}", talkers.wan)
    };
    let rows = talkers.clients.iter().map(format_client_row).collect();
    blocks.push(mail::Block::table(
        &caption,
        &[
            "Client",
            "MAC",
            "Download",
            "Upload",
            "Total",
            "Top destinations",
        ],
        rows,
    ));
}

fn format_client_row(client: &ClientSummary) -> Vec<String> {
    let label = if client.hostname.is_empty() {
        client.ip.to_string()
    } else {
        format!("{} ({})", client.hostname, client.ip)
    };
    let mac = if client.mac.is_empty() {
        "unknown".to_owned()
    } else {
        client.mac.clone()
    };
    let total = client.rx_bytes.saturating_add(client.tx_bytes);
    let destinations = if client.top_destinations.is_empty() {
        "none".to_owned()
    } else {
        client
            .top_destinations
            .iter()
            .map(|dest| {
                let name = dest
                    .hostname
                    .as_deref()
                    .filter(|host| !host.is_empty())
                    .map_or_else(
                        || dest.address.to_string(),
                        |host| format!("{host} ({})", dest.address),
                    );
                let bytes = dest.rx_bytes.saturating_add(dest.tx_bytes);
                format!("{name}: {}", format_bytes(bytes))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    vec![
        label,
        mac,
        format_bytes(client.rx_bytes),
        format_bytes(client.tx_bytes),
        format_bytes(total),
        destinations,
    ]
}

fn build_mwan_telemetry_table(snapshot: &DaemonSnapshot) -> mail::Block {
    let mut rows = vec![
        vec!["Role".to_owned(), snapshot.role.clone()],
        vec!["Dataplane".to_owned(), snapshot.dataplane.clone()],
        vec![
            "IPv4 forwarding".to_owned(),
            format_forwarding_state(snapshot.forwarding.ipv4).to_owned(),
        ],
        vec![
            "IPv6 forwarding".to_owned(),
            format_forwarding_state(snapshot.forwarding.ipv6).to_owned(),
        ],
    ];

    match &snapshot.bgp {
        Some(bgp) => {
            let announcing = if bgp.announcing { "yes" } else { "no" };
            let v4 = if bgp.announcing_ipv4 { "yes" } else { "no" };
            let v6 = if bgp.announcing_ipv6 { "yes" } else { "no" };
            rows.push(vec![
                "BGP announcing".to_owned(),
                format!("{announcing} (IPv4: {v4}, IPv6: {v6})"),
            ]);
            let established = bgp.peers.iter().filter(|peer| peer.established).count();
            let peer_summary = if bgp.peers.is_empty() {
                "0/0 established".to_owned()
            } else {
                let details: Vec<String> = bgp
                    .peers
                    .iter()
                    .map(|peer| format!("{} [{}]: {}", peer.address, peer.afi, peer.session_state))
                    .collect();
                format!(
                    "{established}/{} established ({})",
                    bgp.peers.len(),
                    details.join(", ")
                )
            };
            rows.push(vec!["BGP peers".to_owned(), peer_summary]);
        }
        None => {
            rows.push(vec![
                "BGP announcing".to_owned(),
                "not configured".to_owned(),
            ]);
            rows.push(vec!["BGP peers".to_owned(), "not configured".to_owned()]);
        }
    }

    match &snapshot.ovs {
        Some(ovs) if ovs.configured => {
            let mut total_packets = 0u64;
            let mut offloaded_packets = 0u64;
            let mut counted_rules = 0usize;
            for rule in &ovs.rules {
                if let (Some(packets), Some(offloaded)) = (rule.packets, rule.offloaded_packets) {
                    total_packets = total_packets.saturating_add(packets);
                    offloaded_packets = offloaded_packets.saturating_add(offloaded);
                    counted_rules += 1;
                }
            }
            let ratio = if counted_rules == 0 {
                format!("unavailable ({} rules on {})", ovs.rules.len(), ovs.bridge)
            } else if total_packets == 0 {
                format!(
                    "0.0% (0/0 packets across {} rules on {})",
                    ovs.rules.len(),
                    ovs.bridge
                )
            } else {
                let pct = (offloaded_packets as f64) * 100.0 / (total_packets as f64);
                format!(
                    "{pct:.1}% ({offloaded_packets}/{total_packets} packets across {} rules on {})",
                    ovs.rules.len(),
                    ovs.bridge
                )
            };
            rows.push(vec!["OVS rule offload ratio".to_owned(), ratio]);
        }
        _ => {
            rows.push(vec![
                "OVS rule offload ratio".to_owned(),
                "not configured".to_owned(),
            ]);
        }
    }

    match &snapshot.card_metrics {
        Some(card) if card.configured && card.available => {
            rows.push(vec![
                "BlueField offloaded flows".to_owned(),
                format!("{} of {}", card.dp_flows_offloaded, card.dp_flows_total),
            ]);
            rows.push(vec![
                "BlueField software flows".to_owned(),
                format!(
                    "{} ({} sw pps)",
                    card.dp_flows_software, card.sw_packets_per_sec
                ),
            ]);
            rows.push(vec![
                "BlueField chip share".to_owned(),
                format!("{}%", card.chip_share_percent),
            ]);
            let temp = card.temperature_millicelsius.map_or_else(
                || "unavailable".to_owned(),
                |mc| format!("{:.1} °C", f64::from(mc) / 1000.0),
            );
            rows.push(vec!["BlueField temperature".to_owned(), temp]);
            rows.push(vec![
                "OVS restarts".to_owned(),
                format!(
                    "{} (uptime {} s)",
                    card.ovs_restarts, card.ovs_uptime_seconds
                ),
            ]);
            let alerts = if card.active_alerts.is_empty() {
                "none".to_owned()
            } else {
                card.active_alerts.join(", ")
            };
            rows.push(vec!["Active alerts".to_owned(), alerts]);
        }
        Some(card) if card.configured => {
            rows.push(vec![
                "BlueField card metrics".to_owned(),
                format!("unavailable on {}", card.bridge),
            ]);
        }
        _ => {
            rows.push(vec![
                "BlueField card metrics".to_owned(),
                "not configured".to_owned(),
            ]);
        }
    }

    if !snapshot.failed_units.is_empty() {
        rows.push(vec![
            "Failed units".to_owned(),
            snapshot.failed_units.join(", "),
        ]);
    }

    mail::Block::table("MWAN gateway telemetry", &["Metric", "Value"], rows)
}

fn format_forwarding_state(state: ForwardingState) -> &'static str {
    match state {
        ForwardingState::Up => "up",
        ForwardingState::Down => "down",
        ForwardingState::Unknown => "unknown",
    }
}

fn format_rx_tx(rx: u64, tx: u64) -> String {
    format!("{} / {}", format_bytes(rx), format_bytes(tx))
}

fn format_bytes(bytes: u64) -> String {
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

fn utc_from_epoch(epoch: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(epoch, 0).unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

fn format_utc_timestamp(epoch: i64) -> String {
    utc_from_epoch(epoch).format("%Y-%m-%d %H:%M").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MailConfig;
    use crate::loss::incident::WanIncidentDetail;
    use crate::loss::rrd::HostSample;
    use crate::loss::rrd::WanSample;
    use crate::platform::BgpPeerSnapshot;
    use crate::platform::BgpSnapshot;
    use crate::platform::CardMetricsSnapshot;
    use crate::platform::ForwardingSnapshot;
    use crate::platform::OvsRuleSnapshot;
    use crate::platform::OvsSnapshot;
    use crate::traffic::reports::DestinationTotal;
    use crate::traffic::reports::RejectedTotals;
    use chrono::Duration;
    use std::net::IpAddr;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::PermissionsExt;

    fn write_stub_sendmail(dir: &Path) -> Result<(MailConfig, PathBuf)> {
        let capture_path = dir.join("captured.eml");
        let stub_path = dir.join("stub-send-email.sh");
        let key_path = dir.join("smtp2go.key");
        let recipients_path = dir.join("recipients.txt");

        fs::write(&key_path, "test-api-key\n")?;
        fs::write(&recipients_path, "ops@example.com\n")?;

        let script = format!("#!/bin/sh\ncat > '{}'\n", capture_path.display());
        fs::write(&stub_path, script)?;
        let mut perms = fs::metadata(&stub_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&stub_path, perms)?;

        let cfg = MailConfig {
            sendmail_path: stub_path,
            api_key_file: key_path,
            recipients_file: recipients_path,
            caller: "mwan-monitoring".to_owned(),
        };
        Ok((cfg, capture_path))
    }

    fn parse_captured_json(path: &Path) -> Result<(String, serde_json::Value)> {
        let raw = fs::read_to_string(path)?;
        let Some((headers, body)) = raw.split_once("\r\n\r\n") else {
            anyhow::bail!("captured message missing RFC 5322 header/body separator");
        };
        let payload: serde_json::Value = serde_json::from_str(body)?;
        Ok((headers.to_owned(), payload))
    }

    fn sample_mwan_daemon_snapshot(ts: i64) -> Result<DaemonSnapshot> {
        Ok(DaemonSnapshot {
            collected_at: DateTime::from_timestamp(ts, 0).context("invalid timestamp")?,
            role: "primary".to_owned(),
            dataplane: "ovs".to_owned(),
            forwarding: ForwardingSnapshot {
                ipv4: ForwardingState::Up,
                ipv6: ForwardingState::Up,
            },
            providers: Vec::new(),
            bgp: Some(BgpSnapshot {
                announcing: true,
                all_established: true,
                announcing_ipv4: true,
                announcing_ipv6: true,
                peers: vec![
                    BgpPeerSnapshot {
                        address: "192.0.2.1".to_owned(),
                        afi: "ipv4".to_owned(),
                        session_state: "Established".to_owned(),
                        established: true,
                        up_since_epoch: ts - 3600,
                    },
                    BgpPeerSnapshot {
                        address: "2001:db8::1".to_owned(),
                        afi: "ipv6".to_owned(),
                        session_state: "Established".to_owned(),
                        established: true,
                        up_since_epoch: ts - 3600,
                    },
                ],
            }),
            ovs: Some(OvsSnapshot {
                configured: true,
                bridge: "br-mwan".to_owned(),
                rules: vec![OvsRuleSnapshot {
                    name: "wan-forward".to_owned(),
                    definition: "priority=100".to_owned(),
                    forwarding: "normal".to_owned(),
                    packets: Some(1000),
                    offloaded_packets: Some(950),
                }],
            }),
            card_metrics: Some(CardMetricsSnapshot {
                configured: true,
                available: true,
                bridge: "br-mwan".to_owned(),
                interval_millis: 1000,
                collected_at_epoch: ts,
                sample_sequence: 10,
                chip_internal_oob_total: 0,
                chip_internal_oob_per_sec: 0,
                hairpin_oob_total: 0,
                dp_flows_total: 1500,
                dp_flows_offloaded: 1200,
                dp_flows_software: 300,
                sw_packets_per_sec: 450,
                chip_share_percent: 80,
                stuck_drop_flows: 0,
                conntrack_total: 900,
                conntrack_ipv6_destinations: 25,
                learned_table6_entries: 12,
                rev_flow_table_per_sec: 4,
                table0_refreshes_per_min: 1,
                ovs_pid: 4242,
                ovs_restarts: 2,
                ovs_uptime_seconds: 86_400,
                temperature_millicelsius: Some(54_500),
                active_alerts: vec!["bf3-temp-warm".to_owned()],
            }),
            system_info: None,
            failed_units: Vec::new(),
        })
    }

    #[test]
    fn e2e_two_wan_mwan_daily_and_incident_reports_via_stub_sendmail() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = rrd::Store::open(&dir.path().join("rrd"))?;
        let base = 1_700_000_040i64;
        let snapshot = sample_mwan_daemon_snapshot(base + 300)?;

        for step in 1..=5i64 {
            let ts = base + step * 60;
            store.record_wan(
                "wan-primary",
                ts,
                &WanSample {
                    rx_bps: Some(500_000_000.0),
                    tx_bps: Some(250_000_000.0),
                    gw4_loss: Some(0.0),
                    gw6_loss: Some(0.0),
                    ext4_loss: Some(0.0),
                    ext6_loss: Some(0.0),
                    gw4_rtt: Some(1.0),
                    gw6_rtt: Some(1.1),
                    ext4_rtt: Some(8.0),
                    ext6_rtt: Some(8.2),
                    drops: Some(0.0),
                },
            )?;
            store.record_wan(
                "wan-backup",
                ts,
                &WanSample {
                    rx_bps: Some(80_000_000.0),
                    tx_bps: Some(30_000_000.0),
                    gw4_loss: Some(4.0),
                    gw6_loss: None,
                    ext4_loss: Some(6.0),
                    ext6_loss: None,
                    gw4_rtt: Some(15.0),
                    gw6_rtt: None,
                    ext4_rtt: Some(32.0),
                    ext6_rtt: None,
                    drops: Some(2.0),
                },
            )?;
            store.record_host(
                ts,
                &HostSample {
                    overall_cpu: Some(38.0),
                    core_cpu: vec![
                        Some(20.0),
                        Some(25.0),
                        Some(30.0),
                        Some(35.0),
                        Some(40.0),
                        Some(45.0),
                        Some(50.0),
                        Some(55.0),
                    ],
                    mem_used: Some(44.0),
                },
            )?;
            store.record_daemon(ts, Some(&snapshot))?;
        }

        let mut usage = UsageStore::new("UTC")?;
        let day0 = utc_from_epoch(base);
        usage.record("wan-primary", "eth0", "b1", day0, 0, 0)?;
        usage.record(
            "wan-primary",
            "eth0",
            "b1",
            day0 + Duration::minutes(5),
            10 * 1_073_741_824,
            2 * 1_073_741_824,
        )?;
        usage.record("wan-backup", "eth1", "b1", day0, 0, 0)?;
        usage.record(
            "wan-backup",
            "eth1",
            "b1",
            day0 + Duration::minutes(5),
            2 * 1_073_741_824,
            512 * 1_048_576,
        )?;

        let mut top_talkers = BTreeMap::new();
        let coverage = Coverage::default();
        top_talkers.insert(
            "wan-primary".to_owned(),
            WanTopTalkers {
                wan: "wan-primary".to_owned(),
                coverage,
                clients: vec![ClientSummary {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 42)),
                    mac: "aa:bb:cc:dd:ee:42".to_owned(),
                    hostname: "workstation".to_owned(),
                    rx_bytes: 5_000_000_000,
                    tx_bytes: 1_000_000_000,
                    top_destinations: vec![DestinationTotal {
                        address: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                        hostname: Some("one.one.one.one".to_owned()),
                        rx_bytes: 4_000_000_000,
                        tx_bytes: 500_000_000,
                    }],
                }],
            },
        );
        let mut rejected = BTreeMap::new();
        rejected.insert(
            "client bytes exceed WAN interface bytes".to_owned(),
            RejectedTotals {
                duration_ns: 120 * NANOS_PER_SECOND,
                wan_rx_bytes: 500_000,
                wan_tx_bytes: 200_000,
                client_rx_bytes: 900_000,
                client_tx_bytes: 100_000,
            },
        );
        let coverage = Coverage {
            window_ns: 300 * NANOS_PER_SECOND,
            sampled_ns: 180 * NANOS_PER_SECOND,
            verified_ns: 60 * NANOS_PER_SECOND,
            wan_rx_bytes: 2 * 1_048_576,
            rejected,
            ..Coverage::default()
        };
        top_talkers.insert(
            "wan-backup".to_owned(),
            WanTopTalkers {
                wan: "wan-backup".to_owned(),
                coverage,
                clients: Vec::new(),
            },
        );

        let wans = vec!["wan-primary".to_owned(), "wan-backup".to_owned()];
        let range = ChartRange {
            start: base,
            end: base + 300,
        };
        let (mail_cfg, capture_path) = write_stub_sendmail(dir.path())?;

        // 1. Daily summary report.
        let daily_dir = dir.path().join("daily-work");
        let input = ReportInput {
            wans: &wans,
            rrd: &store,
            usage: &usage,
            top_talkers: &top_talkers,
            daemon: Some(&snapshot),
            core_count: 8,
            range,
            work_dir: &daily_dir,
        };
        let daily_email = build_daily_report(&input)?;
        mail::send(
            &mail_cfg,
            None,
            &daily_email.subject,
            &daily_email.blocks,
            &daily_email.files,
        )?;

        let (headers, payload) = parse_captured_json(&capture_path)?;
        assert!(headers.contains("Subject: Daily network summary"));
        let body_text = payload.to_string();
        assert!(body_text.contains("mwan-offload.png"));
        assert!(body_text.contains("Top talkers: wan-primary"));
        assert!(body_text.contains("workstation (192.168.10.42)"));
        assert!(body_text.contains(
            "Top talkers for wan-backup include only verified intervals from the last 5 minutes."
        ));
        assert!(body_text.contains("Top talkers coverage: wan-backup"));
        assert!(body_text.contains("1 minute"));
        assert!(body_text.contains("1.5 MiB"));
        assert!(body_text.contains("Rejected: client bytes exceed WAN interface bytes"));
        assert!(body_text.contains("878.9 KiB"));
        assert!(body_text.contains("Not sampled"));
        assert!(!body_text.contains("hardware offload"));
        assert!(body_text.contains("MWAN gateway telemetry"));
        assert!(body_text.contains("BGP announcing"));
        assert!(body_text.contains("2/2 established"));
        assert!(body_text.contains("95.0% (950/1000 packets"));
        assert!(body_text.contains("1200 of 1500"));
        assert!(body_text.contains("300 (450 sw pps)"));
        assert!(body_text.contains("80%"));
        assert!(body_text.contains("54.5 °C"));
        assert!(body_text.contains("bf3-temp-warm"));

        // 2. Incident report with comparison WANs.
        let incident_dir = dir.path().join("incident-work");
        let incident_input = ReportInput {
            work_dir: &incident_dir,
            ..input
        };
        let notice = IncidentNotice {
            kind: IncidentNoticeKind::Opened,
            at: utc_from_epoch(base + 300),
            affected_wans: vec![WanIncidentDetail {
                wan: "wan-backup".to_owned(),
                reasons: vec!["quad9 loss".to_owned()],
                affected_since: utc_from_epoch(base + 120),
                recovered_at: None,
            }],
            comparison_wans: vec!["wan-primary".to_owned()],
            gateway_faults: vec![GatewayFault::CardAlert("bf3-temp-warm".to_owned())],
        };
        let incident_email = build_incident_report(&notice, &incident_input)?;
        mail::send(
            &mail_cfg,
            None,
            &incident_email.subject,
            &incident_email.blocks,
            &incident_email.files,
        )?;

        let (inc_headers, inc_payload) = parse_captured_json(&capture_path)?;
        assert!(inc_headers.contains("Subject: Network incident opened: wan-backup"));
        let inc_text = inc_payload.to_string();
        let current_pos = inc_text
            .find("Current incident")
            .context("missing Current incident section")?;
        let comparison_pos = inc_text
            .find("Other WANs for comparison")
            .context("missing Other WANs for comparison section")?;
        assert!(
            current_pos < comparison_pos,
            "Current incident must appear before Other WANs for comparison"
        );
        assert!(inc_text.contains("<hr"));
        assert!(inc_text.contains("wan-backup [incident]"));
        assert!(inc_text.contains("MWAN gateway telemetry"));
        assert!(inc_text.contains("BGP announcing"));
        assert!(inc_text.contains("OVS rule offload ratio"));
        assert!(inc_text.contains("BlueField offloaded flows"));
        Ok(())
    }

    #[test]
    fn e2e_single_wan_openwrt_daily_and_incident_reports_omit_mwan_and_comparison() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = rrd::Store::open(&dir.path().join("rrd"))?;
        let base = 1_700_000_040i64;

        for step in 1..=5i64 {
            let ts = base + step * 60;
            store.record_wan(
                "sonic",
                ts,
                &WanSample {
                    rx_bps: Some(150_000_000.0),
                    tx_bps: Some(40_000_000.0),
                    gw4_loss: Some(0.0),
                    gw6_loss: Some(0.0),
                    ext4_loss: Some(1.0),
                    ext6_loss: Some(0.0),
                    gw4_rtt: Some(1.2),
                    gw6_rtt: Some(1.4),
                    ext4_rtt: Some(9.5),
                    ext6_rtt: Some(10.1),
                    drops: Some(0.0),
                },
            )?;
            store.record_host(
                ts,
                &HostSample {
                    overall_cpu: Some(30.0),
                    core_cpu: vec![Some(25.0), Some(35.0)],
                    mem_used: Some(55.0),
                },
            )?;
        }

        let mut usage = UsageStore::new("America/Los_Angeles")?;
        let day0 = utc_from_epoch(base);
        usage.record("sonic", "eth0", "boot-1", day0, 0, 0)?;
        usage.record(
            "sonic",
            "eth0",
            "boot-1",
            day0 + Duration::minutes(5),
            3 * 1_073_741_824,
            512 * 1_048_576,
        )?;

        let mut top_talkers = BTreeMap::new();
        let coverage = Coverage::default();
        top_talkers.insert(
            "sonic".to_owned(),
            WanTopTalkers {
                wan: "sonic".to_owned(),
                coverage,
                clients: vec![ClientSummary {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                    mac: "11:22:33:44:55:66".to_owned(),
                    hostname: "laptop".to_owned(),
                    rx_bytes: 2_000_000_000,
                    tx_bytes: 250_000_000,
                    top_destinations: Vec::new(),
                }],
            },
        );

        let wans = vec!["sonic".to_owned()];
        let range = ChartRange {
            start: base,
            end: base + 300,
        };
        let (mail_cfg, capture_path) = write_stub_sendmail(dir.path())?;

        // 1. Daily summary report on 1-WAN OpenWrt.
        let daily_dir = dir.path().join("daily-openwrt");
        let input = ReportInput {
            wans: &wans,
            rrd: &store,
            usage: &usage,
            top_talkers: &top_talkers,
            daemon: None,
            core_count: 2,
            range,
            work_dir: &daily_dir,
        };
        let daily_email = build_daily_report(&input)?;
        mail::send(
            &mail_cfg,
            None,
            &daily_email.subject,
            &daily_email.blocks,
            &daily_email.files,
        )?;

        let (_, daily_payload) = parse_captured_json(&capture_path)?;
        let daily_text = daily_payload.to_string();
        assert!(daily_text.contains("usage.png"));
        assert!(daily_text.contains("speed.png"));
        assert!(daily_text.contains("latency.png"));
        assert!(daily_text.contains("loss.png"));
        assert!(daily_text.contains("cpu-ram.png"));
        assert!(!daily_text.contains("mwan-offload.png"));
        assert!(!daily_text.contains("MWAN gateway telemetry"));
        assert!(daily_text.contains("Top talkers: sonic"));
        assert!(daily_text.contains("laptop (192.168.1.20)"));

        // 2. Incident report on 1-WAN OpenWrt (comparison_wans empty, daemon None).
        let incident_dir = dir.path().join("incident-openwrt");
        let incident_input = ReportInput {
            work_dir: &incident_dir,
            ..input
        };
        let notice = IncidentNotice {
            kind: IncidentNoticeKind::Recovered,
            at: utc_from_epoch(base + 300),
            affected_wans: vec![WanIncidentDetail {
                wan: "sonic".to_owned(),
                reasons: vec!["opendns loss".to_owned()],
                affected_since: utc_from_epoch(base + 60),
                recovered_at: Some(utc_from_epoch(base + 300)),
            }],
            comparison_wans: Vec::new(),
            gateway_faults: Vec::new(),
        };
        let incident_email = build_incident_report(&notice, &incident_input)?;
        mail::send(
            &mail_cfg,
            None,
            &incident_email.subject,
            &incident_email.blocks,
            &incident_email.files,
        )?;

        let (inc_headers, inc_payload) = parse_captured_json(&capture_path)?;
        assert!(inc_headers.contains("Subject: Network incident recovered: sonic"));
        let inc_text = inc_payload.to_string();
        assert!(inc_text.contains("Current incident"));
        assert!(!inc_text.contains("Other WANs for comparison"));
        assert!(!inc_text.contains("<hr"));
        assert!(!inc_text.contains("MWAN gateway telemetry"));
        assert!(!inc_text.contains("mwan-offload.png"));
        Ok(())
    }

    #[test]
    fn composable_journal_blocks_and_pacific_schedule_match_expected_format() -> Result<()> {
        use crate::loss::journal::RouterCounters;
        use crate::loss::probe::TargetStats;
        let mut journal = DailyJournalSummary {
            minutes: 1437,
            partial: 9,
            affected: 51,
            loss_minutes: 22,
            incidents: 1,
            longest_incident_minutes: 5,
            dns_failures: 0,
            counters: RouterCounters {
                interface_drops: 4373,
                dns_udp_drops: 0,
                udp_send_errors: 0,
            },
            ..DailyJournalSummary::default()
        };
        journal.paths.insert(
            JournalPathKey {
                wan: "sonic".to_owned(),
                label: "Cisco".to_owned(),
                v6: false,
                internal: false,
            },
            TargetStats {
                sent: 85_986,
                measured: 85_984,
                received: 85_982,
                lost: 2,
                not_sent: 2,
                probe_failed: 0,
                ..TargetStats::default()
            },
        );
        let inc_json = serde_json::to_string(&incident_summary_block(&journal))?;
        assert!(inc_json.contains("Incident summary"));
        assert!(inc_json.contains("51 min"));
        assert!(inc_json.contains("5 min"));

        let gaps = monitoring_gaps_block(&journal).context("expected monitoring gaps table")?;
        let gaps_json = serde_json::to_string(&gaps)?;
        assert!(gaps_json.contains("Monitoring gaps"));
        assert!(gaps_json.contains("Cisco IPv4"));
        assert!(gaps_json.contains("85,984"));

        let counters_json = serde_json::to_string(&router_counters_block(&journal))?;
        assert!(counters_json.contains("Interface drops, monitored ports"));
        assert!(counters_json.contains("4373"));

        // Pacific DST transitions: spring-forward day is 23h, fall-back day is 25h.
        for (iso, expected_hours) in [
            ("2026-03-08T04:00:00Z", 23),
            ("2026-11-01T03:00:00Z", 25),
            ("2026-12-01T04:00:00Z", 24),
        ] {
            let at = iso.parse::<DateTime<Utc>>()?.timestamp();
            let next = usage::next_summary_epoch(at, "America/Los_Angeles", 20)?;
            assert_eq!(next - at, expected_hours * 3600);
            let dt = DateTime::from_timestamp(next, 0).context("valid ts")?;
            assert_eq!(usage::local_date_and_hour(dt, "America/Los_Angeles")?.1, 20);
        }
        Ok(())
    }
}
