//! Per-path log-scale ping latency and packet loss strip chart renderer.

use super::Canvas;
use super::ChartRange;
use super::EXTRA_COLOR;
use super::RenderedChart;
use super::Text;
use super::format_tick_in_tz;
use super::zone_label;
use crate::core::loss::journal::MinutePingPoint;
use crate::core::loss::probe::TargetStats;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use std::fmt::Write as _;

const WIDTH: usize = 3000;
const LEFT: usize = 672;
// One column per minute keeps neighboring minutes from sharing a pixel.
const RIGHT: usize = LEFT + 1440;
const MEAN_END: usize = 2385;
const LOST_END: usize = 2655;
const MARGIN: usize = 30;
const RATE_END: usize = WIDTH - MARGIN;
const MARK: usize = 5;
const TICK_SECONDS: usize = 6 * 3600;
const HEADER: usize = 171;
const FIRST: usize = 243;
const ROW: usize = 144;
const PLOT: usize = 90;
const RANGE_COLOR: u8 = EXTRA_COLOR + 7;
const AVERAGE_COLOR: u8 = EXTRA_COLOR + 8;
const LOST_COLOR: u8 = 7;
const GRID_COLOR: u8 = 2;

/// One row plotted on a ping latency and packet loss strip chart.
#[derive(Debug, Clone)]
pub struct PingStripRow {
    pub label: String,
    pub internal: bool,
    pub totals: TargetStats,
    pub points: Vec<MinutePingPoint>,
}

fn format_count(n: u64) -> String {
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

fn loss_rate(stats: TargetStats) -> String {
    match stats.loss_percent() {
        None => "-".to_owned(),
        Some(rate) if rate < 1.0 => format!("{rate:.4}%"),
        Some(rate) => format!("{rate:.2}%"),
    }
}

/// Render a combined per-path ping latency and packet loss strip chart.
pub fn render_ping_strip(
    title_prefix: &str,
    rows: &[PingStripRow],
    dns_drops: &[(i64, u64)],
    range: ChartRange,
    timezone: &str,
    filename: &str,
) -> Result<RenderedChart> {
    ensure!(range.end > range.start, "empty daily ping window");
    ensure!(!rows.is_empty(), "missing daily ping measurements");

    let rows_end = FIRST + rows.len() * ROW;
    let has_drops = dns_drops.iter().any(|&(_, n)| n > 0);
    let bottom = rows_end + usize::from(has_drops) * 84;
    let height = bottom + 369;
    let mut canvas = Canvas::new(WIDTH, height);
    let heading = Text::new(13.5)?;
    let label = Text::new(12.0)?;
    let legend = Text::new(10.5)?;

    let peak = rows
        .iter()
        .filter_map(|row| row.totals.max_rtt_ms())
        .fold(10.0, f64::max);
    let ceiling = 10_f64.powf(peak.log10().ceil());
    let zone = zone_label(range.end, timezone);
    let title = format!("{title_prefix} ({zone})");
    heading.centered(&mut canvas, WIDTH / 2, 72, &title);

    let mut alt = format!(
        "{title}, {} to {}",
        super::format_in_tz(range.start, timezone, "%b %-d %H:%M"),
        super::format_in_tz(range.end, timezone, "%b %-d %H:%M"),
    );

    label.draw(&mut canvas, MARGIN, HEADER, "Path");
    for (edge, name) in [
        (MEAN_END, "Avg ms"),
        (LOST_END, "Lost"),
        (RATE_END, "Loss %"),
    ] {
        label.draw(&mut canvas, edge - label.width(name), HEADER, name);
    }
    canvas.line((LEFT, 167), (LEFT + 97, 167), AVERAGE_COLOR, 9);
    legend.draw(&mut canvas, LEFT + 129, HEADER, "Average");
    canvas.line((1095, 152), (1152, 152), RANGE_COLOR, 39);
    legend.draw(&mut canvas, 1224, HEADER, "Min to max");
    canvas.line((1620, 144), (1620, 186), LOST_COLOR, MARK);
    legend.draw(&mut canvas, 1650, HEADER, "Packet loss");

    let span = range.end - range.start;
    let x_at = |at: i64| {
        LEFT + ((at - range.start).clamp(0, span) * (RIGHT - LEFT) as i64 / span) as usize
    };
    for at in (range.start..range.end)
        .step_by(TICK_SECONDS)
        .chain([range.end])
    {
        let stamp = format_tick_in_tz(
            at,
            timezone,
            false,
            at == range.start || at == range.end,
            span,
        );
        let x = x_at(at);
        canvas.line((x, FIRST), (x, bottom), GRID_COLOR, 3);
        for (line, value) in stamp.lines().enumerate() {
            label.centered(&mut canvas, x, bottom + 54 + line * 69, value);
        }
    }

    let mut internet = TargetStats::default();
    for (index, row) in rows.iter().enumerate() {
        let top = FIRST + index * ROW;
        let center = top + ROW / 2;
        if row.internal
            && let Some(detail) = row.label.strip_prefix("Internal ping ")
        {
            label.draw(&mut canvas, MARGIN, center - 33, "Internal ping");
            label.draw(&mut canvas, MARGIN, center + 33, detail);
        } else {
            label.draw(&mut canvas, MARGIN, center, &row.label);
            if !row.internal {
                internet.merge(row.totals);
            }
        }

        let lost = if row.totals.measured == 0 {
            "-".to_owned()
        } else {
            format_count(u64::from(row.totals.lost))
        };
        label.draw(&mut canvas, LOST_END - label.width(&lost), center, &lost);
        let percent = loss_rate(row.totals);
        label.draw(
            &mut canvas,
            RATE_END - label.width(&percent),
            center,
            &percent,
        );
        let count_desc = format!(
            "{} of {}",
            format_count(u64::from(row.totals.lost)),
            format_count(u64::from(row.totals.measured))
        );
        write!(alt, "; {} {percent} {count_desc}", row.label)?;
        if let Some(avg_us) = row.totals.avg_rtt_us() {
            let avg = avg_us / 1000.0;
            let mean = format!("{avg:.1}");
            label.draw(&mut canvas, MEAN_END - label.width(&mean), center, &mean);
            write!(
                alt,
                ", min {:.1} ms, avg {avg:.1} ms, max {:.1} ms",
                row.totals.min_rtt_ms().unwrap_or(0.0),
                row.totals.max_rtt_ms().unwrap_or(0.0)
            )?;
        }
        draw_path(&mut canvas, &row.points, top, ceiling, x_at);
    }

    let summary = format!(
        "Internet loss {} ({} of {})",
        loss_rate(internet),
        format_count(u64::from(internet.lost)),
        format_count(u64::from(internet.measured))
    );
    label.draw(&mut canvas, MARGIN, bottom + 231, &summary);
    write!(alt, "; {summary}")?;
    legend.draw(
        &mut canvas,
        MARGIN,
        bottom + 306,
        &format!("Latency 0 to {ceiling:.0} ms (log scale)"),
    );

    if !dns_drops.is_empty() {
        let total: u64 = dns_drops.iter().map(|&(_, n)| n).sum();
        let drops_label = format!("DNS drops {}", format_count(total));
        legend.draw(
            &mut canvas,
            RATE_END - legend.width(&drops_label),
            bottom + 306,
            &drops_label,
        );
        write!(alt, "; {drops_label}")?;
        let max_drops = dns_drops.iter().map(|&(_, n)| n).max().unwrap_or(0);
        if max_drops > 0 {
            for &(at, n) in dns_drops {
                if n > 0 {
                    let x = x_at(at - 30);
                    let bar_h = (52.0 * n as f64 / max_drops as f64) as usize;
                    canvas.line((x, bottom - 12 - bar_h), (x, bottom - 12), 1, 6);
                }
            }
        }
    }

    let png_bytes = canvas.encode_png(&alt, AVERAGE_COLOR)?;
    Ok(RenderedChart {
        filename: filename.to_owned(),
        png_bytes,
        width: u32::try_from(WIDTH).context("strip width exceeds u32")?,
        height: u32::try_from(height).context("strip height exceeds u32")?,
        alt,
    })
}

fn draw_path(
    canvas: &mut Canvas,
    samples: &[MinutePingPoint],
    top: usize,
    ceiling: f64,
    x_at: impl Fn(i64) -> usize,
) {
    let y = |ms: f64| {
        top + PLOT - (PLOT as f64 * (ms.ln_1p() / ceiling.ln_1p()).clamp(0.0, 1.0)).round() as usize
    };
    let loss_y = top + PLOT + 10;
    canvas.line((LEFT, loss_y + 15), (RIGHT, loss_y + 15), GRID_COLOR, 3);
    for sample in samples {
        let x = x_at(sample.end - 30);
        if let (Some(min_ms), Some(max_ms)) = (sample.min_ms, sample.max_ms) {
            canvas.line((x, y(max_ms)), (x, y(min_ms)), RANGE_COLOR, 1);
        }
        if sample.had_loss {
            let left = x.saturating_sub(MARK / 2);
            canvas.line((left, loss_y), (left, loss_y + 21), LOST_COLOR, MARK);
        }
    }
    let mut previous: Option<(i64, (usize, usize))> = None;
    for sample in samples {
        let Some(avg_ms) = sample.avg_ms else {
            previous = None;
            continue;
        };
        let point = (x_at(sample.end - 30), y(avg_ms).saturating_sub(3));
        let from = match previous {
            Some((at, last)) if at + 60 == sample.end => last,
            _ => point,
        };
        for offset in 0..6 {
            canvas.line(
                (from.0, from.1 + offset),
                (point.0, point.1 + offset),
                AVERAGE_COLOR,
                1,
            );
        }
        previous = Some((sample.end, point));
    }
}
