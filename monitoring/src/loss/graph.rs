//! Pure-Rust indexed PNG graph renderer for single-WAN and multi-WAN monitoring charts.

pub mod strip;
mod text;

pub use strip::PingStripRow;
pub use strip::render_ping_strip;

use super::rrd;
use super::usage;
use super::usage::UsageStore;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::DateTime;
use chrono::Duration;
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::fs::File;
use std::io::BufWriter;
use std::path::Path;
use std::path::PathBuf;
use text::Text;

const WIDTH: usize = 2000;
const TOP: usize = 126;
const BOTTOM: usize = 914;
const BYTES_PER_GIB: f64 = 1_073_741_824.0;
const BITS_PER_MBPS: f64 = 1_000_000.0;
const USAGE_WINDOW_DAYS: i64 = 30;
const MAX_TRACES: usize = 64;

const COLORS: [[u8; 3]; 11] = [
    [30, 30, 30],    // 0: background
    [238, 238, 238], // 1: foreground / axis
    [58, 58, 58],    // 2: grid
    [242, 160, 61],  // 3: orange
    [192, 132, 252], // 4: purple
    [79, 157, 224],  // 5: blue
    [91, 200, 138],  // 6: green
    [244, 91, 105],  // 7: red
    [255, 209, 102], // 8: yellow
    [130, 130, 130], // 9: gray
    [170, 178, 185], // 10: silver
];

// Extended high-contrast series colors appended after the 64-level glyph grayscale ramp.
const EXTRA_COLORS: [[u8; 3]; 12] = [
    [76, 219, 221],  // cyan
    [240, 122, 207], // pink
    [187, 220, 106], // lime
    [255, 120, 50],  // tangerine
    [100, 110, 255], // indigo
    [210, 170, 120], // sand
    [200, 90, 60],   // rust
    [110, 193, 255], // sky
    [164, 230, 180], // mint
    [255, 160, 180], // rose
    [176, 154, 255], // lavender
    [235, 215, 120], // gold
];

const EXTRA_COLOR: u8 = COLORS.len() as u8 + 64;

const SERIES_PALETTE: [u8; 18] = [
    5,
    6,
    3,
    4,
    7,
    8,
    EXTRA_COLOR,
    EXTRA_COLOR + 1,
    EXTRA_COLOR + 2,
    EXTRA_COLOR + 3,
    EXTRA_COLOR + 4,
    EXTRA_COLOR + 5,
    EXTRA_COLOR + 6,
    EXTRA_COLOR + 7,
    EXTRA_COLOR + 8,
    EXTRA_COLOR + 9,
    EXTRA_COLOR + 10,
    EXTRA_COLOR + 11,
];

fn series_color(index: usize) -> u8 {
    SERIES_PALETTE[index % SERIES_PALETTE.len()]
}

/// Output metadata for a rendered PNG chart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedChart {
    pub path: PathBuf,
    pub width: u32,
    pub height: u32,
    pub alt: String,
}

/// Inclusive UTC Unix timestamp range `[start, end]` for a chart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChartRange {
    pub start: i64,
    pub end: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Unit {
    Percent,
    Latency,
    Mbps,
    BitRate,
    Usage,
    Flows,
    Celsius,
    Threads,
}

impl Unit {
    fn right_axis(self) -> bool {
        matches!(self, Self::Celsius | Self::Threads)
    }

    fn format(self, n: f64, axis: bool) -> String {
        if self == Self::BitRate {
            return format_bitrate(n, axis);
        }
        let (suffix, precision) = match self {
            Self::Mbps => (" Mbps", if n.abs() < 10.0 { 2 } else { 1 }),
            Self::BitRate => unreachable!(),
            Self::Percent => ("%", 2),
            Self::Latency => (" ms", 1),
            Self::Usage => (" GiB", 1),
            Self::Flows => (" flows", 0),
            Self::Celsius => (" °C", 1),
            Self::Threads => ("", if axis { 0 } else { 2 }),
        };
        if axis {
            let formatted = format!("{n:.2}");
            format!(
                "{}{suffix}",
                formatted.trim_end_matches('0').trim_end_matches('.')
            )
        } else {
            format!("{n:.precision$}{suffix}")
        }
    }
}

fn format_bitrate(mbps: f64, axis: bool) -> String {
    let abs = mbps.abs();
    if axis {
        if abs < 0.001 {
            return "0 bps".to_owned();
        }
        if abs >= 1.0 {
            let s = format!("{abs:.1}");
            return format!("{} Mbps", s.trim_end_matches(".0"));
        }
        return format!("{:.0} kbps", abs * 1000.0);
    }
    if abs >= 1.0 {
        format!("{abs:.1} Mbps")
    } else if abs >= 0.001 {
        format!("{:.1} kbps", abs * 1000.0)
    } else {
        format!("{:.0} bps", abs * 1_000_000.0)
    }
}

struct Trace {
    label: String,
    timestamps: Vec<i64>,
    values: Vec<Option<f64>>,
    color: u8,
    unit: Unit,
    stroke: usize,
    peak: Option<f64>,
}

impl Trace {
    fn new(
        label: String,
        unit: Unit,
        color: u8,
        timestamps: Vec<i64>,
        values: Vec<Option<f64>>,
    ) -> Self {
        Self {
            label,
            timestamps,
            values,
            color,
            unit,
            stroke: 8,
            peak: None,
        }
    }

    fn with_stroke(mut self, stroke: usize) -> Self {
        self.stroke = stroke;
        self
    }

    fn with_peak(mut self, peak: Option<f64>) -> Self {
        self.peak = peak;
        self
    }

    fn cells(&self) -> [String; 3] {
        let mut count = 0usize;
        let mut low = f64::MAX;
        let mut high = f64::NEG_INFINITY;
        let mut sum = 0.0;
        for &val in &self.values {
            let Some(n) = val else {
                continue;
            };
            if !n.is_finite() {
                continue;
            }
            low = low.min(n);
            high = high.max(n);
            count += 1;
            sum += n;
        }
        if count == 0 {
            return ["unavailable".to_owned(), String::new(), String::new()];
        }
        if self.unit == Unit::Usage {
            return [
                format!("total {}", self.unit.format(high, false)),
                String::new(),
                String::new(),
            ];
        }
        let max_val = self.peak.map_or(high, |peak| peak.max(high));
        [
            format!("min {}", self.unit.format(low, false)),
            format!("max {}", self.unit.format(max_val, false)),
            format!("avg {}", self.unit.format(sum / count as f64, false)),
        ]
    }
}

fn maximum(values: &[Option<f64>]) -> f64 {
    values
        .iter()
        .flatten()
        .copied()
        .filter(|value| value.is_finite())
        .fold(0.0, f64::max)
}

fn axis_ticks(low: f64, high: f64) -> Vec<f64> {
    if !(high > low && high.is_finite() && low.is_finite()) {
        return vec![low];
    }
    let target = (high - low) / 5.0;
    let magnitude = 10_f64.powf(target.log10().floor());
    let step = [1.0, 2.0, 2.5, 5.0, 10.0]
        .map(|n| n * magnitude)
        .into_iter()
        .min_by(|a, b| (a - target).abs().total_cmp(&(b - target).abs()))
        .unwrap_or(target);
    if step <= 0.0 || !step.is_finite() {
        return vec![low, high];
    }
    let start = (low / step).ceil() as i32;
    let end = (high / step).floor() as i32;
    (start..=end).map(|i| f64::from(i) * step).collect()
}

pub(super) struct Canvas {
    pixels: Vec<u8>,
    width: usize,
}

impl Canvas {
    fn new(width: usize, height: usize) -> Self {
        Self {
            pixels: vec![0; width * height],
            width,
        }
    }

    fn height(&self) -> usize {
        self.pixels.len() / self.width
    }

    fn pixel(&mut self, x: usize, y: usize, c: u8) {
        if x < self.width && y < self.height() {
            self.pixels[y * self.width + x] = c;
        }
    }

    fn line(&mut self, (x, y): (usize, usize), (x2, y2): (usize, usize), color: u8, size: usize) {
        if x == x2 || y == y2 {
            let left = x.min(x2).min(self.width);
            let right = x.max(x2).saturating_add(size).min(self.width);
            let bottom = y.max(y2).saturating_add(size).min(self.height());
            for row in y.min(y2)..bottom {
                let offset = row * self.width;
                self.pixels[offset + left..offset + right].fill(color);
            }
            return;
        }
        let steps = x.abs_diff(x2).max(y.abs_diff(y2));
        for t in 0..=steps {
            let px = (x * (steps - t) + x2 * t) / steps;
            let py = (y * (steps - t) + y2 * t) / steps;
            for i in 0..size {
                for j in 0..size {
                    self.pixel(px + i, py + j, color);
                }
            }
        }
    }

    fn save(&self, path: &Path, alt: &str, highest: u8) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("create chart directory {}", parent.display()))?;
        }
        let file =
            File::create(path).with_context(|| format!("create chart file {}", path.display()))?;
        let mut encoder = png::Encoder::new(
            BufWriter::new(file),
            u32::try_from(self.width).context("chart width exceeds u32")?,
            u32::try_from(self.height()).context("chart height exceeds u32")?,
        );
        encoder.set_color(png::ColorType::Indexed);
        encoder.set_depth(png::BitDepth::Eight);
        // Reserve 64 gray levels for anti-aliased glyph edges without allocating an RGB canvas.
        let mut palette = COLORS.concat();
        for i in 0..64 {
            palette.extend([30 + (i * 208 / 63) as u8; 3]);
        }
        if let Some(extra_index) = highest.checked_sub(EXTRA_COLOR) {
            let max_index = usize::from(extra_index).min(EXTRA_COLORS.len().saturating_sub(1));
            palette.extend(EXTRA_COLORS[..=max_index].concat());
        }
        encoder.set_palette(palette);
        encoder.set_compression(png::Compression::Fast);
        encoder.add_itxt_chunk("Description".to_owned(), alt.to_owned())?;
        let mut writer = encoder.write_header()?;
        writer.write_image_data(&self.pixels)?;
        writer.finish()?;
        Ok(())
    }
}

pub(super) fn format_in_tz(at: i64, timezone: &str, fmt: &str) -> String {
    let utc = DateTime::from_timestamp(at, 0).unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
    match usage::local_datetime(utc, timezone) {
        Ok(local) => local.format(fmt).to_string(),
        Err(_) => utc.format(fmt).to_string(),
    }
}

pub(super) fn zone_label(at: i64, timezone: &str) -> &'static str {
    let utc = DateTime::from_timestamp(at, 0).unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
    usage::local_zone_abbrev(utc, timezone).unwrap_or("UTC")
}

pub(super) fn format_tick_in_tz(
    at: i64,
    timezone: &str,
    usage_axis: bool,
    endpoint: bool,
    span: i64,
) -> String {
    let fmt = if usage_axis {
        if endpoint || (86_400..604_800).contains(&span) {
            "%b%-d\n%H:%M"
        } else if span < 86_400 {
            "%H:%M"
        } else {
            "%b%-d"
        }
    } else if endpoint {
        "%b%-d\n%H:%M"
    } else if span > 36 * 3600 {
        "%b %-d %H:%M"
    } else {
        "%H:%M"
    };
    format_in_tz(at, timezone, fmt)
}

fn ticks(start: i64, end: i64, timezone: &str, usage_axis: bool) -> Vec<(i64, String)> {
    let span = (end - start).max(0);
    if span == 0 {
        return vec![(
            start,
            format_tick_in_tz(start, timezone, usage_axis, true, 0),
        )];
    }
    let mut values = vec![start];
    if usage_axis {
        let parts = if span >= 604_800 { 6 } else { 5 };
        for i in 1..parts {
            let mut t = start + span * i / parts;
            if parts == 6 {
                t = (t + 43_200).div_euclid(86_400) * 86_400;
            }
            if let Some(&last) = values.last()
                && t > last
                && t < end
            {
                values.push(t);
            }
        }
    } else {
        let step = [
            10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10_800, 14_400, 21_600, 43_200,
            86_400, 172_800, 259_200, 345_600, 604_800,
        ]
        .into_iter()
        .find(|n| n * 4 >= span)
        .unwrap_or(604_800);
        let mut t = (start.div_euclid(step) + 1) * step;
        while t < end {
            if t - start >= step && end - t >= step {
                values.push(t);
            }
            t += step;
        }
    }
    values.push(end);
    values
        .into_iter()
        .map(|t| {
            (
                t,
                format_tick_in_tz(t, timezone, usage_axis, t == start || t == end, span),
            )
        })
        .collect()
}

struct Chart<'a> {
    title: &'a str,
    unit: Unit,
    start: i64,
    end: i64,
    timezone: &'a str,
    rows: Vec<Trace>,
}

impl<'a> Chart<'a> {
    fn new(title: &'a str, unit: Unit, range: ChartRange) -> Self {
        Self {
            title,
            unit,
            start: range.start,
            end: range.end,
            timezone: "UTC",
            rows: Vec::new(),
        }
    }

    fn with_timezone(mut self, timezone: &'a str) -> Self {
        self.timezone = timezone;
        self
    }

    fn draw(&self, path: &Path) -> Result<RenderedChart> {
        ensure!(
            self.end >= self.start && !self.rows.is_empty() && self.rows.len() <= MAX_TRACES,
            "invalid graph window or series count ({})",
            self.rows.len()
        );
        let usage = self.unit == Unit::Usage;
        let right_axis = self.rows.iter().find(|row| row.unit.right_axis());
        let high = self
            .rows
            .iter()
            .filter(|row| !row.unit.right_axis())
            .map(|row| maximum(&row.values))
            .fold(0.0, f64::max);
        let floor = 0.0;
        let ceiling = match self.unit {
            Unit::Percent => (high * 1.2).clamp(1.0, 100.0),
            _ => (high * 1.2).max(1.0),
        };
        let secondary = right_axis.map(|row| (row.unit, (maximum(&row.values) * 1.2).max(1.0)));
        let height = 4 * (24 + 240 + 6 + self.rows.len() * 12 + 8);
        let mut canvas = Canvas::new(WIDTH, height);
        let zone = zone_label(self.end, self.timezone);
        let mut alt = format!("{} ({zone})", self.title);
        let title_font = Text::new(9.0)?;
        let axis_font = Text::new(8.0)?;
        let legend_font = Text::new(7.0)?;
        title_font.centered(&mut canvas, WIDTH / 2, 48, &alt);

        let labels: Vec<_> = axis_ticks(floor, ceiling)
            .into_iter()
            .map(|value| (value, self.unit.format(value, true)))
            .collect();
        let left = 78
            + labels
                .iter()
                .map(|(_, label)| axis_font.width(label))
                .max()
                .unwrap_or(0);
        let right_labels = secondary.map(|(unit, peak)| {
            axis_ticks(0.0, peak)
                .into_iter()
                .map(|v| (v / peak * ceiling, unit.format(v, true)))
                .collect::<Vec<_>>()
        });
        let right = WIDTH
            - right_labels.as_ref().map_or(86, |rows| {
                44 + rows
                    .iter()
                    .map(|(_, label)| legend_font.width(label))
                    .max()
                    .unwrap_or(0)
            });

        let scale_y = |v: f64| {
            BOTTOM
                - (((v - floor) / (ceiling - floor)).clamp(0.0, 1.0) * (BOTTOM - TOP) as f64)
                    as usize
        };
        let span = (self.end - self.start).max(1);
        let scale_x = |t: i64| {
            left + ((t - self.start).clamp(0, span) * (right - left) as i64 / span) as usize
        };

        for (v, label) in labels {
            let y = scale_y(v);
            axis_font.draw(&mut canvas, left - 44 - axis_font.width(&label), y, &label);
            canvas.line((left, y), (right, y), 2, 2);
            canvas.line((left - 30, y), (left, y), 1, 2);
        }
        if let Some(rows) = right_labels {
            canvas.line((right, TOP), (right, BOTTOM), 1, 3);
            for (v, label) in rows {
                let y = scale_y(v);
                canvas.line((right, y), (right + 16, y), 1, 2);
                legend_font.draw(&mut canvas, right + 27, y, &label);
            }
        }
        for (t, label) in ticks(self.start, self.end, self.timezone, usage) {
            let x = scale_x(t);
            canvas.line((x, TOP), (x, BOTTOM), 2, 2);
            canvas.line((x, BOTTOM), (x, BOTTOM + 30), 1, 2);
            for (row, line_text) in label.lines().enumerate() {
                axis_font.centered(&mut canvas, x, BOTTOM + 58 + row * 47, line_text);
            }
        }
        canvas.line((left, TOP), (left, BOTTOM), 1, 3);
        canvas.line((left, BOTTOM), (right, BOTTOM), 1, 3);

        let stats: Vec<_> = self.rows.iter().map(Trace::cells).collect();
        let widths: [usize; 3] = std::array::from_fn(|i| {
            stats
                .iter()
                .map(|cells| legend_font.width(&cells[i]))
                .max()
                .unwrap_or(0)
        });
        let label_width = self
            .rows
            .iter()
            .map(|trace| legend_font.width(&trace.label))
            .max()
            .unwrap_or(0);
        let available = WIDTH.saturating_sub(128 + 3 * 48 + 24 + widths.iter().sum::<usize>());
        let first = 128 + label_width.min(available) + 48;
        let second = first + widths[0] + 48;
        let third = second + widths[1] + 48;

        for (idx, trace) in self.rows.iter().enumerate() {
            let mut prev = None;
            for (i, val) in trace.values.iter().enumerate() {
                let Some(v) = val else {
                    prev = None;
                    continue;
                };
                if !v.is_finite() {
                    prev = None;
                    continue;
                }
                let value = if trace.unit.right_axis() {
                    let (_, peak) = secondary.context("missing right axis")?;
                    v / peak * ceiling
                } else {
                    *v
                };
                let x = if let Some(&ts) = trace.timestamps.get(i) {
                    scale_x(ts)
                } else {
                    left + (right - left) * (i + 1) / trace.values.len().max(1)
                };
                let y = scale_y(value);
                canvas.line(prev.unwrap_or((x, y)), (x, y), trace.color, trace.stroke);
                prev = Some((x, y));
            }

            let cells = &stats[idx];
            let y = 4 * (24 + 240 + 6 + idx * 12 + 6);
            canvas.line((40, y - 5), (104, y - 5), trace.color, 11);
            let fitted = legend_font.fit(&trace.label, available);
            legend_font.draw(&mut canvas, 128, y, &fitted);
            for (x, cell) in [first, second, third].into_iter().zip(cells) {
                legend_font.draw(&mut canvas, x, y, cell);
            }
            alt.push_str(&format!("; {} {}", trace.label, cells.join("   ").trim()));
        }

        let highest = self.rows.iter().map(|row| row.color).max().unwrap_or(0);
        canvas.save(path, &alt, highest)?;
        Ok(RenderedChart {
            path: path.to_path_buf(),
            width: u32::try_from(WIDTH).context("chart width exceeds u32")?,
            height: u32::try_from(height).context("chart height exceeds u32")?,
            alt,
        })
    }
}

fn fetch_wan_if_exists(
    rrd: &rrd::Store,
    wan: &str,
    cf: &str,
    range: ChartRange,
) -> Result<Option<BTreeMap<String, rrd::Series>>> {
    let path = rrd.wan_path(wan)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    Ok(Some(rrd.fetch_wan(
        wan,
        cf,
        range.start,
        range.end,
        rrd::STEP_SECS,
    )?))
}

fn wan_trace_label(wan: &str, suffix: &str, incident_wans: &BTreeSet<String>) -> String {
    if incident_wans.contains(wan) {
        format!("{wan} [incident] {suffix}")
    } else {
        format!("{wan} {suffix}")
    }
}

fn wan_trace_stroke(wan: &str, incident_wans: &BTreeSet<String>) -> usize {
    if incident_wans.is_empty() || incident_wans.contains(wan) {
        8
    } else {
        5
    }
}

/// Render 30-day cumulative daily download and upload GiB per WAN.
pub fn render_usage(usage: &UsageStore, wans: &[String], out_path: &Path) -> Result<RenderedChart> {
    render_usage_in_tz(usage, wans, "UTC", out_path)
}

/// Render 30-day cumulative daily download and upload GiB per WAN in `timezone`.
pub fn render_usage_in_tz(
    usage: &UsageStore,
    wans: &[String],
    timezone: &str,
    out_path: &Path,
) -> Result<RenderedChart> {
    ensure!(!wans.is_empty(), "usage chart requires at least one WAN");

    let latest = wans
        .iter()
        .filter_map(|wan| usage.wan(wan))
        .flat_map(|entry| entry.days.iter().map(|bucket| bucket.start))
        .max()
        .unwrap_or_else(Utc::now);
    let cutoff = latest - Duration::days(USAGE_WINDOW_DAYS - 1);

    let mut all_dates: BTreeSet<i64> = BTreeSet::new();
    for wan in wans {
        if let Some(entry) = usage.wan(wan) {
            for bucket in &entry.days {
                if bucket.start >= cutoff && bucket.start <= latest {
                    all_dates.insert(bucket.start.timestamp());
                }
            }
        }
    }

    let timestamps: Vec<i64> = all_dates.into_iter().collect();
    let range = match (timestamps.first().copied(), timestamps.last().copied()) {
        (Some(start), Some(end)) => ChartRange { start, end },
        _ => ChartRange {
            start: cutoff.timestamp(),
            end: latest.timestamp(),
        },
    };

    let title = if wans.len() == 1 {
        "Data usage"
    } else {
        "30-day cumulative data usage"
    };
    let mut chart = Chart::new(title, Unit::Usage, range).with_timezone(timezone);
    let mut color_index = 0usize;

    for wan in wans {
        let mut by_day: BTreeMap<i64, (u64, u64)> = BTreeMap::new();
        if let Some(entry) = usage.wan(wan) {
            for bucket in &entry.days {
                if bucket.start >= cutoff && bucket.start <= latest {
                    let ts = bucket.start.timestamp();
                    let slot = by_day.entry(ts).or_insert((0, 0));
                    slot.0 = slot.0.saturating_add(bucket.rx_bytes);
                    slot.1 = slot.1.saturating_add(bucket.tx_bytes);
                }
            }
        }

        let (down_values, up_values) = if by_day.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            let mut down = Vec::with_capacity(timestamps.len());
            let mut up = Vec::with_capacity(timestamps.len());
            let mut rx_total = 0u64;
            let mut tx_total = 0u64;
            for &ts in &timestamps {
                if let Some(&(rx, tx)) = by_day.get(&ts) {
                    rx_total = rx_total.saturating_add(rx);
                    tx_total = tx_total.saturating_add(tx);
                }
                down.push(Some(rx_total as f64 / BYTES_PER_GIB));
                up.push(Some(tx_total as f64 / BYTES_PER_GIB));
            }
            (down, up)
        };

        let down_color = series_color(color_index);
        color_index += 1;
        let up_color = series_color(color_index);
        color_index += 1;

        let (down_label, up_label) = if wans.len() == 1 {
            ("Downloaded".to_owned(), "Uploaded".to_owned())
        } else {
            (format!("{wan} Download"), format!("{wan} Upload"))
        };
        chart.rows.push(Trace::new(
            down_label,
            Unit::Usage,
            down_color,
            timestamps.clone(),
            down_values,
        ));
        chart.rows.push(Trace::new(
            up_label,
            Unit::Usage,
            up_color,
            timestamps.clone(),
            up_values,
        ));
    }

    chart.draw(out_path)
}

/// Render overlaid download and upload throughput in Mbps for one or more WANs.
pub fn render_speed(
    rrd: &rrd::Store,
    wans: &[String],
    range: ChartRange,
    incident_wans: &BTreeSet<String>,
    out_path: &Path,
) -> Result<RenderedChart> {
    render_speed_in_tz(rrd, wans, range, incident_wans, "UTC", out_path)
}

/// Render overlaid download and upload throughput in Mbps in `timezone`.
pub fn render_speed_in_tz(
    rrd: &rrd::Store,
    wans: &[String],
    range: ChartRange,
    incident_wans: &BTreeSet<String>,
    timezone: &str,
    out_path: &Path,
) -> Result<RenderedChart> {
    ensure!(!wans.is_empty(), "speed chart requires at least one WAN");
    ensure!(range.end >= range.start, "invalid speed chart range");

    let mut chart = Chart::new("WAN throughput", Unit::Mbps, range).with_timezone(timezone);
    let mut color_index = 0usize;

    for wan in wans {
        let fetched = fetch_wan_if_exists(rrd, wan, "AVERAGE", range)?;
        let stroke = wan_trace_stroke(wan, incident_wans);

        for (ds_name, direction) in [("rx_bps", "Download"), ("tx_bps", "Upload")] {
            let (timestamps, values) = fetched
                .as_ref()
                .and_then(|map| map.get(ds_name))
                .map_or_else(
                    || (Vec::new(), Vec::new()),
                    |series| {
                        let mbps = series
                            .values
                            .iter()
                            .map(|val| val.map(|bps| bps / BITS_PER_MBPS))
                            .collect();
                        (series.timestamps.clone(), mbps)
                    },
                );
            let color = series_color(color_index);
            color_index += 1;
            chart.rows.push(
                Trace::new(
                    wan_trace_label(wan, direction, incident_wans),
                    Unit::Mbps,
                    color,
                    timestamps,
                    values,
                )
                .with_stroke(stroke),
            );
        }
    }

    chart.draw(out_path)
}

/// Render overlaid gateway and external IPv4/IPv6 latency in milliseconds per WAN.
pub fn render_latency(
    rrd: &rrd::Store,
    wans: &[String],
    range: ChartRange,
    incident_wans: &BTreeSet<String>,
    out_path: &Path,
) -> Result<RenderedChart> {
    ensure!(!wans.is_empty(), "latency chart requires at least one WAN");
    ensure!(range.end >= range.start, "invalid latency chart range");

    const RTT_TARGETS: [(&str, &str); 4] = [
        ("gw4_rtt", "Gateway IPv4"),
        ("gw6_rtt", "Gateway IPv6"),
        ("ext4_rtt", "External IPv4"),
        ("ext6_rtt", "External IPv6"),
    ];

    let mut chart = Chart::new("WAN latency", Unit::Latency, range);
    let mut color_index = 0usize;

    for wan in wans {
        let avg_map = fetch_wan_if_exists(rrd, wan, "AVERAGE", range)?;
        let max_map = fetch_wan_if_exists(rrd, wan, "MAX", range)?;
        let stroke = wan_trace_stroke(wan, incident_wans);
        let mut added_for_wan = 0usize;

        for (ds_name, target_label) in RTT_TARGETS {
            let color = series_color(color_index);
            color_index += 1;

            let Some(avg_series) = avg_map.as_ref().and_then(|map| map.get(ds_name)) else {
                continue;
            };
            if !avg_series.values.iter().any(Option::is_some) {
                continue;
            }
            let peak = max_map
                .as_ref()
                .and_then(|map| map.get(ds_name))
                .map(|series| maximum(&series.values))
                .filter(|&val| val > 0.0);

            chart.rows.push(
                Trace::new(
                    wan_trace_label(wan, target_label, incident_wans),
                    Unit::Latency,
                    color,
                    avg_series.timestamps.clone(),
                    avg_series.values.clone(),
                )
                .with_stroke(stroke)
                .with_peak(peak),
            );
            added_for_wan += 1;
        }

        if added_for_wan == 0 {
            chart.rows.push(
                Trace::new(
                    wan_trace_label(wan, "Gateway IPv4", incident_wans),
                    Unit::Latency,
                    series_color(color_index),
                    Vec::new(),
                    Vec::new(),
                )
                .with_stroke(stroke),
            );
            color_index += 1;
        }
    }

    chart.draw(out_path)
}

/// Render overlaid gateway and external IPv4/IPv6 packet loss in percent per WAN.
pub fn render_packet_loss(
    rrd: &rrd::Store,
    wans: &[String],
    range: ChartRange,
    incident_wans: &BTreeSet<String>,
    out_path: &Path,
) -> Result<RenderedChart> {
    ensure!(
        !wans.is_empty(),
        "packet loss chart requires at least one WAN"
    );
    ensure!(range.end >= range.start, "invalid packet loss chart range");

    const LOSS_TARGETS: [(&str, &str); 4] = [
        ("gw4_loss", "Gateway IPv4"),
        ("gw6_loss", "Gateway IPv6"),
        ("ext4_loss", "External IPv4"),
        ("ext6_loss", "External IPv6"),
    ];

    let mut chart = Chart::new("WAN packet loss", Unit::Percent, range);
    let mut color_index = 0usize;

    for wan in wans {
        let avg_map = fetch_wan_if_exists(rrd, wan, "AVERAGE", range)?;
        let max_map = fetch_wan_if_exists(rrd, wan, "MAX", range)?;
        let stroke = wan_trace_stroke(wan, incident_wans);
        let mut added_for_wan = 0usize;

        for (ds_name, target_label) in LOSS_TARGETS {
            let color = series_color(color_index);
            color_index += 1;

            let Some(avg_series) = avg_map.as_ref().and_then(|map| map.get(ds_name)) else {
                continue;
            };
            if !avg_series.values.iter().any(Option::is_some) {
                continue;
            }
            let peak = max_map
                .as_ref()
                .and_then(|map| map.get(ds_name))
                .map(|series| maximum(&series.values))
                .filter(|&val| val > 0.0);

            chart.rows.push(
                Trace::new(
                    wan_trace_label(wan, target_label, incident_wans),
                    Unit::Percent,
                    color,
                    avg_series.timestamps.clone(),
                    avg_series.values.clone(),
                )
                .with_stroke(stroke)
                .with_peak(peak),
            );
            added_for_wan += 1;
        }

        if added_for_wan == 0 {
            chart.rows.push(
                Trace::new(
                    wan_trace_label(wan, "Gateway IPv4", incident_wans),
                    Unit::Percent,
                    series_color(color_index),
                    Vec::new(),
                    Vec::new(),
                )
                .with_stroke(stroke),
            );
            color_index += 1;
        }
    }

    chart.draw(out_path)
}

/// Render overall CPU, each logical core `cpu0..cpuN`, and RAM utilization in percent.
pub fn render_cpu_ram(
    rrd: &rrd::Store,
    core_count: usize,
    range: ChartRange,
    out_path: &Path,
) -> Result<RenderedChart> {
    ensure!(range.end >= range.start, "invalid CPU/RAM chart range");

    let fetched = if rrd.host_path().try_exists()? {
        Some(rrd.fetch_host("AVERAGE", range.start, range.end, rrd::STEP_SECS)?)
    } else {
        None
    };

    let mut chart = Chart::new("Host CPU and RAM", Unit::Percent, range);
    let mut specs: Vec<(String, String)> = Vec::with_capacity(core_count + 2);
    specs.push(("overall_cpu".to_owned(), "Overall CPU".to_owned()));
    for core in 0..core_count {
        specs.push((format!("cpu{core}"), format!("CPU{core}")));
    }
    specs.push(("mem_used".to_owned(), "RAM".to_owned()));

    for (idx, (ds_name, label)) in specs.into_iter().enumerate() {
        let (timestamps, values) = fetched
            .as_ref()
            .and_then(|map| map.get(&ds_name))
            .map_or_else(
                || (Vec::new(), Vec::new()),
                |series| (series.timestamps.clone(), series.values.clone()),
            );
        chart.rows.push(Trace::new(
            label,
            Unit::Percent,
            series_color(idx),
            timestamps,
            values,
        ));
    }

    chart.draw(out_path)
}

/// Render MWAN hardware offload flows and temperature when `mwan-daemon.rrd` exists.
///
/// Returns `Ok(None)` on hosts without `mwan-daemon.rrd`.
pub fn render_mwan_offload(
    rrd: &rrd::Store,
    range: ChartRange,
    out_path: &Path,
) -> Result<Option<RenderedChart>> {
    render_mwan_offload_in_tz(rrd, range, "UTC", out_path)
}

/// Render MWAN hardware offload flows and temperature in the specified `timezone`.
pub fn render_mwan_offload_in_tz(
    rrd: &rrd::Store,
    range: ChartRange,
    timezone: &str,
    out_path: &Path,
) -> Result<Option<RenderedChart>> {
    ensure!(range.end >= range.start, "invalid offload chart range");

    let Some(fetched) = rrd.fetch_daemon("AVERAGE", range.start, range.end, rrd::STEP_SECS)? else {
        return Ok(None);
    };

    let mut chart =
        Chart::new("MWAN offload and temperature", Unit::Flows, range).with_timezone(timezone);

    for (idx, (ds_name, label, unit)) in [
        ("dp_flows_offloaded", "Offloaded flows", Unit::Flows),
        ("dp_flows_software", "Software flows", Unit::Flows),
        ("temp_c", "Temperature (right)", Unit::Celsius),
    ]
    .into_iter()
    .enumerate()
    {
        let (timestamps, values) = fetched.get(ds_name).map_or_else(
            || (Vec::new(), Vec::new()),
            |series| (series.timestamps.clone(), series.values.clone()),
        );
        chart.rows.push(Trace::new(
            label.to_owned(),
            unit,
            series_color(idx),
            timestamps,
            values,
        ));
    }

    Ok(Some(chart.draw(out_path)?))
}

/// Render detailed CPU breakdown (`User`, `Nice`, `System`, `Interrupt`), `Threads` on the right
/// axis, `Overall CPU`, and per-core `CPU0..CPUN` in `timezone`.
pub fn render_cpu_threads(
    rrd: &rrd::Store,
    core_count: usize,
    range: ChartRange,
    title: &str,
    timezone: &str,
    out_path: &Path,
) -> Result<RenderedChart> {
    ensure!(range.end >= range.start, "invalid CPU/threads chart range");
    let host = if rrd.host_path().try_exists()? {
        Some(rrd.fetch_host("AVERAGE", range.start, range.end, rrd::STEP_SECS)?)
    } else {
        None
    };
    let system = rrd.fetch_system("AVERAGE", range.start, range.end, rrd::STEP_SECS)?;
    let mut chart = Chart::new(title, Unit::Percent, range).with_timezone(timezone);

    let take_series = |map: &Option<BTreeMap<String, rrd::Series>>, name: &str| {
        map.as_ref().and_then(|m| m.get(name)).map_or_else(
            || (Vec::new(), Vec::new()),
            |s| (s.timestamps.clone(), s.values.clone()),
        )
    };

    if system.is_some() {
        for (ds, label, color, unit) in [
            ("user", "User", 5u8, Unit::Percent),
            ("nice", "Nice", 4, Unit::Percent),
            ("system", "System", 3, Unit::Percent),
            ("interrupt", "Interrupt", 6, Unit::Percent),
            ("threads", "Threads (right)", 7, Unit::Threads),
        ] {
            let (ts, vals) = take_series(&system, ds);
            chart
                .rows
                .push(Trace::new(label.to_owned(), unit, color, ts, vals));
        }
    }

    let (ts, vals) = take_series(&host, "overall_cpu");
    chart.rows.push(Trace::new(
        "Overall CPU".to_owned(),
        Unit::Percent,
        8,
        ts,
        vals,
    ));
    for core in 0..core_count {
        let ds = format!("cpu{core}");
        let (ts, vals) = take_series(&host, &ds);
        let color = EXTRA_COLOR + (core as u8 % EXTRA_COLORS.len() as u8);
        chart.rows.push(Trace::new(
            format!("CPU{core}"),
            Unit::Percent,
            color,
            ts,
            vals,
        ));
    }

    chart.draw(out_path)
}

/// Render detailed memory breakdown (`Active`, `Inactive`, `Free`, `Cached`, `Unreclaimable slab`)
/// alongside overall `RAM` used percent in `timezone`.
pub fn render_memory_breakdown(
    rrd: &rrd::Store,
    range: ChartRange,
    title: &str,
    timezone: &str,
    out_path: &Path,
) -> Result<RenderedChart> {
    ensure!(range.end >= range.start, "invalid memory chart range");
    let host = if rrd.host_path().try_exists()? {
        Some(rrd.fetch_host("AVERAGE", range.start, range.end, rrd::STEP_SECS)?)
    } else {
        None
    };
    let system = rrd.fetch_system("AVERAGE", range.start, range.end, rrd::STEP_SECS)?;
    let mut chart = Chart::new(title, Unit::Percent, range).with_timezone(timezone);

    let take_series = |map: &Option<BTreeMap<String, rrd::Series>>, name: &str| {
        map.as_ref().and_then(|m| m.get(name)).map_or_else(
            || (Vec::new(), Vec::new()),
            |s| (s.timestamps.clone(), s.values.clone()),
        )
    };

    if system.is_some() {
        for (ds, label, color) in [
            ("mem_active", "Active", 5u8),
            ("mem_inactive", "Inactive", 4),
            ("mem_free", "Free", 6),
            ("mem_cached", "Cached", 3),
            ("mem_unreclaimable", "Unreclaimable slab", 7),
        ] {
            let (ts, vals) = take_series(&system, ds);
            chart
                .rows
                .push(Trace::new(label.to_owned(), Unit::Percent, color, ts, vals));
        }
    }
    let (ts, vals) = take_series(&host, "mem_used");
    chart
        .rows
        .push(Trace::new("RAM".to_owned(), Unit::Percent, 8, ts, vals));

    chart.draw(out_path)
}

/// One device's bidirectional download and upload rate series (in Mbps) for `render_device_traffic`.
#[derive(Debug, Clone)]
pub struct DeviceTrafficSeries {
    pub label: String,
    pub down_mbps: Vec<Option<f64>>,
    pub up_mbps: Vec<Option<f64>>,
}

/// Render a bidirectional per-device traffic chart (`down + / up -`) in `timezone`.
///
/// Each entry in `series` is plotted above zero for download and below zero for upload, while
/// the legend displays combined download plus upload min/max/avg rates.
pub fn render_device_traffic(
    title: &str,
    series: &[DeviceTrafficSeries],
    range: ChartRange,
    timezone: &str,
    out_path: &Path,
) -> Result<RenderedChart> {
    ensure!(
        range.end > range.start && !series.is_empty() && series.len() <= MAX_TRACES,
        "invalid device traffic chart inputs"
    );
    let max_down = series
        .iter()
        .flat_map(|row| row.down_mbps.iter().flatten().copied())
        .filter(|v| v.is_finite())
        .fold(0.0, f64::max);
    let max_up = series
        .iter()
        .flat_map(|row| row.up_mbps.iter().flatten().copied())
        .filter(|v| v.is_finite())
        .fold(0.0, f64::max);
    let ceiling = (max_down * 1.15).max(1.0);
    let floor = -(max_up * 1.15).max(ceiling * 0.05);

    let height = 4 * (24 + 240 + 6 + series.len() * 12 + 8);
    let mut canvas = Canvas::new(WIDTH, height);
    let zone = zone_label(range.end, timezone);
    let mut alt = format!("{title} ({zone})");
    let title_font = Text::new(9.0)?;
    let axis_font = Text::new(8.0)?;
    let legend_font = Text::new(7.0)?;
    title_font.centered(&mut canvas, WIDTH / 2, 48, &alt);

    let y_values: Vec<f64> = axis_ticks(0.0, ceiling);
    let labels: Vec<(f64, String)> = y_values
        .into_iter()
        .map(|v| (v, Unit::BitRate.format(v, true)))
        .collect();
    let left = 78
        + labels
            .iter()
            .map(|(_, label)| axis_font.width(label))
            .max()
            .unwrap_or(0);
    let right = WIDTH - 86;
    let scale_y = |v: f64| {
        BOTTOM
            - (((v - floor) / (ceiling - floor)).clamp(0.0, 1.0) * (BOTTOM - TOP) as f64) as usize
    };
    let span = (range.end - range.start).max(1);
    let scale_x =
        |t: i64| left + ((t - range.start).clamp(0, span) * (right - left) as i64 / span) as usize;

    for (v, label) in labels {
        let y = scale_y(v);
        axis_font.draw(&mut canvas, left - 44 - axis_font.width(&label), y, &label);
        canvas.line((left, y), (right, y), 2, 2);
        canvas.line((left - 30, y), (left, y), 1, 2);
    }
    let zero_y = scale_y(0.0);
    canvas.line((left, zero_y), (right, zero_y), 10, 4);

    for (t, label) in ticks(range.start, range.end, timezone, false) {
        let x = scale_x(t);
        canvas.line((x, TOP), (x, BOTTOM), 2, 2);
        canvas.line((x, BOTTOM), (x, BOTTOM + 30), 1, 2);
        for (row_idx, line_text) in label.lines().enumerate() {
            axis_font.centered(&mut canvas, x, BOTTOM + 58 + row_idx * 47, line_text);
        }
    }
    canvas.line((left, TOP), (left, BOTTOM), 1, 3);
    canvas.line((left, BOTTOM), (right, BOTTOM), 1, 3);

    let combined_traces: Vec<Trace> = series
        .iter()
        .enumerate()
        .map(|(idx, row)| {
            let color = match row.label.as_str() {
                "Other" => 9,
                "Total" => 10,
                _ => [5u8, 6, 3, 4, 8][idx % 5],
            };
            let combined: Vec<Option<f64>> = row
                .down_mbps
                .iter()
                .zip(row.up_mbps.iter())
                .map(|(d, u)| match (d, u) {
                    (Some(dv), Some(uv)) => Some(dv + uv),
                    (Some(dv), None) => Some(*dv),
                    (None, Some(uv)) => Some(*uv),
                    (None, None) => None,
                })
                .collect();
            Trace::new(
                row.label.clone(),
                Unit::BitRate,
                color,
                Vec::new(),
                combined,
            )
        })
        .collect();

    let stats: Vec<_> = combined_traces.iter().map(Trace::cells).collect();
    let widths: [usize; 3] = std::array::from_fn(|i| {
        stats
            .iter()
            .map(|cells| legend_font.width(&cells[i]))
            .max()
            .unwrap_or(0)
    });
    let label_width = combined_traces
        .iter()
        .map(|trace| legend_font.width(&trace.label))
        .max()
        .unwrap_or(0);
    let available = WIDTH.saturating_sub(128 + 3 * 48 + 24 + widths.iter().sum::<usize>());
    let first = 128 + label_width.min(available) + 48;
    let second = first + widths[0] + 48;
    let third = second + widths[1] + 48;

    for (idx, (row, trace)) in series.iter().zip(&combined_traces).enumerate() {
        let stroke = if row.label == "Total" { 8 } else { 5 };
        for (values, sign) in [(&row.down_mbps, 1.0), (&row.up_mbps, -1.0)] {
            let count = values.len().max(1);
            let mut prev = None;
            for (i, val) in values.iter().enumerate() {
                let Some(v) = val else {
                    prev = None;
                    continue;
                };
                if !v.is_finite() {
                    prev = None;
                    continue;
                }
                let x = left + (right - left) * (i + 1) / count;
                let y = scale_y(sign * *v);
                canvas.line(prev.unwrap_or((x, y)), (x, y), trace.color, stroke);
                prev = Some((x, y));
            }
        }
        let cells = &stats[idx];
        let y = 4 * (24 + 240 + 6 + idx * 12 + 6);
        canvas.line((40, y - 5), (104, y - 5), trace.color, 11);
        let fitted = legend_font.fit(&trace.label, available);
        legend_font.draw(&mut canvas, 128, y, &fitted);
        for (x, cell) in [first, second, third].into_iter().zip(cells) {
            legend_font.draw(&mut canvas, x, y, cell);
        }
        alt.push_str(&format!("; {} {}", trace.label, cells.join("   ").trim()));
    }

    let highest = combined_traces
        .iter()
        .map(|row| row.color)
        .max()
        .unwrap_or(0);
    canvas.save(out_path, &alt, highest)?;
    Ok(RenderedChart {
        path: out_path.to_path_buf(),
        width: u32::try_from(WIDTH).context("chart width exceeds u32")?,
        height: u32::try_from(height).context("chart height exceeds u32")?,
        alt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loss::rrd::HostSample;
    use crate::loss::rrd::WanSample;
    use crate::platform::BgpPeerSnapshot;
    use crate::platform::BgpSnapshot;
    use crate::platform::CardMetricsSnapshot;
    use crate::platform::DaemonSnapshot;
    use crate::platform::ForwardingSnapshot;
    use crate::platform::ForwardingState;

    struct DecodedPng {
        width: u32,
        height: u32,
        color_type: png::ColorType,
        bit_depth: png::BitDepth,
        description: String,
        pixels: Vec<u8>,
    }

    fn decode_png(path: &Path) -> Result<DecodedPng> {
        let mut reader =
            png::Decoder::new(std::io::BufReader::new(File::open(path)?)).read_info()?;
        let info = reader.info();
        let width = info.width;
        let height = info.height;
        let color_type = info.color_type;
        let bit_depth = info.bit_depth;
        let description = info
            .utf8_text
            .iter()
            .find(|chunk| chunk.keyword == "Description")
            .context("missing iTXt Description chunk")?
            .get_text()?;
        let mut pixels = vec![
            0u8;
            reader
                .output_buffer_size()
                .context("PNG output buffer size overflow")?
        ];
        reader.next_frame(&mut pixels)?;
        Ok(DecodedPng {
            width,
            height,
            color_type,
            bit_depth,
            description,
            pixels,
        })
    }

    fn sample_daemon_snapshot(
        ts: i64,
        offloaded: u64,
        software: u64,
        temp_mc: i32,
    ) -> Result<DaemonSnapshot> {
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
                peers: vec![BgpPeerSnapshot {
                    address: "192.0.2.1".to_owned(),
                    afi: "ipv4".to_owned(),
                    session_state: "Established".to_owned(),
                    established: true,
                    up_since_epoch: ts - 3600,
                }],
            }),
            ovs: None,
            card_metrics: Some(CardMetricsSnapshot {
                configured: true,
                available: true,
                bridge: "br-mwan".to_owned(),
                interval_millis: 1000,
                collected_at_epoch: ts,
                sample_sequence: 1,
                chip_internal_oob_total: 0,
                chip_internal_oob_per_sec: 0,
                hairpin_oob_total: 0,
                dp_flows_total: offloaded + software,
                dp_flows_offloaded: offloaded,
                dp_flows_software: software,
                sw_packets_per_sec: 450,
                chip_share_percent: 80,
                stuck_drop_flows: 0,
                conntrack_total: 1000,
                conntrack_ipv6_destinations: 20,
                learned_table6_entries: 10,
                rev_flow_table_per_sec: 5,
                table0_refreshes_per_min: 1,
                ovs_pid: 100,
                ovs_restarts: 0,
                ovs_uptime_seconds: 3600,
                temperature_millicelsius: Some(temp_mc),
                active_alerts: Vec::new(),
            }),
            system_info: None,
            failed_units: Vec::new(),
        })
    }

    #[test]
    fn render_single_wan_two_core_openwrt_fixture() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = rrd::Store::open(&dir.path().join("rrd"))?;
        let base = 1_700_000_040i64;

        for step in 1..=5i64 {
            let ts = base + step * 60;
            store.record_wan(
                "sonic",
                ts,
                &WanSample {
                    rx_bps: Some(150_000_000.0 + step as f64 * 10_000_000.0),
                    tx_bps: Some(40_000_000.0 + step as f64 * 5_000_000.0),
                    gw4_loss: Some(0.0),
                    gw6_loss: Some(1.5),
                    ext4_loss: Some(0.5),
                    ext6_loss: Some(2.0),
                    gw4_rtt: Some(1.2),
                    gw6_rtt: Some(1.5),
                    ext4_rtt: Some(8.4),
                    ext6_rtt: Some(9.2),
                    drops: Some(0.0),
                },
            )?;
            store.record_host(
                ts,
                &HostSample {
                    overall_cpu: Some(32.0 + step as f64),
                    core_cpu: vec![Some(28.0 + step as f64), Some(36.0 + step as f64)],
                    mem_used: Some(58.5),
                },
            )?;
        }

        let mut usage = UsageStore::new("UTC")?;
        let day0: DateTime<Utc> = "2026-06-01T00:00:00Z".parse()?;
        usage.record("sonic", "eth0", "boot-1", day0, 0, 0)?;
        usage.record(
            "sonic",
            "eth0",
            "boot-1",
            day0 + Duration::hours(1),
            5 * 1_073_741_824,
            1_073_741_824,
        )?;
        usage.record(
            "sonic",
            "eth0",
            "boot-1",
            day0 + Duration::days(1) + Duration::hours(1),
            12 * 1_073_741_824,
            3 * 1_073_741_824,
        )?;

        let wans = vec!["sonic".to_owned()];
        let range = ChartRange {
            start: base,
            end: base + 300,
        };
        let incidents = BTreeSet::new();
        let out = dir.path().join("charts");

        let usage_chart = render_usage(&usage, &wans, &out.join("usage.png"))?;
        let speed_chart = render_speed(&store, &wans, range, &incidents, &out.join("speed.png"))?;
        let latency_chart =
            render_latency(&store, &wans, range, &incidents, &out.join("latency.png"))?;
        let loss_chart =
            render_packet_loss(&store, &wans, range, &incidents, &out.join("loss.png"))?;
        let cpu_chart = render_cpu_ram(&store, 2, range, &out.join("cpu.png"))?;
        let offload = render_mwan_offload(&store, range, &out.join("offload.png"))?;

        assert!(offload.is_none());
        assert!(!out.join("offload.png").try_exists()?);

        for (chart, expected_unit, expected_label) in [
            (&usage_chart, "GiB", "Downloaded"),
            (&speed_chart, "Mbps", "sonic"),
            (&latency_chart, "ms", "sonic"),
            (&loss_chart, "%", "sonic"),
            (&cpu_chart, "%", "CPU1"),
        ] {
            let decoded = decode_png(&chart.path)?;
            assert_eq!(chart.width, 2000);
            assert_eq!(decoded.width, 2000);
            assert!(decoded.height > 0);
            assert_eq!(chart.height, decoded.height);
            assert_eq!(decoded.color_type, png::ColorType::Indexed);
            assert_eq!(decoded.bit_depth, png::BitDepth::Eight);
            assert_eq!(decoded.description, chart.alt);
            assert!(
                decoded.description.contains(expected_unit),
                "expected unit {expected_unit} in: {}",
                decoded.description
            );
            assert!(
                decoded.description.contains(expected_label),
                "expected label {expected_label} in: {}",
                decoded.description
            );
            assert!(!decoded.pixels.is_empty());
        }

        assert!(cpu_chart.alt.contains("Overall CPU"));
        assert!(cpu_chart.alt.contains("CPU0"));
        assert!(cpu_chart.alt.contains("CPU1"));
        assert!(cpu_chart.alt.contains("RAM"));
        Ok(())
    }

    #[test]
    fn render_two_wan_eight_core_mwan_fixture_with_offload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = rrd::Store::open(&dir.path().join("rrd"))?;
        let base = 1_700_000_040i64;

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
                    ext4_loss: Some(0.25),
                    ext6_loss: Some(0.0),
                    gw4_rtt: Some(0.8),
                    gw6_rtt: Some(0.9),
                    ext4_rtt: Some(7.2),
                    ext6_rtt: Some(7.5),
                    drops: Some(0.0),
                },
            )?;
            store.record_wan(
                "wan-backup",
                ts,
                &WanSample {
                    rx_bps: Some(100_000_000.0),
                    tx_bps: Some(50_000_000.0),
                    gw4_loss: Some(2.5),
                    gw6_loss: None,
                    ext4_loss: Some(3.0),
                    ext6_loss: None,
                    gw4_rtt: Some(12.0),
                    gw6_rtt: None,
                    ext4_rtt: Some(25.0),
                    ext6_rtt: None,
                    drops: Some(4.0),
                },
            )?;
            store.record_host(
                ts,
                &HostSample {
                    overall_cpu: Some(45.0),
                    core_cpu: vec![
                        Some(10.0),
                        Some(20.0),
                        Some(30.0),
                        Some(40.0),
                        Some(50.0),
                        Some(60.0),
                        Some(70.0),
                        Some(80.0),
                    ],
                    mem_used: Some(41.0),
                },
            )?;
            let snapshot = sample_daemon_snapshot(ts, 1200 + step as u64 * 10, 300, 54_500)?;
            store.record_daemon(ts, Some(&snapshot))?;
        }

        let mut usage = UsageStore::new("UTC")?;
        let day0: DateTime<Utc> = "2026-06-01T00:00:00Z".parse()?;
        usage.record("wan-primary", "eth0", "b1", day0, 0, 0)?;
        usage.record(
            "wan-primary",
            "eth0",
            "b1",
            day0 + Duration::hours(1),
            20 * 1_073_741_824,
            4 * 1_073_741_824,
        )?;
        usage.record("wan-backup", "eth1", "b1", day0, 0, 0)?;
        usage.record(
            "wan-backup",
            "eth1",
            "b1",
            day0 + Duration::hours(1),
            2 * 1_073_741_824,
            512 * 1_048_576,
        )?;

        let wans = vec!["wan-primary".to_owned(), "wan-backup".to_owned()];
        let range = ChartRange {
            start: base,
            end: base + 300,
        };
        let mut incidents = BTreeSet::new();
        incidents.insert("wan-backup".to_owned());
        let out = dir.path().join("charts");

        let usage_chart = render_usage(&usage, &wans, &out.join("usage.png"))?;
        let speed_chart = render_speed(&store, &wans, range, &incidents, &out.join("speed.png"))?;
        let latency_chart =
            render_latency(&store, &wans, range, &incidents, &out.join("latency.png"))?;
        let loss_chart =
            render_packet_loss(&store, &wans, range, &incidents, &out.join("loss.png"))?;
        let cpu_chart = render_cpu_ram(&store, 8, range, &out.join("cpu.png"))?;
        let offload_chart = render_mwan_offload(&store, range, &out.join("offload.png"))?
            .context("expected offload chart when mwan-daemon.rrd exists")?;

        for (chart, expected_unit) in [
            (&usage_chart, "GiB"),
            (&speed_chart, "Mbps"),
            (&latency_chart, "ms"),
            (&loss_chart, "%"),
            (&cpu_chart, "%"),
            (&offload_chart, "flows"),
        ] {
            let decoded = decode_png(&chart.path)?;
            assert_eq!(decoded.width, 2000);
            assert!(decoded.height > 0);
            assert_eq!(decoded.color_type, png::ColorType::Indexed);
            assert_eq!(decoded.bit_depth, png::BitDepth::Eight);
            assert!(
                decoded.description.contains(expected_unit),
                "expected {expected_unit} in {}",
                decoded.description
            );
        }

        for chart in [&usage_chart, &speed_chart, &latency_chart, &loss_chart] {
            assert!(chart.alt.contains("wan-primary"));
            assert!(chart.alt.contains("wan-backup"));
        }
        assert!(speed_chart.alt.contains("wan-backup [incident]"));
        assert!(latency_chart.alt.contains("wan-backup [incident]"));
        assert!(loss_chart.alt.contains("wan-backup [incident]"));
        assert!(cpu_chart.alt.contains("CPU0"));
        assert!(cpu_chart.alt.contains("CPU7"));
        assert!(cpu_chart.alt.contains("RAM"));
        assert!(offload_chart.alt.contains("Offloaded flows"));
        assert!(offload_chart.alt.contains("Software flows"));
        assert!(offload_chart.alt.contains("°C"));
        Ok(())
    }

    #[test]
    fn missing_samples_leave_visual_gap_between_segments() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("gap.png");
        let range = ChartRange { start: 0, end: 240 };
        let mut chart = Chart::new("Gap test", Unit::Percent, range);
        chart.rows.push(Trace::new(
            "wan0 Gateway IPv4".to_owned(),
            Unit::Percent,
            5,
            vec![0, 60, 120, 180, 240],
            vec![Some(50.0), Some(50.0), None, Some(50.0), Some(50.0)],
        ));
        chart.draw(&path)?;
        let decoded = decode_png(&path)?;
        let rows = decoded.pixels.as_chunks::<WIDTH>().0;
        let mid_x = WIDTH / 2;
        assert!(
            rows[TOP..BOTTOM].iter().all(|row| row[mid_x] != 5),
            "expected gap at missing midpoint sample"
        );
        Ok(())
    }

    #[test]
    fn axis_aligned_strokes_clip_at_canvas_edges() {
        let mut canvas = Canvas::new(WIDTH, 5);
        canvas.line((WIDTH + 1, 1), (WIDTH - 4, 1), 1, 2);
        canvas.line((WIDTH - 3, 6), (WIDTH - 3, 2), 2, 2);
        canvas.line((0, 4), (0, 4), 3, 2);
        let rows = canvas.pixels.as_chunks::<WIDTH>().0;
        assert_eq!(&rows[1][WIDTH - 5..], &[0, 1, 1, 1, 1]);
        assert_eq!(&rows[2][WIDTH - 4..], &[1, 2, 2, 1]);
        assert_eq!(&rows[3][..2], &[0, 0]);
        assert_eq!(&rows[4][..3], &[3, 3, 0]);
        assert_eq!(&rows[4][WIDTH - 4..], &[0, 2, 2, 0]);
    }

    #[test]
    fn ping_strip_renders_pacific_labels_loss_and_dns_drops() -> Result<()> {
        use crate::loss::journal::MinutePingPoint;
        use crate::loss::probe::TargetStats;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ping-strip.png");
        let start = 1_766_808_000_i64; // 2025-12-26 20:00 PST
        let end = start + 86_400;
        let rows = vec![
            PingStripRow {
                label: "Quad9 IPv4".to_owned(),
                internal: false,
                totals: TargetStats {
                    sent: 100,
                    measured: 100,
                    received: 98,
                    lost: 2,
                    rtt_sum_us: 98 * 3_400,
                    rtt_min_us: 2_000,
                    rtt_max_us: 12_000,
                    ..TargetStats::default()
                },
                points: vec![MinutePingPoint {
                    end: start + 60,
                    min_ms: Some(2.0),
                    avg_ms: Some(3.4),
                    max_ms: Some(12.0),
                    had_loss: true,
                }],
            },
            PingStripRow {
                label: "Internal ping (LAN) IPv4".to_owned(),
                internal: true,
                totals: TargetStats {
                    sent: 100,
                    measured: 100,
                    received: 100,
                    lost: 0,
                    rtt_sum_us: 100 * 300,
                    rtt_min_us: 200,
                    rtt_max_us: 500,
                    ..TargetStats::default()
                },
                points: vec![MinutePingPoint {
                    end: start + 60,
                    min_ms: Some(0.2),
                    avg_ms: Some(0.3),
                    max_ms: Some(0.5),
                    had_loss: false,
                }],
            },
        ];
        let rendered = render_ping_strip(
            "Ping latency and packet loss",
            &rows,
            &[(start + 60, 0)],
            ChartRange { start, end },
            "America/Los_Angeles",
            &path,
        )?;
        assert_eq!(rendered.width, 3000);
        let decoded = decode_png(&path)?;
        assert_eq!(decoded.color_type, png::ColorType::Indexed);
        assert!(
            decoded
                .description
                .contains("Ping latency and packet loss (PST)")
        );
        assert!(decoded.description.contains("Quad9 IPv4 2.00% 2 of 100"));
        assert!(
            decoded
                .description
                .contains("Internet loss 2.00% (2 of 100)")
        );
        assert!(decoded.description.contains("DNS drops 0"));
        Ok(())
    }

    #[test]
    fn device_traffic_chart_renders_bidirectional_series() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("talkers.png");
        let start = 1_766_808_000_i64;
        let end = start + 86_400;
        let series = vec![
            DeviceTrafficSeries {
                label: "LivingRmAppleTV".to_owned(),
                down_mbps: vec![Some(10.0), Some(45.0), Some(12.0)],
                up_mbps: vec![Some(0.5), Some(1.0), Some(0.2)],
            },
            DeviceTrafficSeries {
                label: "Total".to_owned(),
                down_mbps: vec![Some(15.0), Some(60.0), Some(18.0)],
                up_mbps: vec![Some(1.0), Some(2.0), Some(0.5)],
            },
        ];
        let rendered = render_device_traffic(
            "BerylAX traffic by device (down + / up -)",
            &series,
            ChartRange { start, end },
            "America/Los_Angeles",
            &path,
        )?;
        assert_eq!(rendered.width, 2000);
        let decoded = decode_png(&path)?;
        assert_eq!(decoded.color_type, png::ColorType::Indexed);
        assert!(
            decoded
                .description
                .contains("BerylAX traffic by device (down + / up -) (PST)")
        );
        assert!(decoded.description.contains("LivingRmAppleTV"));
        assert!(decoded.description.contains("Total"));
        Ok(())
    }
}
