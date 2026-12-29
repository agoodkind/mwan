//! 1 Hz dynamic-core host sampler and bounded ring buffer.

use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use chrono::DateTime;
use chrono::Duration;
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::fs;
use std::io;
use std::io::Read as _;
use std::path::Path;
use std::path::PathBuf;

/// Default number of 1 Hz samples retained in `RingBuffer` (two minutes).
pub const DEFAULT_HISTORY_CAPACITY: usize = 120;

/// Maximum retained capacity for the reusable procfs read buffer.
const MAX_READ_BUFFER_BYTES: usize = 16 * 1024;

/// Per-interface byte, packet, and drop counters read from `/proc/net/dev`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_drops: u64,
    pub tx_drops: u64,
}

impl InterfaceCounters {
    /// Compute the saturating counter increase from `previous` to `self`.
    pub fn delta(self, previous: Self) -> Self {
        Self {
            rx_bytes: self.rx_bytes.saturating_sub(previous.rx_bytes),
            tx_bytes: self.tx_bytes.saturating_sub(previous.tx_bytes),
            rx_packets: self.rx_packets.saturating_sub(previous.rx_packets),
            tx_packets: self.tx_packets.saturating_sub(previous.tx_packets),
            rx_drops: self.rx_drops.saturating_sub(previous.rx_drops),
            tx_drops: self.tx_drops.saturating_sub(previous.tx_drops),
        }
    }

    /// Return the combined receive and transmit drop count.
    pub fn total_drops(self) -> u64 {
        self.rx_drops.saturating_add(self.tx_drops)
    }
}

/// One 1 Hz snapshot of host CPU, memory, load, interface, softnet, and conntrack metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemSample {
    pub at: DateTime<Utc>,
    pub overall_cpu_pct: f64,
    pub core_cpu_pct: Vec<f64>,
    #[serde(default)]
    pub cpu_user_pct: f64,
    #[serde(default)]
    pub cpu_nice_pct: f64,
    #[serde(default)]
    pub cpu_system_pct: f64,
    #[serde(default)]
    pub cpu_interrupt_pct: f64,
    #[serde(default)]
    pub threads: Option<u64>,
    pub mem_used_pct: f64,
    pub mem_available_bytes: u64,
    #[serde(default)]
    pub mem_active_pct: Option<f64>,
    #[serde(default)]
    pub mem_inactive_pct: Option<f64>,
    #[serde(default)]
    pub mem_free_pct: Option<f64>,
    #[serde(default)]
    pub mem_cached_pct: Option<f64>,
    #[serde(default)]
    pub mem_unreclaimable_pct: Option<f64>,
    pub load_1m: f64,
    pub interfaces: BTreeMap<String, InterfaceCounters>,
    pub softnet_drops: u64,
    pub conntrack_count: u64,
}

/// Bounded FIFO buffer storing recent `SystemSample` snapshots.
#[derive(Debug, Clone)]
pub struct RingBuffer {
    capacity: usize,
    samples: VecDeque<SystemSample>,
}

impl Default for RingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_HISTORY_CAPACITY)
    }
}

impl RingBuffer {
    /// Create a ring buffer that retains at most `capacity` samples.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            samples: VecDeque::with_capacity(capacity.max(1)),
        }
    }

    /// Append a sample, evicting the oldest sample if the buffer is full.
    pub fn push(&mut self, sample: SystemSample) {
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    /// Return the number of stored samples.
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Return true if no samples are stored.
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Return the maximum number of samples this buffer retains.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Return the most recently pushed sample, if any.
    pub fn latest(&self) -> Option<&SystemSample> {
        self.samples.back()
    }

    /// Return the oldest retained sample, if any.
    pub fn oldest(&self) -> Option<&SystemSample> {
        self.samples.front()
    }

    /// Iterate over all retained samples from oldest to newest.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &SystemSample> {
        self.samples.iter()
    }

    /// Collect references to samples with timestamps in `[start, end]`.
    pub fn window(&self, start: DateTime<Utc>, end: DateTime<Utc>) -> Vec<&SystemSample> {
        self.samples
            .iter()
            .filter(|sample| sample.at >= start && sample.at <= end)
            .collect()
    }

    /// Compute the saturating interface counter delta for `iface` across `[start, end]`.
    pub fn interface_delta(
        &self,
        iface: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Option<InterfaceCounters> {
        let mut first = None;
        let mut last = None;
        for sample in self
            .samples
            .iter()
            .filter(|sample| sample.at >= start && sample.at <= end)
        {
            if let Some(&counters) = sample.interfaces.get(iface) {
                if first.is_none() {
                    first = Some(counters);
                }
                last = Some(counters);
            }
        }
        Some(last?.delta(first?))
    }

    /// Compute mean overall CPU, per-core CPU, and memory usage over `(end - 60s, end]`.
    pub fn minute_averages(
        &self,
        end: DateTime<Utc>,
    ) -> (Option<f64>, Vec<Option<f64>>, Option<f64>) {
        let start = end - Duration::seconds(60);
        let mut overall_sum = 0.0;
        let mut mem_sum = 0.0;
        let mut core_sums: Vec<f64> = Vec::new();
        let mut core_counts: Vec<u64> = Vec::new();
        let mut count: u64 = 0;

        for sample in self
            .samples
            .iter()
            .filter(|sample| sample.at > start && sample.at <= end)
        {
            count += 1;
            overall_sum += sample.overall_cpu_pct;
            mem_sum += sample.mem_used_pct;
            if core_sums.len() < sample.core_cpu_pct.len() {
                core_sums.resize(sample.core_cpu_pct.len(), 0.0);
                core_counts.resize(sample.core_cpu_pct.len(), 0);
            }
            for (idx, &pct) in sample.core_cpu_pct.iter().enumerate() {
                core_sums[idx] += pct;
                core_counts[idx] += 1;
            }
        }

        if count == 0 {
            return (None, Vec::new(), None);
        }

        let core_avgs = core_sums
            .into_iter()
            .zip(core_counts)
            .map(|(sum, core_count)| (core_count > 0).then_some(sum / core_count as f64))
            .collect();
        (
            Some(overall_sum / count as f64),
            core_avgs,
            Some(mem_sum / count as f64),
        )
    }

    /// Compute mean detailed CPU breakdown, thread count, and memory breakdown over `(end - 60s, end]`.
    pub fn minute_system_averages(
        &self,
        end: DateTime<Utc>,
    ) -> Option<crate::loss::rrd::SystemSample> {
        let start = end - Duration::seconds(60);
        let mut count: u64 = 0;
        let (mut user, mut nice, mut system, mut interrupt) = (0.0, 0.0, 0.0, 0.0);
        let (mut threads_sum, mut threads_count) = (0.0, 0u64);
        let (mut active_sum, mut active_n) = (0.0, 0u64);
        let (mut inactive_sum, mut inactive_n) = (0.0, 0u64);
        let (mut free_sum, mut free_n) = (0.0, 0u64);
        let (mut cached_sum, mut cached_n) = (0.0, 0u64);
        let (mut unrecl_sum, mut unrecl_n) = (0.0, 0u64);

        for sample in self
            .samples
            .iter()
            .filter(|sample| sample.at > start && sample.at <= end)
        {
            count += 1;
            user += sample.cpu_user_pct;
            nice += sample.cpu_nice_pct;
            system += sample.cpu_system_pct;
            interrupt += sample.cpu_interrupt_pct;
            if let Some(t) = sample.threads {
                threads_sum += t as f64;
                threads_count += 1;
            }
            if let Some(v) = sample.mem_active_pct {
                active_sum += v;
                active_n += 1;
            }
            if let Some(v) = sample.mem_inactive_pct {
                inactive_sum += v;
                inactive_n += 1;
            }
            if let Some(v) = sample.mem_free_pct {
                free_sum += v;
                free_n += 1;
            }
            if let Some(v) = sample.mem_cached_pct {
                cached_sum += v;
                cached_n += 1;
            }
            if let Some(v) = sample.mem_unreclaimable_pct {
                unrecl_sum += v;
                unrecl_n += 1;
            }
        }
        if count == 0 {
            return None;
        }
        let avg = |sum: f64, n: u64| (n > 0).then_some(sum / n as f64);
        Some(crate::loss::rrd::SystemSample {
            user: Some(user / count as f64),
            nice: Some(nice / count as f64),
            system: Some(system / count as f64),
            interrupt: Some(interrupt / count as f64),
            threads: avg(threads_sum, threads_count),
            mem_active: avg(active_sum, active_n),
            mem_inactive: avg(inactive_sum, inactive_n),
            mem_free: avg(free_sum, free_n),
            mem_cached: avg(cached_sum, cached_n),
            mem_unreclaimable: avg(unrecl_sum, unrecl_n),
        })
    }
}

/// Cumulative CPU tick counters parsed from one line of `/proc/stat`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CpuTicks {
    pub total: u64,
    pub idle: u64,
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub interrupt: u64,
}

impl CpuTicks {
    /// Compute busy percentage between `previous` and `self`.
    pub fn busy_pct(self, previous: Self) -> Option<f64> {
        let delta_total = self.total.checked_sub(previous.total)?;
        let delta_idle = self.idle.checked_sub(previous.idle)?;
        let active = delta_total.checked_sub(delta_idle)?;
        (delta_total > 0).then(|| (100.0 * active as f64 / delta_total as f64).clamp(0.0, 100.0))
    }

    /// Compute `(user, nice, system, interrupt)` percentages between `previous` and `self`.
    pub fn breakdown_pct(self, previous: Self) -> Option<(f64, f64, f64, f64)> {
        let delta_total = self.total.checked_sub(previous.total)?;
        if delta_total == 0 {
            return None;
        }
        let pct = |curr: u64, prev: u64| {
            (100.0 * curr.saturating_sub(prev) as f64 / delta_total as f64).clamp(0.0, 100.0)
        };
        Some((
            pct(self.user, previous.user),
            pct(self.nice, previous.nice),
            pct(self.system, previous.system),
            pct(self.interrupt, previous.interrupt),
        ))
    }
}

/// Parsed aggregate and per-core CPU tick counters from `/proc/stat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatSnapshot {
    pub overall: CpuTicks,
    pub cores: Vec<CpuTicks>,
}

/// Stateful 1 Hz host metric sampler reading Linux procfs and optional `ethtool` counters.
#[derive(Debug, Clone)]
pub struct Sampler {
    proc_root: PathBuf,
    prev_stat: Option<ProcStatSnapshot>,
    buffer: String,
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

impl Sampler {
    /// Create a sampler reading from `/proc`.
    pub fn new() -> Self {
        Self::with_proc_root(PathBuf::from("/proc"))
    }

    /// Create a sampler reading procfs files relative to `proc_root`.
    pub fn with_proc_root(proc_root: PathBuf) -> Self {
        Self {
            proc_root,
            prev_stat: None,
            buffer: String::new(),
        }
    }

    /// Collect one `SystemSample` at `at` for the given monitored WAN interface names.
    pub fn sample(
        &mut self,
        at: DateTime<Utc>,
        monitored_interfaces: &[String],
    ) -> Result<SystemSample> {
        let stat_path = self.proc_root.join("stat");
        let stat = parse_proc_stat(self.read_file(&stat_path)?)?;

        let (
            overall_cpu_pct,
            core_cpu_pct,
            (cpu_user_pct, cpu_nice_pct, cpu_system_pct, cpu_interrupt_pct),
        ) = match &self.prev_stat {
            Some(prev) => {
                let overall = stat.overall.busy_pct(prev.overall).unwrap_or(0.0);
                let breakdown = stat
                    .overall
                    .breakdown_pct(prev.overall)
                    .unwrap_or((0.0, 0.0, 0.0, 0.0));
                let cores = stat
                    .cores
                    .iter()
                    .enumerate()
                    .map(|(idx, &ticks)| {
                        prev.cores
                            .get(idx)
                            .and_then(|&old| ticks.busy_pct(old))
                            .unwrap_or(0.0)
                    })
                    .collect();
                (overall, cores, breakdown)
            }
            None => (0.0, vec![0.0; stat.cores.len()], (0.0, 0.0, 0.0, 0.0)),
        };
        self.prev_stat = Some(stat);

        let meminfo_path = self.proc_root.join("meminfo");
        let mem = parse_proc_meminfo_detailed(self.read_file(&meminfo_path)?)?;

        let loadavg_path = self.proc_root.join("loadavg");
        let (load_1m, threads) = parse_proc_loadavg_with_threads(self.read_file(&loadavg_path)?)?;

        let net_dev_path = self.proc_root.join("net/dev");
        let interfaces = parse_proc_net_dev(self.read_file(&net_dev_path)?, monitored_interfaces)?;

        let softnet_path = self.proc_root.join("net/softnet_stat");
        let softnet_drops = match self.read_optional_file(&softnet_path)? {
            Some(text) => parse_proc_softnet_stat(text)?,
            None => 0,
        };

        let conntrack_path = self.proc_root.join("sys/net/netfilter/nf_conntrack_count");
        let conntrack_count = match self.read_optional_file(&conntrack_path)? {
            Some(text) => parse_conntrack_count(text)?,
            None => 0,
        };

        Ok(SystemSample {
            at,
            overall_cpu_pct,
            core_cpu_pct,
            cpu_user_pct,
            cpu_nice_pct,
            cpu_system_pct,
            cpu_interrupt_pct,
            threads,
            mem_used_pct: mem.used_pct,
            mem_available_bytes: mem.available_bytes,
            mem_active_pct: mem.active_pct,
            mem_inactive_pct: mem.inactive_pct,
            mem_free_pct: mem.free_pct,
            mem_cached_pct: mem.cached_pct,
            mem_unreclaimable_pct: mem.unreclaimable_pct,
            load_1m,
            interfaces,
            softnet_drops,
            conntrack_count,
        })
    }

    /// Read optional `SIOCETHTOOL` driver counters for `iface` on Linux.
    pub fn ethtool_stats(iface: &str) -> Result<BTreeMap<String, u64>> {
        #[cfg(target_os = "linux")]
        {
            monitoring_ffi::ethtool::stats(iface)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = iface;
            Ok(BTreeMap::new())
        }
    }

    fn read_file(&mut self, path: &Path) -> Result<&str> {
        if self.buffer.capacity() > MAX_READ_BUFFER_BYTES {
            self.buffer = String::new();
        }
        self.buffer.clear();
        fs::File::open(path)
            .and_then(|mut file| file.read_to_string(&mut self.buffer))
            .with_context(|| format!("reading {}", path.display()))?;
        Ok(&self.buffer)
    }

    fn read_optional_file(&mut self, path: &Path) -> Result<Option<&str>> {
        if self.buffer.capacity() > MAX_READ_BUFFER_BYTES {
            self.buffer = String::new();
        }
        self.buffer.clear();
        match fs::File::open(path) {
            Ok(mut file) => {
                file.read_to_string(&mut self.buffer)
                    .with_context(|| format!("reading {}", path.display()))?;
                Ok(Some(&self.buffer))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err).with_context(|| format!("reading {}", path.display())),
        }
    }
}

/// Parse aggregate `cpu` and all visible `cpuN` core tick rows from `/proc/stat`.
pub fn parse_proc_stat(data: &str) -> Result<ProcStatSnapshot> {
    let mut overall: Option<CpuTicks> = None;
    let mut cores: Vec<(usize, CpuTicks)> = Vec::new();

    for line in data.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(label) = fields.next() else {
            continue;
        };
        if label == "cpu" {
            overall = Some(parse_cpu_ticks(fields)?);
        } else if let Some(suffix) = label.strip_prefix("cpu")
            && !suffix.is_empty()
            && suffix.bytes().all(|byte| byte.is_ascii_digit())
        {
            let core_index: usize = suffix
                .parse()
                .with_context(|| format!("invalid CPU core index in {label}"))?;
            cores.push((core_index, parse_cpu_ticks(fields)?));
        }
    }

    let overall = overall.context("missing aggregate cpu line in /proc/stat")?;
    ensure!(
        !cores.is_empty(),
        "missing per-core cpuN lines in /proc/stat"
    );
    cores.sort_unstable_by_key(|&(index, _)| index);
    Ok(ProcStatSnapshot {
        overall,
        cores: cores.into_iter().map(|(_, ticks)| ticks).collect(),
    })
}

fn parse_cpu_ticks<'a>(fields: impl Iterator<Item = &'a str>) -> Result<CpuTicks> {
    let mut total: u64 = 0;
    let mut idle: u64 = 0;
    let mut user: u64 = 0;
    let mut nice: u64 = 0;
    let mut system: u64 = 0;
    let mut interrupt: u64 = 0;
    let mut count: usize = 0;

    for (index, token) in fields.enumerate() {
        let value: u64 = token
            .parse()
            .with_context(|| format!("invalid CPU tick value \"{token}\""))?;
        total = total.saturating_add(value);
        match index {
            0 => user = value,
            1 => nice = value,
            2 => system = value,
            3 => idle = value,
            5 | 6 => interrupt = interrupt.saturating_add(value),
            _ => {}
        }
        count += 1;
    }

    ensure!(count >= 4, "short CPU tick row in /proc/stat");
    Ok(CpuTicks {
        total,
        idle,
        user,
        nice,
        system,
        interrupt,
    })
}

struct MeminfoBreakdown {
    used_pct: f64,
    available_bytes: u64,
    active_pct: Option<f64>,
    inactive_pct: Option<f64>,
    free_pct: Option<f64>,
    cached_pct: Option<f64>,
    unreclaimable_pct: Option<f64>,
}

/// Parse `MemTotal` and `MemAvailable` from `/proc/meminfo`, returning `(used_pct, avail_bytes)`.
pub fn parse_proc_meminfo(data: &str) -> Result<(f64, u64)> {
    let parsed = parse_proc_meminfo_detailed(data)?;
    Ok((parsed.used_pct, parsed.available_bytes))
}

fn parse_proc_meminfo_detailed(data: &str) -> Result<MeminfoBreakdown> {
    let total_kb = parse_meminfo_kb(data, "MemTotal:")?;
    let avail_kb = parse_meminfo_kb(data, "MemAvailable:")?;
    ensure!(
        total_kb > 0 && avail_kb <= total_kb,
        "invalid memory totals in /proc/meminfo (total={total_kb} kB, avail={avail_kb} kB)"
    );
    let used_pct = 100.0 * (total_kb - avail_kb) as f64 / total_kb as f64;
    let avail_bytes = avail_kb.saturating_mul(1024);
    let pct = |field: &str| {
        parse_meminfo_kb(data, field)
            .ok()
            .map(|kb| (100.0 * kb as f64 / total_kb as f64).clamp(0.0, 100.0))
    };
    Ok(MeminfoBreakdown {
        used_pct,
        available_bytes: avail_bytes,
        active_pct: pct("Active:"),
        inactive_pct: pct("Inactive:"),
        free_pct: pct("MemFree:"),
        cached_pct: pct("Cached:"),
        unreclaimable_pct: pct("SUnreclaim:"),
    })
}

fn parse_meminfo_kb(data: &str, field: &str) -> Result<u64> {
    data.lines()
        .find_map(|line| line.strip_prefix(field))
        .with_context(|| format!("missing {field} in /proc/meminfo"))?
        .split_ascii_whitespace()
        .next()
        .with_context(|| format!("empty {field} in /proc/meminfo"))?
        .parse()
        .with_context(|| format!("invalid {field} in /proc/meminfo"))
}

/// Parse the 1-minute load average from `/proc/loadavg`.
pub fn parse_proc_loadavg(data: &str) -> Result<f64> {
    Ok(parse_proc_loadavg_with_threads(data)?.0)
}

/// Parse the 1-minute load average and optional total thread count from `/proc/loadavg`.
pub fn parse_proc_loadavg_with_threads(data: &str) -> Result<(f64, Option<u64>)> {
    let mut parts = data.split_ascii_whitespace();
    let load_1m = parts
        .next()
        .context("missing 1-minute load in /proc/loadavg")?
        .parse()
        .context("invalid 1-minute load in /proc/loadavg")?;
    let threads = parts
        .nth(2)
        .and_then(|token| token.split_once('/'))
        .and_then(|(_, total)| total.parse::<u64>().ok());
    Ok((load_1m, threads))
}

/// Parse `/proc/net/dev` counters for every interface in `monitored` (or all if `monitored` is empty).
pub fn parse_proc_net_dev(
    data: &str,
    monitored: &[String],
) -> Result<BTreeMap<String, InterfaceCounters>> {
    let mut out = BTreeMap::new();
    for line in data.lines() {
        let Some((raw_name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = raw_name.trim();
        if !monitored.is_empty() && !monitored.iter().any(|iface| iface == name) {
            continue;
        }
        let mut cols = [0u64; 12];
        let mut fields = rest.split_ascii_whitespace();
        for col in &mut cols {
            *col = fields
                .next()
                .with_context(|| format!("short /proc/net/dev row for {name}"))?
                .parse()
                .with_context(|| format!("invalid /proc/net/dev counter for {name}"))?;
        }
        out.insert(
            name.to_owned(),
            InterfaceCounters {
                rx_bytes: cols[0],
                rx_packets: cols[1],
                rx_drops: cols[3],
                tx_bytes: cols[8],
                tx_packets: cols[9],
                tx_drops: cols[11],
            },
        );
    }
    Ok(out)
}

/// Sum the per-CPU dropped packet column (column 1, hexadecimal) from `/proc/net/softnet_stat`.
pub fn parse_proc_softnet_stat(data: &str) -> Result<u64> {
    let mut drops: u64 = 0;
    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let col = line
            .split_ascii_whitespace()
            .nth(1)
            .context("missing drop column in /proc/net/softnet_stat")?;
        let val = u64::from_str_radix(col, 16).with_context(|| {
            format!("invalid hex drop counter \"{col}\" in /proc/net/softnet_stat")
        })?;
        drops = drops.saturating_add(val);
    }
    Ok(drops)
}

/// Parse the active conntrack entry count from `/proc/sys/net/netfilter/nf_conntrack_count`.
pub fn parse_conntrack_count(data: &str) -> Result<u64> {
    data.trim()
        .parse()
        .context("invalid integer in nf_conntrack_count")
}

/// Compute per-interface saturating deltas between two `/proc/net/dev` snapshots.
pub fn interface_deltas(
    previous: &BTreeMap<String, InterfaceCounters>,
    current: &BTreeMap<String, InterfaceCounters>,
) -> BTreeMap<String, InterfaceCounters> {
    let mut deltas = BTreeMap::new();
    for (iface, &curr) in current {
        if let Some(&prev) = previous.get(iface) {
            deltas.insert(iface.clone(), curr.delta(prev));
        }
    }
    deltas
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT_2_CORE_A: &str = "\
cpu  1000 100 200 4000 50 10 20 0 0 0
cpu0 500 50 100 2000 25 5 10 0 0 0
cpu1 500 50 100 2000 25 5 10 0 0 0
intr 12345 0 0
ctxt 54321
";

    const STAT_2_CORE_B: &str = "\
cpu  1050 100 250 4100 50 10 20 0 0 0
cpu0 540 50 110 2050 25 5 10 0 0 0
cpu1 510 50 140 2050 25 5 10 0 0 0
";

    const STAT_8_CORE_A: &str = "\
cpu  8000 0 2000 70000 0 0 0 0 0 0
cpu0 1000 0 250 8750 0 0 0 0 0 0
cpu1 1000 0 250 8750 0 0 0 0 0 0
cpu2 1000 0 250 8750 0 0 0 0 0 0
cpu3 1000 0 250 8750 0 0 0 0 0 0
cpu4 1000 0 250 8750 0 0 0 0 0 0
cpu5 1000 0 250 8750 0 0 0 0 0 0
cpu6 1000 0 250 8750 0 0 0 0 0 0
cpu7 1000 0 250 8750 0 0 0 0 0 0
";

    const STAT_8_CORE_B: &str = "\
cpu  8200 0 2200 70400 0 0 0 0 0 0
cpu0 1010 0 260 8830 0 0 0 0 0 0
cpu1 1020 0 270 8810 0 0 0 0 0 0
cpu2 1030 0 280 8790 0 0 0 0 0 0
cpu3 1040 0 290 8770 0 0 0 0 0 0
cpu4 1050 0 300 8750 0 0 0 0 0 0
cpu5 1025 0 275 8800 0 0 0 0 0 0
cpu6 1015 0 265 8820 0 0 0 0 0 0
cpu7 1010 0 260 8830 0 0 0 0 0 0
";

    #[test]
    fn parse_proc_stat_two_core_openwrt() -> Result<()> {
        let first = parse_proc_stat(STAT_2_CORE_A)?;
        let second = parse_proc_stat(STAT_2_CORE_B)?;
        assert_eq!(first.cores.len(), 2);
        assert_eq!(second.cores.len(), 2);

        // Overall: +50 user, +50 sys, +100 idle => 100 active / 200 total = 50%.
        let overall = second
            .overall
            .busy_pct(first.overall)
            .context("missing overall busy pct")?;
        assert!((overall - 50.0).abs() < 1e-6);

        // cpu0: +40 user, +10 sys, +50 idle => 50 / 100 = 50%.
        let cpu0 = second.cores[0]
            .busy_pct(first.cores[0])
            .context("missing cpu0 busy pct")?;
        assert!((cpu0 - 50.0).abs() < 1e-6);

        // cpu1: +10 user, +40 sys, +50 idle => 50 / 100 = 50%.
        let cpu1 = second.cores[1]
            .busy_pct(first.cores[1])
            .context("missing cpu1 busy pct")?;
        assert!((cpu1 - 50.0).abs() < 1e-6);
        Ok(())
    }

    #[test]
    fn parse_proc_stat_eight_core_bluefield2() -> Result<()> {
        let first = parse_proc_stat(STAT_8_CORE_A)?;
        let second = parse_proc_stat(STAT_8_CORE_B)?;
        assert_eq!(first.cores.len(), 8);
        assert_eq!(second.cores.len(), 8);

        // Overall: +200 user, +200 sys, +400 idle => 400 / 800 = 50%.
        let overall = second
            .overall
            .busy_pct(first.overall)
            .context("missing overall busy pct")?;
        assert!((overall - 50.0).abs() < 1e-6);

        // Core 0: +10 user, +10 sys, +80 idle => 20 / 100 = 20%.
        let cpu0 = second.cores[0]
            .busy_pct(first.cores[0])
            .context("missing cpu0 busy pct")?;
        assert!((cpu0 - 20.0).abs() < 1e-6);

        // Core 4: +50 user, +50 sys, +0 idle => 100 / 100 = 100%.
        let cpu4 = second.cores[4]
            .busy_pct(first.cores[4])
            .context("missing cpu4 busy pct")?;
        assert!((cpu4 - 100.0).abs() < 1e-6);
        Ok(())
    }

    #[test]
    fn parse_proc_net_dev_multi_wan_deltas() -> Result<()> {
        let snap1 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0
  eth0: 10000     100    0    2    0     0          0         0    20000     200    0    1    0     0       0          0
 vlan1: 50000     500    0    5    0     0          0         0    60000     600    0    3    0     0       0          0
  eth1: 99999     999    0    0    0     0          0         0    99999     999    0    0    0     0       0          0
";
        let snap2 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  2000      20    0    0    0     0          0         0     2000      20    0    0    0     0       0          0
  eth0: 15000     140    0    4    0     0          0         0    28000     260    0    1    0     0       0          0
 vlan1: 80000     750    0    5    0     0          0         0    95000     810    0    7    0     0       0          0
  eth1: 99999     999    0    0    0     0          0         0    99999     999    0    0    0     0       0          0
";
        let monitored = vec!["eth0".to_owned(), "vlan1".to_owned()];
        let first = parse_proc_net_dev(snap1, &monitored)?;
        let second = parse_proc_net_dev(snap2, &monitored)?;
        assert_eq!(first.len(), 2);
        assert!(!first.contains_key("lo"));
        assert!(!first.contains_key("eth1"));

        let deltas = interface_deltas(&first, &second);
        assert_eq!(
            deltas.get("eth0"),
            Some(&InterfaceCounters {
                rx_bytes: 5000,
                tx_bytes: 8000,
                rx_packets: 40,
                tx_packets: 60,
                rx_drops: 2,
                tx_drops: 0,
            })
        );
        assert_eq!(
            deltas.get("vlan1"),
            Some(&InterfaceCounters {
                rx_bytes: 30000,
                tx_bytes: 35000,
                rx_packets: 250,
                tx_packets: 210,
                rx_drops: 0,
                tx_drops: 4,
            })
        );
        Ok(())
    }

    #[test]
    fn sampler_and_ring_buffer_bound_to_capacity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir_all(root.join("net"))?;
        fs::create_dir_all(root.join("sys/net/netfilter"))?;
        fs::write(root.join("stat"), STAT_2_CORE_A)?;
        fs::write(
            root.join("meminfo"),
            "MemTotal:       1000000 kB\nMemAvailable:    250000 kB\n",
        )?;
        fs::write(root.join("loadavg"), "0.42 0.31 0.25 1/120 4321\n")?;
        fs::write(
            root.join("net/dev"),
            "Inter-|\n face |\n  eth0: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n",
        )?;
        fs::write(
            root.join("net/softnet_stat"),
            "00000010 00000003 00000001\n00000020 0000000a 00000000\n",
        )?;
        fs::write(root.join("sys/net/netfilter/nf_conntrack_count"), "1234\n")?;

        let mut sampler = Sampler::with_proc_root(root.to_path_buf());
        let monitored = vec!["eth0".to_owned()];
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).context("invalid timestamp")?;
        let s0 = sampler.sample(t0, &monitored)?;
        assert_eq!(s0.core_cpu_pct, vec![0.0, 0.0]);
        assert!((s0.mem_used_pct - 75.0).abs() < 1e-6);
        assert_eq!(s0.mem_available_bytes, 250_000 * 1024);
        assert!((s0.load_1m - 0.42).abs() < 1e-6);
        assert_eq!(s0.softnet_drops, 13);
        assert_eq!(s0.conntrack_count, 1234);

        fs::write(root.join("stat"), STAT_2_CORE_B)?;
        let s1 = sampler.sample(t0 + Duration::seconds(1), &monitored)?;
        assert!((s1.overall_cpu_pct - 50.0).abs() < 1e-6);
        assert_eq!(s1.core_cpu_pct.len(), 2);

        let mut ring = RingBuffer::new(3);
        for offset in 0..5 {
            let mut sample = s1.clone();
            sample.at = t0 + Duration::seconds(offset);
            ring.push(sample);
        }
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.oldest().map(|s| s.at), Some(t0 + Duration::seconds(2)));
        assert_eq!(ring.latest().map(|s| s.at), Some(t0 + Duration::seconds(4)));
        Ok(())
    }
}
