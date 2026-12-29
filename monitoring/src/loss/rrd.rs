//! Multi-WAN, dynamic-core, DNS, and optional daemon telemetry RRD storage.

use crate::platform::DaemonSnapshot;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use monitoring_ffi::librrd::Matrix;
use monitoring_ffi::librrd::Rrd;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

/// Base RRD sampling interval in seconds.
pub const STEP_SECS: u64 = 60;

/// RRD data source heartbeat in seconds.
pub const HEARTBEAT_SECS: u64 = 120;

/// Consolidation archives: `(steps_per_row, row_count)`.
/// Covers 7 days at 1m, 60h at 5m, 77.5 days at 1h, and ~6.25 years at 1d.
pub const ARCHIVES: &[(u32, u32)] = &[(1, 10080), (5, 720), (60, 1860), (1440, 2284)];

const WAN_DS_SPECS: &[(&str, &str, &str)] = &[
    ("rx_bps", "0", "U"),
    ("tx_bps", "0", "U"),
    ("gw4_loss", "0", "100"),
    ("gw6_loss", "0", "100"),
    ("ext4_loss", "0", "100"),
    ("ext6_loss", "0", "100"),
    ("gw4_rtt", "0", "U"),
    ("gw6_rtt", "0", "U"),
    ("ext4_rtt", "0", "U"),
    ("ext6_rtt", "0", "U"),
    ("drops", "0", "U"),
];

const DNS_DS_SPECS: &[(&str, &str, &str)] = &[
    ("fail_pct", "0", "100"),
    ("udp_drops", "0", "U"),
    ("send_errors", "0", "U"),
];

const DAEMON_DS_SPECS: &[(&str, &str, &str)] = &[
    ("dp_flows_offloaded", "0", "U"),
    ("dp_flows_software", "0", "U"),
    ("sw_pps", "0", "U"),
    ("chip_share_pct", "0", "100"),
    ("temp_c", "U", "U"),
    ("bgp_established", "0", "U"),
];

const SYSTEM_DS_SPECS: &[(&str, &str, &str)] = &[
    ("user", "0", "100"),
    ("nice", "0", "100"),
    ("system", "0", "100"),
    ("interrupt", "0", "100"),
    ("threads", "0", "U"),
    ("mem_active", "0", "100"),
    ("mem_inactive", "0", "100"),
    ("mem_free", "0", "100"),
    ("mem_cached", "0", "100"),
    ("mem_unreclaimable", "0", "100"),
];

/// Time-aligned RRD series with ABI-normalized UTC timestamps.
#[derive(Debug, Clone, PartialEq)]
pub struct Series {
    pub timestamps: Vec<i64>,
    pub values: Vec<Option<f64>>,
}

/// One-minute metrics written to `wan-<sanitized-name>.rrd`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WanSample {
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    pub gw4_loss: Option<f64>,
    pub gw6_loss: Option<f64>,
    pub ext4_loss: Option<f64>,
    pub ext6_loss: Option<f64>,
    pub gw4_rtt: Option<f64>,
    pub gw6_rtt: Option<f64>,
    pub ext4_rtt: Option<f64>,
    pub ext6_rtt: Option<f64>,
    pub drops: Option<f64>,
}

/// One-minute dynamic-core host metrics written to `host-cpu.rrd`.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostSample {
    pub overall_cpu: Option<f64>,
    pub core_cpu: Vec<Option<f64>>,
    pub mem_used: Option<f64>,
}

/// One-minute detailed host CPU, thread, and memory breakdown written to `host-system.rrd`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SystemSample {
    pub user: Option<f64>,
    pub nice: Option<f64>,
    pub system: Option<f64>,
    pub interrupt: Option<f64>,
    pub threads: Option<f64>,
    pub mem_active: Option<f64>,
    pub mem_inactive: Option<f64>,
    pub mem_free: Option<f64>,
    pub mem_cached: Option<f64>,
    pub mem_unreclaimable: Option<f64>,
}

/// One-minute DNS metrics written to `dns.rrd`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DnsSample {
    pub fail_pct: Option<f64>,
    pub udp_drops: Option<f64>,
    pub send_errors: Option<f64>,
}

/// One-minute gateway daemon metrics written to `mwan-daemon.rrd`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DaemonSample {
    pub dp_flows_offloaded: Option<f64>,
    pub dp_flows_software: Option<f64>,
    pub sw_pps: Option<f64>,
    pub chip_share_pct: Option<f64>,
    pub temp_c: Option<f64>,
    pub bgp_established: Option<f64>,
}

impl DaemonSample {
    /// Extract RRD-storable daemon metrics from a `DaemonSnapshot`.
    pub fn from_snapshot(snapshot: &DaemonSnapshot) -> Self {
        let card = snapshot
            .card_metrics
            .as_ref()
            .filter(|metrics| metrics.available);
        let bgp_established = snapshot
            .bgp
            .as_ref()
            .map(|bgp| bgp.peers.iter().filter(|peer| peer.established).count() as f64);
        Self {
            dp_flows_offloaded: card.map(|metrics| metrics.dp_flows_offloaded as f64),
            dp_flows_software: card.map(|metrics| metrics.dp_flows_software as f64),
            sw_pps: card.map(|metrics| metrics.sw_packets_per_sec as f64),
            chip_share_pct: card.map(|metrics| f64::from(metrics.chip_share_percent)),
            temp_c: card
                .and_then(|metrics| metrics.temperature_millicelsius)
                .map(|mc| f64::from(mc) / 1000.0),
            bgp_established,
        }
    }
}

/// Multi-WAN RRD store backed by runtime-loaded `librrd`.
pub struct Store {
    dir: PathBuf,
    rrd: &'static Rrd,
}

impl Store {
    /// Open the RRD store at `dir`, loading `librrd` and creating `dir` if needed.
    pub fn open(dir: &Path) -> Result<Self> {
        let rrd = Rrd::open()?;
        fs::create_dir_all(dir)
            .with_context(|| format!("create RRD directory {}", dir.display()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            rrd,
        })
    }

    /// Return the root directory containing RRD files.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Return the soname of the active `librrd` library.
    pub fn abi_name(&self) -> &'static str {
        self.rrd.abi_name()
    }

    /// Return the path for a per-WAN archive `wan-<sanitized-name>.rrd`.
    pub fn wan_path(&self, wan_name: &str) -> Result<PathBuf> {
        let sanitized = sanitize_wan_name(wan_name)?;
        Ok(self.dir.join(format!("wan-{sanitized}.rrd")))
    }

    /// Return the path for the host CPU and memory archive `host-cpu.rrd`.
    pub fn host_path(&self) -> PathBuf {
        self.dir.join("host-cpu.rrd")
    }

    /// Return the path for the detailed host CPU, thread, and memory breakdown `host-system.rrd`.
    pub fn system_path(&self) -> PathBuf {
        self.dir.join("host-system.rrd")
    }

    /// Return the path for the DNS archive `dns.rrd`.
    pub fn dns_path(&self) -> PathBuf {
        self.dir.join("dns.rrd")
    }

    /// Return the path for the optional daemon telemetry archive `mwan-daemon.rrd`.
    pub fn daemon_path(&self) -> PathBuf {
        self.dir.join("mwan-daemon.rrd")
    }

    /// Record one minute of WAN metrics into `wan-<sanitized-name>.rrd`.
    pub fn record_wan(&self, wan_name: &str, ts: i64, sample: &WanSample) -> Result<()> {
        let path = self.wan_path(wan_name)?;
        let specs = build_specs(WAN_DS_SPECS);
        let template = join_ds_names(WAN_DS_SPECS);
        let values = [
            sample.rx_bps,
            sample.tx_bps,
            sample.gw4_loss,
            sample.gw6_loss,
            sample.ext4_loss,
            sample.ext6_loss,
            sample.gw4_rtt,
            sample.gw6_rtt,
            sample.ext4_rtt,
            sample.ext6_rtt,
            sample.drops,
        ];
        self.update_or_create(&path, ts, &specs, &template, &values)
    }

    /// Record one minute of dynamic-core host metrics into `host-cpu.rrd`.
    pub fn record_host(&self, ts: i64, sample: &HostSample) -> Result<()> {
        ensure!(
            !sample.core_cpu.is_empty(),
            "host RRD sample must include at least one CPU core"
        );
        let path = self.host_path();
        let mut ds_names = Vec::with_capacity(sample.core_cpu.len() + 2);
        ds_names.push("overall_cpu".to_owned());
        for core_index in 0..sample.core_cpu.len() {
            ds_names.push(format!("cpu{core_index}"));
        }
        ds_names.push("mem_used".to_owned());

        let mut specs = Vec::with_capacity(ds_names.len() + ARCHIVES.len() * 2);
        for name in &ds_names {
            specs.push(format!("DS:{name}:GAUGE:{HEARTBEAT_SECS}:0:100"));
        }
        append_archives(&mut specs);

        let template = ds_names.join(":");
        let mut values = Vec::with_capacity(ds_names.len());
        values.push(sample.overall_cpu);
        values.extend_from_slice(&sample.core_cpu);
        values.push(sample.mem_used);

        self.update_or_create(&path, ts, &specs, &template, &values)
    }

    /// Record one minute of DNS metrics into `dns.rrd`.
    pub fn record_dns(&self, ts: i64, sample: &DnsSample) -> Result<()> {
        let path = self.dns_path();
        let specs = build_specs(DNS_DS_SPECS);
        let template = join_ds_names(DNS_DS_SPECS);
        let values = [sample.fail_pct, sample.udp_drops, sample.send_errors];
        self.update_or_create(&path, ts, &specs, &template, &values)
    }

    /// Record one minute of daemon telemetry into `mwan-daemon.rrd` when `snapshot` is `Some`.
    pub fn record_daemon(&self, ts: i64, snapshot: Option<&DaemonSnapshot>) -> Result<()> {
        let Some(snapshot) = snapshot else {
            return Ok(());
        };
        let sample = DaemonSample::from_snapshot(snapshot);
        let path = self.daemon_path();
        let specs = build_specs(DAEMON_DS_SPECS);
        let template = join_ds_names(DAEMON_DS_SPECS);
        let values = [
            sample.dp_flows_offloaded,
            sample.dp_flows_software,
            sample.sw_pps,
            sample.chip_share_pct,
            sample.temp_c,
            sample.bgp_established,
        ];
        self.update_or_create(&path, ts, &specs, &template, &values)
    }

    /// Record one minute of detailed host CPU, thread, and memory breakdown into `host-system.rrd`.
    pub fn record_system(&self, ts: i64, sample: &SystemSample) -> Result<()> {
        let path = self.system_path();
        let specs = build_specs(SYSTEM_DS_SPECS);
        let template = join_ds_names(SYSTEM_DS_SPECS);
        let values = [
            sample.user,
            sample.nice,
            sample.system,
            sample.interrupt,
            sample.threads,
            sample.mem_active,
            sample.mem_inactive,
            sample.mem_free,
            sample.mem_cached,
            sample.mem_unreclaimable,
        ];
        self.update_or_create(&path, ts, &specs, &template, &values)
    }

    /// Fetch time-series data for a per-WAN archive over `[start, end]`.
    pub fn fetch_wan(
        &self,
        wan_name: &str,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<BTreeMap<String, Series>> {
        let path = self.wan_path(wan_name)?;
        self.fetch_file(&path, cf, start, end, step)
    }

    /// Fetch time-series data for `host-cpu.rrd` over `[start, end]`.
    pub fn fetch_host(
        &self,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<BTreeMap<String, Series>> {
        self.fetch_file(&self.host_path(), cf, start, end, step)
    }

    /// Fetch time-series data for `host-system.rrd`, returning `Ok(None)` if it does not exist.
    pub fn fetch_system(
        &self,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<Option<BTreeMap<String, Series>>> {
        let path = self.system_path();
        if !path.try_exists()? {
            return Ok(None);
        }
        Ok(Some(self.fetch_file(&path, cf, start, end, step)?))
    }

    /// Fetch time-series data for `dns.rrd` over `[start, end]`.
    pub fn fetch_dns(
        &self,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<BTreeMap<String, Series>> {
        self.fetch_file(&self.dns_path(), cf, start, end, step)
    }

    /// Fetch time-series data for `mwan-daemon.rrd`, returning `Ok(None)` if it does not exist.
    pub fn fetch_daemon(
        &self,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<Option<BTreeMap<String, Series>>> {
        let path = self.daemon_path();
        if !path.try_exists()? {
            return Ok(None);
        }
        Ok(Some(self.fetch_file(&path, cf, start, end, step)?))
    }

    /// Fetch all data sources from `path` with timestamps normalized across `librrd` ABIs.
    pub fn fetch_file(
        &self,
        path: &Path,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<BTreeMap<String, Series>> {
        let matrix = self.rrd.fetch(path, cf, start, end, step)?;
        matrix_to_series(self.rrd.abi_name(), &matrix, start, end)
    }

    fn update_or_create(
        &self,
        path: &Path,
        ts: i64,
        specs: &[String],
        template: &str,
        values: &[Option<f64>],
    ) -> Result<()> {
        let step_i64 = i64::try_from(STEP_SECS)?;
        if !path.try_exists()? {
            let staging = tempfile::NamedTempFile::new_in(&self.dir)
                .with_context(|| format!("create RRD staging file in {}", self.dir.display()))?;
            self.rrd
                .create(staging.path(), STEP_SECS, ts - step_i64, specs)?;
            staging.as_file().sync_all()?;
            staging
                .persist_noclobber(path)
                .map_err(|err| err.error)
                .with_context(|| format!("persist RRD archive {}", path.display()))?;
            sync_dir(&self.dir)?;
        }

        let mut updates = Vec::with_capacity(2);
        let last = self.rrd.last(path)?;
        // RRDtool smears an update across elapsed time since the previous update.
        // Insert an unknown marker one step before `ts` after any gap to preserve the first point.
        if last < ts - step_i64 {
            updates.push(format_unknown_row(ts - step_i64, values.len()));
        }
        updates.push(format_sample_row(ts, values));
        self.rrd.update(path, Some(template), &updates)
    }
}

/// Sanitize a WAN provider name for use in `wan-<name>.rrd`.
pub fn sanitize_wan_name(name: &str) -> Result<String> {
    let sanitized: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches(|ch| ch == '_' || ch == '-');
    ensure!(
        !trimmed.is_empty() && trimmed != "." && trimmed != "..",
        "invalid WAN name for RRD archive: \"{name}\""
    );
    Ok(trimmed.to_owned())
}

fn build_specs(ds_specs: &[(&str, &str, &str)]) -> Vec<String> {
    let mut specs = Vec::with_capacity(ds_specs.len() + ARCHIVES.len() * 2);
    for &(name, min, max) in ds_specs {
        specs.push(format!("DS:{name}:GAUGE:{HEARTBEAT_SECS}:{min}:{max}"));
    }
    append_archives(&mut specs);
    specs
}

fn append_archives(specs: &mut Vec<String>) {
    for &(steps, rows) in ARCHIVES {
        specs.push(format!("RRA:AVERAGE:0.5:{steps}:{rows}"));
        specs.push(format!("RRA:MAX:0.5:{steps}:{rows}"));
    }
}

fn join_ds_names(ds_specs: &[(&str, &str, &str)]) -> String {
    ds_specs
        .iter()
        .map(|&(name, _, _)| name)
        .collect::<Vec<_>>()
        .join(":")
}

fn format_sample_row(ts: i64, values: &[Option<f64>]) -> String {
    let mut row = ts.to_string();
    for &value in values {
        row.push(':');
        match value {
            Some(number) if number.is_finite() => row.push_str(&number.to_string()),
            _ => row.push('U'),
        }
    }
    row
}

fn format_unknown_row(ts: i64, count: usize) -> String {
    let mut row = ts.to_string();
    for _ in 0..count {
        row.push_str(":U");
    }
    row
}

fn first_row_timestamp(abi_name: &str, matrix_start: i64, step: i64) -> Result<i64> {
    // `librrd.so.8` reports `out_start` one step before row 0; `librrd.so.0` reports row 0 directly.
    if abi_name == "librrd.so.8" {
        matrix_start
            .checked_add(step)
            .context("RRD timestamp overflow")
    } else {
        Ok(matrix_start)
    }
}

fn matrix_to_series(
    abi_name: &str,
    matrix: &Matrix,
    start: i64,
    end: i64,
) -> Result<BTreeMap<String, Series>> {
    let step = i64::try_from(matrix.step()).context("RRD step exceeds i64")?;
    let first_ts = first_row_timestamp(abi_name, matrix.start(), step)?;

    let mut out = BTreeMap::new();
    for (col, name) in matrix.names().iter().enumerate() {
        let mut timestamps = Vec::with_capacity(matrix.rows());
        let mut values = Vec::with_capacity(matrix.rows());
        for row in 0..matrix.rows() {
            let offset = i64::try_from(row)
                .context("RRD row index exceeds i64")?
                .checked_mul(step)
                .context("RRD timestamp offset overflow")?;
            let ts = first_ts
                .checked_add(offset)
                .context("RRD row timestamp overflow")?;
            if ts < start || ts > end {
                continue;
            }
            timestamps.push(ts);
            values.push(matrix.value(row, col));
        }
        out.insert(name.clone(), Series { timestamps, values });
    }
    Ok(out)
}

fn sync_dir(dir: &Path) -> Result<()> {
    fs::File::open(dir)
        .and_then(|handle| handle.sync_all())
        .with_context(|| format!("sync directory {}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::BgpPeerSnapshot;
    use crate::platform::BgpSnapshot;
    use crate::platform::CardMetricsSnapshot;
    use crate::platform::ForwardingSnapshot;
    use crate::platform::ForwardingState;
    use chrono::DateTime;

    fn sample_daemon_snapshot(ts: i64) -> Result<DaemonSnapshot> {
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
                dp_flows_total: 1500,
                dp_flows_offloaded: 1200,
                dp_flows_software: 300,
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
                temperature_millicelsius: Some(54_500),
                active_alerts: Vec::new(),
            }),
            system_info: None,
            failed_units: Vec::new(),
        })
    }

    #[test]
    fn rrd_roundtrip_single_wan_two_core_openwrt() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        let base = 1_700_000_040i64;

        let wan_sample = WanSample {
            rx_bps: Some(125_000.0),
            tx_bps: Some(64_000.0),
            gw4_loss: Some(0.0),
            gw6_loss: Some(1.5),
            ext4_loss: Some(0.0),
            ext6_loss: Some(2.0),
            gw4_rtt: Some(1.2),
            gw6_rtt: Some(1.4),
            ext4_rtt: Some(8.5),
            ext6_rtt: Some(9.1),
            drops: Some(3.0),
        };
        let host_sample = HostSample {
            overall_cpu: Some(35.0),
            core_cpu: vec![Some(30.0), Some(40.0)],
            mem_used: Some(62.5),
        };
        let dns_sample = DnsSample {
            fail_pct: Some(0.0),
            udp_drops: Some(1.0),
            send_errors: Some(0.0),
        };

        store.record_wan("sonic", base + 60, &wan_sample)?;
        store.record_host(base + 60, &host_sample)?;
        store.record_dns(base + 60, &dns_sample)?;
        store.record_daemon(base + 60, None)?;

        assert!(store.wan_path("sonic")?.exists());
        assert!(store.host_path().exists());
        assert!(store.dns_path().exists());
        assert!(!store.daemon_path().exists());
        assert!(
            store
                .fetch_daemon("AVERAGE", base, base + 60, STEP_SECS)?
                .is_none()
        );

        let wan_series = store.fetch_wan("sonic", "AVERAGE", base, base + 60, STEP_SECS)?;
        assert_eq!(wan_series["rx_bps"].timestamps, vec![base + 60]);
        assert_eq!(wan_series["rx_bps"].values, vec![Some(125_000.0)]);
        assert_eq!(wan_series["gw6_loss"].values, vec![Some(1.5)]);
        assert_eq!(wan_series["drops"].values, vec![Some(3.0)]);

        let host_series = store.fetch_host("AVERAGE", base, base + 60, STEP_SECS)?;
        assert_eq!(host_series.len(), 4);
        assert_eq!(host_series["overall_cpu"].timestamps, vec![base + 60]);
        assert_eq!(host_series["overall_cpu"].values, vec![Some(35.0)]);
        assert_eq!(host_series["cpu0"].values, vec![Some(30.0)]);
        assert_eq!(host_series["cpu1"].values, vec![Some(40.0)]);
        assert_eq!(host_series["mem_used"].values, vec![Some(62.5)]);

        let dns_series = store.fetch_dns("AVERAGE", base, base + 60, STEP_SECS)?;
        assert_eq!(dns_series["udp_drops"].timestamps, vec![base + 60]);
        assert_eq!(dns_series["udp_drops"].values, vec![Some(1.0)]);
        Ok(())
    }

    #[test]
    fn rrd_roundtrip_two_wan_eight_core_mwan_with_daemon() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        let base = 1_700_000_040i64;

        let wan1 = WanSample {
            rx_bps: Some(500_000.0),
            tx_bps: Some(250_000.0),
            gw4_loss: Some(0.0),
            gw6_loss: Some(0.0),
            ext4_loss: Some(0.5),
            ext6_loss: Some(0.0),
            gw4_rtt: Some(0.8),
            gw6_rtt: Some(0.9),
            ext4_rtt: Some(7.2),
            ext6_rtt: Some(7.5),
            drops: Some(0.0),
        };
        let wan2 = WanSample {
            rx_bps: Some(100_000.0),
            tx_bps: Some(50_000.0),
            gw4_loss: Some(2.5),
            gw6_loss: None,
            ext4_loss: Some(3.0),
            ext6_loss: None,
            gw4_rtt: Some(12.0),
            gw6_rtt: None,
            ext4_rtt: Some(25.0),
            ext6_rtt: None,
            drops: Some(4.0),
        };
        let host = HostSample {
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
        };
        let snapshot = sample_daemon_snapshot(base + 60)?;

        store.record_wan("wan-primary", base + 60, &wan1)?;
        store.record_wan("wan-backup", base + 60, &wan2)?;
        store.record_host(base + 60, &host)?;
        store.record_daemon(base + 60, Some(&snapshot))?;

        let primary = store.fetch_wan("wan-primary", "AVERAGE", base, base + 60, STEP_SECS)?;
        assert_eq!(primary["rx_bps"].timestamps, vec![base + 60]);
        assert_eq!(primary["rx_bps"].values, vec![Some(500_000.0)]);

        let backup = store.fetch_wan("wan-backup", "AVERAGE", base, base + 60, STEP_SECS)?;
        assert_eq!(backup["gw4_loss"].values, vec![Some(2.5)]);
        assert_eq!(backup["gw6_loss"].values, vec![None]);

        let host_series = store.fetch_host("AVERAGE", base, base + 60, STEP_SECS)?;
        assert_eq!(host_series.len(), 10);
        assert_eq!(host_series["cpu0"].values, vec![Some(10.0)]);
        assert_eq!(host_series["cpu7"].values, vec![Some(80.0)]);

        let daemon_series = store
            .fetch_daemon("AVERAGE", base, base + 60, STEP_SECS)?
            .context("expected mwan-daemon.rrd series")?;
        assert_eq!(
            daemon_series["dp_flows_offloaded"].timestamps,
            vec![base + 60]
        );
        assert_eq!(
            daemon_series["dp_flows_offloaded"].values,
            vec![Some(1200.0)]
        );
        assert_eq!(daemon_series["dp_flows_software"].values, vec![Some(300.0)]);
        assert_eq!(daemon_series["sw_pps"].values, vec![Some(450.0)]);
        assert_eq!(daemon_series["chip_share_pct"].values, vec![Some(80.0)]);
        assert_eq!(daemon_series["temp_c"].values, vec![Some(54.5)]);
        assert_eq!(daemon_series["bgp_established"].values, vec![Some(2.0)]);
        Ok(())
    }

    #[test]
    fn abi_timestamp_normalization_handles_v8_and_v0() -> Result<()> {
        assert_eq!(
            first_row_timestamp("librrd.so.8", 1_700_000_040, 60)?,
            1_700_000_100
        );
        assert_eq!(
            first_row_timestamp("librrd.so.0", 1_700_000_100, 60)?,
            1_700_000_100
        );
        Ok(())
    }

    #[test]
    fn sanitize_wan_name_rejects_traversal() -> Result<()> {
        assert_eq!(sanitize_wan_name("sonic")?, "sonic");
        assert_eq!(sanitize_wan_name("att/fiber 1")?, "att_fiber_1");
        assert!(sanitize_wan_name("...").is_err());
        assert!(sanitize_wan_name("   ").is_err());
        Ok(())
    }
}
