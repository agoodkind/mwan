//! Runtime-loaded RRDtool bindings supporting `librrd.so.8` and `librrd.so.0`.

mod v0;
mod v8;

use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use std::ffi::CStr;
use std::ffi::c_char;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::OnceLock;

enum Backend {
    V8(v8::Api),
    V0(v0::Api),
}

/// Handle to the active runtime-loaded RRDtool library.
pub struct Rrd {
    backend: Backend,
}

impl Rrd {
    /// Load `librrd.so.8` (reentrant API) or fall back to `librrd.so.0` (OpenWrt API).
    pub fn open() -> Result<&'static Self> {
        static INSTANCE: OnceLock<Rrd> = OnceLock::new();
        crate::cached(&INSTANCE, || {
            let v8_err = match v8::Api::open() {
                Ok(api) => {
                    return Ok(Self {
                        backend: Backend::V8(api),
                    });
                }
                Err(err) => err,
            };
            match v0::Api::open() {
                Ok(api) => Ok(Self {
                    backend: Backend::V0(api),
                }),
                Err(v0_err) => {
                    bail!("failed to load librrd.so.8 ({v8_err:#}) or librrd.so.0 ({v0_err:#})")
                }
            }
        })
    }

    /// Return the soname of the active RRDtool shared library.
    pub fn abi_name(&self) -> &'static str {
        match &self.backend {
            Backend::V8(_) => "librrd.so.8",
            Backend::V0(_) => "librrd.so.0",
        }
    }

    /// Create a new RRD file at `path` with the given step, start timestamp, and DS/RRA specs.
    pub fn create(&self, path: &Path, step: u64, start: i64, specs: &[String]) -> Result<()> {
        match &self.backend {
            Backend::V8(api) => api.create(path, step, start, specs),
            Backend::V0(api) => api.create(path, step, start, specs),
        }
    }

    /// Append one or more timestamped value updates to an existing RRD file.
    pub fn update(&self, path: &Path, template: Option<&str>, updates: &[String]) -> Result<()> {
        match &self.backend {
            Backend::V8(api) => api.update(path, template, updates),
            Backend::V0(api) => api.update(path, template, updates),
        }
    }

    /// Return the Unix timestamp in seconds of the most recent update to `path`.
    pub fn last(&self, path: &Path) -> Result<i64> {
        match &self.backend {
            Backend::V8(api) => api.last(path),
            Backend::V0(api) => api.last(path),
        }
    }

    /// Fetch consolidated samples for `cf` over `[start, end]` at the requested `step`.
    pub fn fetch(&self, path: &Path, cf: &str, start: i64, end: i64, step: u64) -> Result<Matrix> {
        match &self.backend {
            Backend::V8(api) => api.fetch(path, cf, start, end, step),
            Backend::V0(api) => api.fetch(path, cf, start, end, step),
        }
    }
}

/// Fetched RRD sample matrix owning the C-allocated dataset name array and sample buffer.
pub struct Matrix {
    start: i64,
    end: i64,
    step: u64,
    names: Vec<String>,
    rows: usize,
    ds_namv: *mut *mut c_char,
    ds_cnt: usize,
    data: Option<NonNull<f64>>,
}

// SAFETY: `Matrix` has exclusive ownership of its `malloc`-allocated `ds_namv` and `data`
// buffers, exposes only shared immutable reads, and frees them with `libc::free` on drop.
unsafe impl Send for Matrix {}

// SAFETY: `Matrix` does not permit interior mutation of its owned buffers.
unsafe impl Sync for Matrix {}

impl Matrix {
    /// Wrap raw C allocations returned by `rrd_fetch_r` or `rrd_fetch`.
    ///
    /// # Safety
    ///
    /// `ds_namv` must be null or a `malloc`-allocated array of `ds_cnt` `malloc`-allocated
    /// NUL-terminated C strings. `data` must be null or a `malloc`-allocated array of at
    /// least `rows * ds_cnt` `f64` values. Ownership transfers to the returned `Matrix`.
    pub(super) unsafe fn from_raw(
        start: i64,
        end: i64,
        step: u64,
        rows: usize,
        ds_cnt: usize,
        ds_namv: *mut *mut c_char,
        data: *mut f64,
    ) -> Result<Self> {
        // Construct the owning value immediately so any validation error frees C memory.
        let mut matrix = Self {
            start,
            end,
            step,
            names: Vec::new(),
            rows,
            ds_namv,
            ds_cnt,
            data: NonNull::new(data),
        };

        ensure!(
            step > 0 && start <= end,
            "librrd returned an invalid interval"
        );
        let expected_len = rows
            .checked_mul(ds_cnt)
            .context("librrd returned an overflowing matrix size")?;
        if expected_len > 0 {
            ensure!(matrix.data.is_some(), "librrd returned no sample buffer");
        }

        if ds_cnt > 0 {
            ensure!(
                !matrix.ds_namv.is_null(),
                "librrd returned no dataset names"
            );
            let mut names = Vec::with_capacity(ds_cnt);
            for index in 0..ds_cnt {
                // SAFETY: The caller guarantees `ds_namv` contains `ds_cnt` valid entries.
                let ptr = unsafe { *matrix.ds_namv.add(index) };
                ensure!(!ptr.is_null(), "librrd returned a null dataset name");
                // SAFETY: Each non-null entry in `ds_namv` is a NUL-terminated C string.
                let name = unsafe { CStr::from_ptr(ptr) }
                    .to_string_lossy()
                    .into_owned();
                names.push(name);
            }
            matrix.names = names;
        }

        Ok(matrix)
    }

    pub fn start(&self) -> i64 {
        self.start
    }

    pub fn end(&self) -> i64 {
        self.end
    }

    pub fn step(&self) -> u64 {
        self.step
    }

    pub fn names(&self) -> &[String] {
        &self.names
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Return the value at `(row, col)`, mapping RRDtool `NaN` (unknown) entries to `None`.
    pub fn value(&self, row: usize, col: usize) -> Option<f64> {
        if row >= self.rows || col >= self.names.len() {
            return None;
        }
        let data = self.data?;
        let total = self.rows.checked_mul(self.names.len())?;
        let index = row.checked_mul(self.names.len())?.checked_add(col)?;
        // SAFETY: `from_raw` verified `data` holds at least `rows * names.len()` `f64` values.
        let values = unsafe { std::slice::from_raw_parts(data.as_ptr(), total) };
        let val = *values.get(index)?;
        if val.is_nan() { None } else { Some(val) }
    }
}

impl Drop for Matrix {
    fn drop(&mut self) {
        if !self.ds_namv.is_null() {
            // SAFETY: `ds_namv` is a `malloc`-allocated array of `ds_cnt` `malloc`-allocated
            // strings transferred to `Matrix` by RRDtool.
            unsafe {
                for index in 0..self.ds_cnt {
                    let entry = *self.ds_namv.add(index);
                    if !entry.is_null() {
                        libc::free(entry.cast());
                    }
                }
                libc::free(self.ds_namv.cast());
            }
        }
        if let Some(data) = self.data {
            // SAFETY: `data` is a `malloc`-allocated sample buffer transferred by RRDtool.
            unsafe { libc::free(data.as_ptr().cast()) };
        }
    }
}

pub(super) fn path_to_str(path: &Path) -> Result<&str> {
    path.to_str()
        .with_context(|| format!("path is not valid UTF-8: {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_rrd_create_update_last_fetch_roundtrip() -> Result<()> {
        let rrd = Rrd::open()?;
        assert!(
            rrd.abi_name() == "librrd.so.8" || rrd.abi_name() == "librrd.so.0",
            "unexpected ABI: {}",
            rrd.abi_name()
        );

        let dir = TempDir::new()?;
        let path = dir.path().join("counters.rrd");

        let step: u64 = 60;
        let base: i64 = 1_700_000_040;
        let specs = vec![
            "DS:rx:GAUGE:120:0:U".to_owned(),
            "DS:tx:GAUGE:120:0:U".to_owned(),
            "RRA:AVERAGE:0.5:1:60".to_owned(),
        ];
        rrd.create(&path, step, base, &specs)?;

        let updates = vec![
            format!("{}:100:200", base + 60),
            format!("{}:150:250", base + 120),
            format!("{}:U:300", base + 180),
            format!("{}:250:350", base + 240),
            format!("{}:300:400", base + 300),
        ];
        rrd.update(&path, Some("rx:tx"), &updates)?;

        let last_ts = rrd.last(&path)?;
        assert_eq!(last_ts, base + 300);

        let matrix = rrd.fetch(&path, "AVERAGE", base, base + 300, step)?;
        assert_eq!(matrix.names(), &["rx".to_owned(), "tx".to_owned()]);
        assert_eq!(matrix.step(), step);
        assert!(
            matrix.rows() >= 5,
            "expected at least 5 rows, got {} (start={}, end={})",
            matrix.rows(),
            matrix.start(),
            matrix.end()
        );

        let expected: &[(i64, Option<f64>, Option<f64>)] = &[
            (base + 60, Some(100.0), Some(200.0)),
            (base + 120, Some(150.0), Some(250.0)),
            (base + 180, None, Some(300.0)),
            (base + 240, Some(250.0), Some(350.0)),
            (base + 300, Some(300.0), Some(400.0)),
        ];

        // Row timestamps advance by `step` starting at `matrix.start() + step` on librrd8
        // and at `matrix.start()` on librrd0. Match each expected sample by its offset.
        let first_ts = if rrd.abi_name() == "librrd.so.8" {
            matrix.start() + i64::try_from(matrix.step())?
        } else {
            matrix.start()
        };

        for &(ts, exp_rx, exp_tx) in expected {
            let row = usize::try_from((ts - first_ts) / i64::try_from(matrix.step())?)?;
            assert_eq!(matrix.value(row, 0), exp_rx, "rx mismatch at ts={ts}");
            assert_eq!(matrix.value(row, 1), exp_tx, "tx mismatch at ts={ts}");
        }

        assert_eq!(matrix.value(matrix.rows(), 0), None);
        assert_eq!(matrix.value(0, 2), None);
        Ok(())
    }
}
