//! Reentrant RRDtool 1.7+ (`librrd.so.8`) FFI backend.

use super::Matrix;
use super::path_to_str;
use crate::symbol;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use libloading::Library;
use std::ffi::CStr;
use std::ffi::CString;
use std::ffi::c_char;
use std::ffi::c_double;
use std::ffi::c_int;
use std::ffi::c_ulong;
use std::path::Path;
use std::ptr;

pub(super) struct Api {
    create_r: unsafe extern "C" fn(*const c_char, c_ulong, i64, c_int, *mut *const c_char) -> c_int,
    update_r:
        unsafe extern "C" fn(*const c_char, *const c_char, c_int, *mut *const c_char) -> c_int,
    fetch_r: unsafe extern "C" fn(
        *const c_char,
        *const c_char,
        *mut i64,
        *mut i64,
        *mut c_ulong,
        *mut c_ulong,
        *mut *mut *mut c_char,
        *mut *mut c_double,
    ) -> c_int,
    last_r: unsafe extern "C" fn(*const c_char) -> i64,
    get_error: unsafe extern "C" fn() -> *const c_char,
    clear_error: unsafe extern "C" fn(),
    _library: Library,
}

impl Api {
    pub(super) fn open() -> Result<Self> {
        let library = crate::open("librrd.so.8")?;
        // SAFETY: Every function pointer signature matches `/usr/include/rrd.h` from
        // librrd-dev 1.7+ with a 64-bit `time_t`. Storing `_library` keeps the symbols valid
        // for the lifetime of `Api`.
        unsafe {
            Ok(Self {
                create_r: symbol(&library, "rrd_create_r")?,
                update_r: symbol(&library, "rrd_update_r")?,
                fetch_r: symbol(&library, "rrd_fetch_r")?,
                last_r: symbol(&library, "rrd_last_r")?,
                get_error: symbol(&library, "rrd_get_error")?,
                clear_error: symbol(&library, "rrd_clear_error")?,
                _library: library,
            })
        }
    }

    fn clear(&self) {
        // SAFETY: `rrd_clear_error` clears the calling thread's RRD error buffer.
        unsafe { (self.clear_error)() };
    }

    fn check(&self, status: c_int) -> Result<()> {
        if status == 0 {
            return Ok(());
        }
        // SAFETY: `rrd_get_error` returns null or a NUL-terminated error string owned by
        // the calling thread's RRD context.
        let message = unsafe {
            let ptr = (self.get_error)();
            ensure!(!ptr.is_null(), "librrd.so.8 error {status}");
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        };
        bail!("librrd.so.8: {message}")
    }

    pub(super) fn create(
        &self,
        path: &Path,
        step: u64,
        start: i64,
        specs: &[String],
    ) -> Result<()> {
        let filename = CString::new(path_to_str(path)?)?;
        let owned: Vec<CString> = specs
            .iter()
            .map(|spec| CString::new(spec.as_str()))
            .collect::<std::result::Result<_, _>>()?;
        let mut argv: Vec<*const c_char> = owned.iter().map(|item| item.as_ptr()).collect();
        let argc = c_int::try_from(argv.len())?;
        let pdp_step = c_ulong::try_from(step)?;

        self.clear();
        // SAFETY: `filename` and every pointer in `argv` are valid NUL-terminated C strings
        // that outlive this call. `argc` equals `argv.len()`.
        let status =
            unsafe { (self.create_r)(filename.as_ptr(), pdp_step, start, argc, argv.as_mut_ptr()) };
        self.check(status)
    }

    pub(super) fn update(
        &self,
        path: &Path,
        template: Option<&str>,
        updates: &[String],
    ) -> Result<()> {
        let filename = CString::new(path_to_str(path)?)?;
        let tmplt = match template {
            Some(value) => Some(CString::new(value)?),
            None => None,
        };
        let tmplt_ptr = match &tmplt {
            Some(value) => value.as_ptr(),
            None => ptr::null(),
        };
        let owned: Vec<CString> = updates
            .iter()
            .map(|item| CString::new(item.as_str()))
            .collect::<std::result::Result<_, _>>()?;
        let mut argv: Vec<*const c_char> = owned.iter().map(|item| item.as_ptr()).collect();
        let argc = c_int::try_from(argv.len())?;

        self.clear();
        // SAFETY: `filename`, optional `tmplt_ptr`, and every pointer in `argv` are valid
        // NUL-terminated C strings (or null for `tmplt_ptr`) for the duration of the call.
        let status =
            unsafe { (self.update_r)(filename.as_ptr(), tmplt_ptr, argc, argv.as_mut_ptr()) };
        self.check(status)
    }

    pub(super) fn last(&self, path: &Path) -> Result<i64> {
        let filename = CString::new(path_to_str(path)?)?;
        self.clear();
        // SAFETY: `filename` is a valid NUL-terminated C string.
        let timestamp = unsafe { (self.last_r)(filename.as_ptr()) };
        if timestamp < 0 {
            self.check(-1)?;
        }
        Ok(timestamp)
    }

    pub(super) fn fetch(
        &self,
        path: &Path,
        cf: &str,
        start: i64,
        end: i64,
        step: u64,
    ) -> Result<Matrix> {
        let filename = CString::new(path_to_str(path)?)?;
        let cf_name = CString::new(cf)?;
        let mut out_start = start;
        let mut out_end = end;
        let mut out_step = c_ulong::try_from(step)?;
        let mut ds_cnt: c_ulong = 0;
        let mut ds_namv: *mut *mut c_char = ptr::null_mut();
        let mut data: *mut c_double = ptr::null_mut();

        self.clear();
        // SAFETY: `filename` and `cf_name` are valid NUL-terminated C strings, and every
        // output pointer refers to a live local variable.
        let status = unsafe {
            (self.fetch_r)(
                filename.as_ptr(),
                cf_name.as_ptr(),
                &mut out_start,
                &mut out_end,
                &mut out_step,
                &mut ds_cnt,
                &mut ds_namv,
                &mut data,
            )
        };
        // On failure, RRDtool may have already freed or left output pointers uninitialized.
        self.check(status)?;

        let ds_cnt = usize::try_from(ds_cnt)?;
        let rows = if out_step > 0 && out_end >= out_start {
            usize::try_from(u64::try_from(out_end - out_start)? / out_step)?
        } else {
            0
        };

        // SAFETY: `rrd_fetch_r` succeeded and transferred ownership of `ds_namv` (`ds_cnt`
        // strings) and `data` (`rows * ds_cnt` doubles) allocated via `malloc`.
        unsafe { Matrix::from_raw(out_start, out_end, out_step, rows, ds_cnt, ds_namv, data) }
    }
}
