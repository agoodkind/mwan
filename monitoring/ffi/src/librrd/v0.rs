//! OpenWrt RRDtool 1.0 (`librrd.so.0`) FFI fallback serialized with a global mutex.

use super::Matrix;
use super::path_to_str;
use crate::symbol;
use anyhow::Result;
use anyhow::anyhow;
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
use std::sync::Mutex;
use std::sync::MutexGuard;

type WriteFn = unsafe extern "C" fn(c_int, *mut *mut c_char) -> c_int;

pub(super) struct Api {
    create: WriteFn,
    update: WriteFn,
    last: unsafe extern "C" fn(c_int, *mut *mut c_char) -> i64,
    fetch: unsafe extern "C" fn(
        c_int,
        *mut *mut c_char,
        *mut i64,
        *mut i64,
        *mut c_ulong,
        *mut c_ulong,
        *mut *mut *mut c_char,
        *mut *mut c_double,
    ) -> c_int,
    get_error: unsafe extern "C" fn() -> *const c_char,
    clear_error: unsafe extern "C" fn(),
    _library: Library,
}

/// Writable `argv` vector because RRDtool 1.0 passes arguments to `getopt`.
struct Arguments {
    _storage: Vec<Vec<u8>>,
    pointers: Vec<*mut c_char>,
    count: c_int,
}

impl Arguments {
    fn new(values: &[String]) -> Result<Self> {
        let mut storage = Vec::with_capacity(values.len());
        for value in values {
            storage.push(CString::new(value.as_str())?.into_bytes_with_nul());
        }
        let mut pointers: Vec<*mut c_char> = storage
            .iter_mut()
            .map(|item| item.as_mut_ptr().cast())
            .collect();
        pointers.push(ptr::null_mut());
        Ok(Self {
            _storage: storage,
            pointers,
            count: c_int::try_from(values.len())?,
        })
    }
}

/// Serializes calls into RRDtool 1.0 because its option parser and error buffer are global.
struct Session<'a> {
    api: &'a Api,
    _guard: MutexGuard<'static, ()>,
}

impl<'a> Session<'a> {
    fn open(api: &'a Api) -> Result<Self> {
        static LOCK: Mutex<()> = Mutex::new(());
        let guard = LOCK.lock().map_err(|_| anyhow!("RRD mutex poisoned"))?;
        // SAFETY: `LOCK` serializes access to `optind` and RRDtool's global error buffer.
        // No other code in this process uses `getopt`.
        unsafe {
            #[cfg(target_os = "linux")]
            {
                unsafe extern "C" {
                    static mut optind: c_int;
                }
                optind = 0;
            }
            (api.clear_error)();
        }
        Ok(Self { api, _guard: guard })
    }

    fn check(&self, status: c_int) -> Result<()> {
        if status == 0 {
            return Ok(());
        }
        // SAFETY: `rrd_get_error` returns null or a static NUL-terminated string, and
        // `LOCK` prevents concurrent mutation while copying it.
        let message = unsafe {
            let ptr = (self.api.get_error)();
            ensure!(!ptr.is_null(), "librrd.so.0 error {status}");
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        };
        bail!("librrd.so.0: {message}")
    }

    fn write(&self, func: WriteFn, args: &[String]) -> Result<()> {
        let mut argv = Arguments::new(args)?;
        // SAFETY: `argv.pointers` holds `argv.count` writable NUL-terminated C strings
        // followed by a trailing null pointer.
        let status = unsafe { func(argv.count, argv.pointers.as_mut_ptr()) };
        self.check(status)
    }
}

impl Api {
    pub(super) fn open() -> Result<Self> {
        let library = crate::open("librrd.so.0")?;
        // SAFETY: Every function pointer signature matches RRDtool 1.0 `rrd.h` with a 64-bit
        // `time_t`. Storing `_library` keeps the symbols valid for the lifetime of `Api`.
        unsafe {
            Ok(Self {
                create: symbol(&library, "rrd_create")?,
                update: symbol(&library, "rrd_update")?,
                last: symbol(&library, "rrd_last")?,
                fetch: symbol(&library, "rrd_fetch")?,
                get_error: symbol(&library, "rrd_get_error")?,
                clear_error: symbol(&library, "rrd_clear_error")?,
                _library: library,
            })
        }
    }

    pub(super) fn create(
        &self,
        path: &Path,
        step: u64,
        start: i64,
        specs: &[String],
    ) -> Result<()> {
        let session = Session::open(self)?;
        let mut args = Vec::with_capacity(6 + specs.len());
        args.push("create".to_owned());
        args.push(path_to_str(path)?.to_owned());
        args.push("--start".to_owned());
        args.push(start.to_string());
        args.push("--step".to_owned());
        args.push(step.to_string());
        args.extend(specs.iter().cloned());
        session.write(session.api.create, &args)
    }

    pub(super) fn update(
        &self,
        path: &Path,
        template: Option<&str>,
        updates: &[String],
    ) -> Result<()> {
        let session = Session::open(self)?;
        let mut args = Vec::with_capacity(4 + updates.len());
        args.push("update".to_owned());
        args.push(path_to_str(path)?.to_owned());
        if let Some(tmplt) = template {
            args.push("--template".to_owned());
            args.push(tmplt.to_owned());
        }
        args.extend(updates.iter().cloned());
        session.write(session.api.update, &args)
    }

    pub(super) fn last(&self, path: &Path) -> Result<i64> {
        let session = Session::open(self)?;
        let args = vec!["last".to_owned(), path_to_str(path)?.to_owned()];
        let mut argv = Arguments::new(&args)?;
        // SAFETY: `argv.pointers` holds `argv.count` writable NUL-terminated C strings
        // followed by a trailing null pointer.
        let timestamp = unsafe { (session.api.last)(argv.count, argv.pointers.as_mut_ptr()) };
        if timestamp < 0 {
            session.check(-1)?;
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
        let session = Session::open(self)?;
        let args = vec![
            "fetch".to_owned(),
            path_to_str(path)?.to_owned(),
            cf.to_owned(),
            "--start".to_owned(),
            start.to_string(),
            "--end".to_owned(),
            end.to_string(),
            "--resolution".to_owned(),
            step.to_string(),
        ];
        let mut argv = Arguments::new(&args)?;
        let mut out_start: i64 = 0;
        let mut out_end: i64 = 0;
        let mut out_step: c_ulong = 0;
        let mut ds_cnt: c_ulong = 0;
        let mut ds_namv: *mut *mut c_char = ptr::null_mut();
        let mut data: *mut c_double = ptr::null_mut();

        // SAFETY: `argv.pointers` holds `argv.count` writable NUL-terminated C strings
        // followed by a trailing null pointer, and every output pointer refers to a live local.
        let status = unsafe {
            (session.api.fetch)(
                argv.count,
                argv.pointers.as_mut_ptr(),
                &mut out_start,
                &mut out_end,
                &mut out_step,
                &mut ds_cnt,
                &mut ds_namv,
                &mut data,
            )
        };
        session.check(status)?;

        let ds_cnt = usize::try_from(ds_cnt)?;
        // RRDtool 1.0 includes both boundary samples in its returned matrix.
        let rows = if out_step > 0 && out_end >= out_start {
            usize::try_from(u64::try_from(out_end - out_start)? / out_step)? + 1
        } else {
            0
        };

        // SAFETY: `rrd_fetch` succeeded and transferred ownership of `ds_namv` (`ds_cnt`
        // strings) and `data` (`rows * ds_cnt` doubles) allocated via `malloc`.
        unsafe { Matrix::from_raw(out_start, out_end, out_step, rows, ds_cnt, ds_namv, data) }
    }
}
