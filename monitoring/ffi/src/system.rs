//! Linux system calls without a safe wrapper in `std`.

use anyhow::Result;
use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::ptr;

const SYSLOG_ACTION_READ_ALL: libc::c_int = 3;
const SYSLOG_ACTION_SIZE_BUFFER: libc::c_int = 10;
const FALLBACK_KLOG_SIZE: usize = 64 * 1024;

/// Read the current kernel ring buffer contents using `klogctl`.
pub fn read_klog() -> Result<String> {
    // SAFETY: `SYSLOG_ACTION_SIZE_BUFFER` ignores the buffer pointer and returns its size.
    let raw_size = unsafe { libc::klogctl(SYSLOG_ACTION_SIZE_BUFFER, ptr::null_mut(), 0) };
    if raw_size < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let capacity = usize::try_from(raw_size)
        .unwrap_or(FALLBACK_KLOG_SIZE)
        .max(1);
    let mut buffer = vec![0u8; capacity];
    let size = libc::c_int::try_from(buffer.len()).unwrap_or(libc::c_int::MAX);
    // SAFETY: The kernel writes at most `size` bytes into `buffer`.
    let count = unsafe { libc::klogctl(SYSLOG_ACTION_READ_ALL, buffer.as_mut_ptr().cast(), size) };
    if count < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let len = usize::try_from(count)?;
    buffer.truncate(len);
    Ok(String::from_utf8_lossy(&buffer).into_owned())
}

/// Arrange for the kernel to deliver `signal` to the child process when its parent thread exits.
pub fn signal_on_parent_exit(cmd: &mut Command, signal: libc::c_int) {
    let parent = std::process::id();
    let prepare = move || {
        // SAFETY: Both `prctl(PR_SET_PDEATHSIG, ...)` and `getppid()` take only integer
        // arguments and do not dereference pointers.
        let (status, owner) =
            unsafe { (libc::prctl(libc::PR_SET_PDEATHSIG, signal), libc::getppid()) };
        if status < 0 {
            return Err(io::Error::last_os_error());
        }
        // Detect a parent exit that occurred between fork and prctl.
        if u32::try_from(owner) != Ok(parent) {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        Ok(())
    };
    // SAFETY: Between `fork` and `exec`, `prepare` only invokes async-signal-safe syscalls
    // without allocating memory or acquiring locks.
    unsafe { cmd.pre_exec(prepare) };
}
