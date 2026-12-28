//! Safe wrappers for C libraries and Linux system calls without a safe Rust form.

#[cfg(target_os = "linux")]
pub mod ethtool;
pub mod librrd;
#[cfg(target_os = "linux")]
pub mod system;

use anyhow::Context;
use anyhow::Result;
use libloading::Library;
use std::path::Path;
use std::sync::OnceLock;

const LIBRARY_DIRS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/usr/lib",
    "/lib",
];

/// Open a shared library from standard Linux library directories or the dynamic linker path.
pub(crate) fn open(name: &str) -> Result<Library> {
    for dir in LIBRARY_DIRS {
        let path = format!("{dir}/{name}");
        if Path::new(&path).is_file() {
            // SAFETY: Only root can write to system library directories, and the loaded
            // shared library initializers do not depend on mutable state in this process.
            return unsafe { Library::new(&path) }.with_context(|| format!("load {path}"));
        }
    }
    // SAFETY: Loading by soname delegates resolution to the platform dynamic linker.
    unsafe { Library::new(name) }.with_context(|| format!("load shared library {name}"))
}

/// Copy a function pointer from a loaded shared library.
///
/// # Safety
///
/// `T` must match the exact C function pointer signature of `name`. The caller must keep
/// `library` loaded for as long as the returned pointer is called.
pub(crate) unsafe fn symbol<T: Copy>(library: &Library, name: &str) -> Result<T> {
    // SAFETY: The caller guarantees `T` matches the exported C symbol signature.
    let found = unsafe { library.get::<T>(name.as_bytes()) };
    Ok(*found.with_context(|| format!("find symbol {name}"))?)
}

/// Initialize a static handle once so its shared library stays loaded until process exit.
pub(crate) fn cached<T>(
    cell: &'static OnceLock<T>,
    load: impl FnOnce() -> Result<T>,
) -> Result<&'static T> {
    if let Some(value) = cell.get() {
        return Ok(value);
    }
    let value = load()?;
    Ok(cell.get_or_init(|| value))
}
