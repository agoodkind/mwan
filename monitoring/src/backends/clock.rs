//! Wall-clock, monotonic clock, and host environment backend implementations.

use crate::core::hooks::Clock;
use crate::core::hooks::PlatformEnv;
use crate::core::loss::history::parse_proc_stat;
use anyhow::Result;
use chrono::DateTime;
use chrono::Utc;
use std::fs;
use std::thread;

/// Production clock backed by `Utc::now()` and Linux `CLOCK_MONOTONIC`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }

    fn monotonic_secs(&self) -> Result<u64> {
        crate::backends::storage::traffic_restart::monotonic_secs()
    }
}

/// Production host environment reader backed by procfs and OS thread metadata.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsPlatformEnv;

impl PlatformEnv for OsPlatformEnv {
    fn hostname(&self) -> String {
        fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .map(|raw| raw.trim().to_owned())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "unknown".to_owned())
    }

    fn boot_id(&self) -> String {
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|raw| raw.trim().to_owned())
            .unwrap_or_else(|_| "unknown".to_owned())
    }

    fn core_count(&self) -> usize {
        if let Ok(raw) = fs::read_to_string("/proc/stat")
            && let Ok(stat) = parse_proc_stat(&raw)
            && !stat.cores.is_empty()
        {
            return stat.cores.len();
        }
        thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
    }
}
