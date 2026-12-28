//! Read Ethernet driver metadata and statistics counters through `SIOCETHTOOL`.

use anyhow::Result;
use anyhow::ensure;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;

const SIOCETHTOOL: u16 = 0x8946;
const GET_DRIVER_INFO: u32 = 3;
const GET_STRINGS: u32 = 0x1b;
const GET_STATS: u64 = 0x1d;
const STATS_SET: u32 = 1;
const INFO_WORDS: usize = 49;
const NAME_WORDS: usize = 8;

/// Maximum number of driver statistics counters allocated per `SIOCETHTOOL` buffer.
const MAX_COUNTERS: usize = 4096;

/// Basic driver metadata returned by `ETHTOOL_GDRVINFO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverInfo {
    pub driver: String,
    pub version: String,
    pub fw_version: String,
    pub bus_info: String,
    pub n_stats: usize,
}

/// Reusable handle for polling `SIOCETHTOOL` statistics on a network interface.
pub struct Ethtool {
    socket: UnixDatagram,
    device: String,
    pub names: Vec<String>,
    // Word 0 holds the command and count; the kernel fills words 1..=names.len().
    data: Box<[u64]>,
}

impl Ethtool {
    /// Open an ethtool handle for `device` and read its statistics counter names.
    pub fn open(device: &str) -> Result<Self> {
        let mut handle = Self {
            socket: UnixDatagram::unbound()?,
            device: device.to_owned(),
            names: Vec::new(),
            data: vec![0; 1 + MAX_COUNTERS].into_boxed_slice(),
        };
        let info = handle.query_driver_info()?;
        let count = info.n_stats;
        ensure!(
            count <= MAX_COUNTERS,
            "driver counter count {count} exceeds limit {MAX_COUNTERS}"
        );
        if count == 0 {
            return Ok(handle);
        }

        let mut names = vec![0u32; 3 + NAME_WORDS * MAX_COUNTERS];
        names[..3].copy_from_slice(&[GET_STRINGS, STATS_SET, u32::try_from(count)?]);
        // SAFETY: `names` has space for the 3-word header plus `MAX_COUNTERS` 32-byte names,
        // and `count <= MAX_COUNTERS`.
        unsafe { handle.call(names.as_mut_ptr().cast())? };
        handle.names = names[3..]
            .as_chunks::<NAME_WORDS>()
            .0
            .iter()
            .take(count)
            .map(|words| {
                let bytes: Vec<u8> = words
                    .iter()
                    .flat_map(|word| word.to_ne_bytes())
                    .take_while(|byte| *byte != 0)
                    .collect();
                String::from_utf8_lossy(&bytes).into_owned()
            })
            .collect();
        Ok(handle)
    }

    /// Read driver metadata (`ETHTOOL_GDRVINFO`) for this interface.
    pub fn query_driver_info(&self) -> Result<DriverInfo> {
        let mut info = [0u32; INFO_WORDS];
        info[0] = GET_DRIVER_INFO;
        // SAFETY: `struct ethtool_drvinfo` is 196 bytes (`INFO_WORDS` 32-bit words).
        unsafe { self.call(info.as_mut_ptr().cast())? };
        Ok(DriverInfo {
            driver: decode_words(&info[1..9]),
            version: decode_words(&info[9..17]),
            fw_version: decode_words(&info[17..25]),
            bus_info: decode_words(&info[25..33]),
            n_stats: info[45] as usize,
        })
    }

    /// Refresh and return the current counter values in the order of `names`.
    pub fn read(&mut self) -> Result<&[u64]> {
        if self.names.is_empty() {
            return Ok(&[]);
        }
        self.data[0] = GET_STATS | ((self.names.len() as u64) << 32);
        let buffer = self.data.as_mut_ptr().cast();
        // SAFETY: `self.data` has room for the header word plus `MAX_COUNTERS` u64 counters.
        unsafe { self.call(buffer)? };
        Ok(self.counters())
    }

    fn counters(&self) -> &[u64] {
        &self.data[1..=self.names.len()]
    }

    /// Pair each counter name with its value from the most recent `read`.
    pub fn values(&self) -> impl Iterator<Item = (&str, u64)> {
        self.names
            .iter()
            .map(String::as_str)
            .zip(self.counters().iter().copied())
    }

    /// # Safety
    ///
    /// `buffer` must begin with a valid ethtool command header and have enough writable space
    /// for the kernel's reply.
    unsafe fn call(&self, buffer: *mut c_void) -> Result<()> {
        // SAFETY: `libc::ifreq` is a C POD struct where all-zero bytes are valid.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        ensure!(
            self.device.len() < request.ifr_name.len(),
            "interface name exceeds IFNAMSIZ: {}",
            self.device
        );
        for (dest, src) in request.ifr_name.iter_mut().zip(self.device.bytes()) {
            *dest = src as libc::c_char;
        }
        request.ifr_ifru.ifru_data = buffer.cast();
        // SAFETY: `request.ifr_name` is NUL-terminated and the caller guarantees `buffer`
        // matches the requested `SIOCETHTOOL` subcommand.
        let status =
            unsafe { libc::ioctl(self.socket.as_raw_fd(), SIOCETHTOOL as _, &mut request) };
        if status < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
}

/// Read all `SIOCETHTOOL` statistics counters for `iface` into an ordered map.
pub fn stats(iface: &str) -> Result<BTreeMap<String, u64>> {
    let mut handle = Ethtool::open(iface)?;
    handle.read()?;
    Ok(handle
        .values()
        .map(|(name, value)| (name.to_owned(), value))
        .collect())
}

/// Read `ETHTOOL_GDRVINFO` metadata for `iface`.
pub fn driver_info(iface: &str) -> Result<DriverInfo> {
    let handle = Ethtool {
        socket: UnixDatagram::unbound()?,
        device: iface.to_owned(),
        names: Vec::new(),
        data: Box::new([]),
    };
    handle.query_driver_info()
}

fn decode_words(words: &[u32]) -> String {
    let bytes: Vec<u8> = words
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .take_while(|byte| *byte != 0)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}
