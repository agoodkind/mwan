//! Linux `AF_NETLINK` `NETLINK_NETFILTER` conntrack event and paced dump collector.

use crate::core::hooks::NetfilterCounters;
use crate::core::hooks::ProviderInfo;
use crate::core::traffic::Pair;
use crate::core::traffic::accounting::Flow;
use crate::core::traffic::accounting::WanUplink;
use crate::core::traffic::parse_proc_net_dev;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
#[cfg(target_os = "linux")]
use nix::errno::Errno;
#[cfg(target_os = "linux")]
use nix::poll::PollFd;
#[cfg(target_os = "linux")]
use nix::poll::PollFlags;
#[cfg(target_os = "linux")]
use nix::poll::PollTimeout;
#[cfg(target_os = "linux")]
use nix::sys::socket;
#[cfg(target_os = "linux")]
use nix::sys::socket::AddressFamily;
#[cfg(target_os = "linux")]
use nix::sys::socket::MsgFlags;
#[cfg(target_os = "linux")]
use nix::sys::socket::NetlinkAddr;
#[cfg(target_os = "linux")]
use nix::sys::socket::SockFlag;
#[cfg(target_os = "linux")]
use nix::sys::socket::SockProtocol;
#[cfg(target_os = "linux")]
use nix::sys::socket::SockType;
use std::fs;
use std::io;
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::os::fd::AsFd;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::fd::BorrowedFd;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration as Wait;
use std::time::Instant;

/// Read cumulative `/proc/net/dev` byte counters for all active WAN providers.
pub fn read_wan_uplinks(
    providers: &[ProviderInfo],
) -> Result<std::collections::HashMap<String, WanUplink>> {
    let content = fs::read_to_string("/proc/net/dev").context("read /proc/net/dev")?;
    let iface_refs: Vec<&str> = providers
        .iter()
        .map(|provider| provider.interface_name.as_str())
        .collect();
    let counters = parse_proc_net_dev(&content, &iface_refs)?;
    let mut uplinks = std::collections::HashMap::with_capacity(providers.len());
    for provider in providers {
        if let Some(&(rx_bytes, tx_bytes)) = counters.get(&provider.interface_name) {
            uplinks.insert(
                provider.name.clone(),
                WanUplink {
                    iface: provider.interface_name.clone(),
                    rx_bytes,
                    tx_bytes,
                },
            );
        }
    }
    Ok(uplinks)
}

/// `NetfilterCounters` implementation backed by Linux procfs and `NETLINK_NETFILTER`.
#[derive(Debug, Default)]
pub struct NetfilterConntrackBackend;

impl NetfilterCounters for NetfilterConntrackBackend {
    fn read_wan_uplinks(
        &mut self,
        providers: &[ProviderInfo],
    ) -> Result<std::collections::HashMap<String, WanUplink>> {
        read_wan_uplinks(providers)
    }

    fn poll_flows(&mut self) -> Result<Vec<Flow>> {
        Ok(Vec::new())
    }
}

/// Maximum conntrack table size accepted before rejecting accounting.
pub const NF_CONNTRACK_LIMIT: usize = 32_768;

/// Receive socket buffer size (1 MiB) for netfilter conntrack sockets.
#[cfg(target_os = "linux")]
pub const SOCKET_RCVBUF_BYTES: usize = 1 << 20;

#[cfg(target_os = "linux")]
const BATCH: usize = 4;
/// Collect new events briefly outside a dump so one wake-up drains a burst.
#[cfg(target_os = "linux")]
const GATHER: Wait = Wait::from_millis(20);
#[cfg(target_os = "linux")]
const EVENTS: usize = 1024;
const CT_NEW: u16 = 0x100;
#[cfg(target_os = "linux")]
const CT_GET: u16 = 0x101;
const CT_DELETE: u16 = 0x102;
#[cfg(target_os = "linux")]
const NF_CONNTRACK_ACCT_PATH: &str = "/proc/sys/net/netfilter/nf_conntrack_acct";
#[cfg(target_os = "linux")]
const NF_CONNTRACK_COUNT_PATH: &str = "/proc/sys/net/netfilter/nf_conntrack_count";

/// Verify that `nf_conntrack_acct` is enabled (`1`) at `path`.
pub fn verify_conntrack_acct(path: &Path) -> Result<()> {
    let acct = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    ensure!(
        acct.trim() == "1",
        "enable nf_conntrack_acct for traffic collection"
    );
    Ok(())
}

/// Read the current conntrack entry count from `path` and enforce `NF_CONNTRACK_LIMIT`.
pub fn read_count(path: &Path) -> Result<usize> {
    let count = fs::read_to_string(path)
        .with_context(|| format!("read {}", path.display()))?
        .trim()
        .parse::<usize>()
        .with_context(|| format!("invalid count in {}", path.display()))?;
    ensure!(
        count <= NF_CONNTRACK_LIMIT,
        "conntrack table has {count} entries, exceeding the {NF_CONNTRACK_LIMIT} entry accounting limit"
    );
    Ok(count)
}

/// Pace large conntrack table dumps across slices so scanning stays within the CPU budget.
#[derive(Default)]
struct Pace {
    counted: usize,
    resume: Option<Instant>,
}

impl Pace {
    const ENTRIES: usize = 1000;
    const SLICE: Wait = Wait::from_millis(100);

    /// Return the remaining pause after `count` entries of the current dump.
    fn pause(&mut self, count: usize, now: Instant) -> Option<Wait> {
        if count >= self.counted + Self::ENTRIES {
            self.counted = count;
            self.resume = Some(now + Self::SLICE);
        }
        let left = self.resume?.saturating_duration_since(now);
        if left.is_zero() {
            self.resume = None;
            return None;
        }
        Some(left)
    }
}

#[cfg(target_os = "linux")]
fn open_socket(groups: u32) -> Result<OwnedFd> {
    let fd = socket::socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        SockProtocol::NetlinkNetFilter,
    )
    .context("open conntrack socket")?;
    socket::setsockopt(&fd, socket::sockopt::RcvBuf, &SOCKET_RCVBUF_BYTES)
        .context("set conntrack buffer size")?;
    socket::bind(fd.as_raw_fd(), &NetlinkAddr::new(0, groups)).context("bind conntrack socket")?;
    Ok(fd)
}

#[cfg(target_os = "linux")]
fn dump_request(sequence: u32) -> [u8; 20] {
    let mut msg = [0u8; 20];
    msg[0..4].copy_from_slice(&20u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&CT_GET.to_ne_bytes());
    // NLM_F_REQUEST | NLM_F_DUMP (0x0001 | 0x0300)
    msg[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
    msg[8..12].copy_from_slice(&sequence.to_ne_bytes());
    msg
}

#[cfg(target_os = "linux")]
fn send_dump_request(fd: &OwnedFd, sequence: u32) -> Result<()> {
    let message = dump_request(sequence);
    let size = socket::send(fd.as_raw_fd(), &message, MsgFlags::empty())
        .context("request conntrack dump")?;
    ensure!(size == message.len(), "short conntrack dump request");
    Ok(())
}

#[cfg(target_os = "linux")]
fn receive<'a>(fd: BorrowedFd<'_>, buf: &'a mut [u8]) -> Result<Option<&'a [u8]>> {
    let mut parts = [io::IoSliceMut::new(buf)];
    let message =
        socket::recvmsg::<NetlinkAddr>(fd.as_raw_fd(), &mut parts, None, MsgFlags::MSG_TRUNC);
    // MSG_TRUNC reports the full datagram length even when larger than the buffer.
    let (size, sender) = match message {
        Ok(message) => (message.bytes, message.address),
        Err(Errno::EAGAIN | Errno::EINTR) => return Ok(None),
        Err(err) => return Err(err).context("receive conntrack message"),
    };
    ensure!(
        (1..=buf.len()).contains(&size),
        "truncated conntrack message"
    );
    ensure!(
        sender.is_some_and(|address| address.pid() == 0),
        "invalid conntrack sender"
    );
    Ok(Some(&buf[..size]))
}

/// Netfilter conntrack socket pair handling `NEW | DESTROY` events and paced table dumps.
#[cfg(target_os = "linux")]
pub struct Collector {
    events: OwnedFd,
    dumps: OwnedFd,
    buf: Vec<u8>,
    seq: u32,
}

#[cfg(target_os = "linux")]
impl Collector {
    /// Open netfilter conntrack event and dump sockets after verifying kernel prerequisites.
    pub fn open() -> Result<Self> {
        verify_conntrack_acct(Path::new(NF_CONNTRACK_ACCT_PATH))?;
        read_count(Path::new(NF_CONNTRACK_COUNT_PATH))?;
        // Subscribe to NFNLGRP_CONNTRACK_NEW (group 1, bit 0) and
        // NFNLGRP_CONNTRACK_DESTROY (group 3, bit 2) before the initial baseline dump.
        Ok(Self {
            events: open_socket(1 | 4)?,
            dumps: open_socket(0)?,
            buf: vec![0; 65536],
            seq: 0,
        })
    }

    fn request_dump(&mut self) -> Result<()> {
        read_count(Path::new(NF_CONNTRACK_COUNT_PATH))?;
        self.seq = self.seq.wrapping_add(1).max(1);
        send_dump_request(&self.dumps, self.seq)
    }

    /// Poll conntrack events and, when `dump` is true, issue and drain a paced table dump.
    pub fn read(
        &mut self,
        dump: bool,
        deadline: Instant,
        active: impl Fn() -> bool,
        mut visit: impl FnMut(Flow),
    ) -> Result<()> {
        if dump {
            self.request_dump()?;
        }
        let mut count = 0usize;
        let mut fds = [
            PollFd::new(self.events.as_fd(), PollFlags::POLLIN),
            PollFd::new(self.dumps.as_fd(), PollFlags::POLLIN),
        ];
        let mut nfd = if dump { 2 } else { 1 };
        let mut drain_deadline = None;
        let mut pace = Pace::default();
        loop {
            ensure!(active(), "traffic collector canceled");
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                ensure!(!dump, "conntrack poll deadline expired");
                return Ok(());
            }
            if drain_deadline.is_some_and(|stop| Instant::now() >= stop) {
                return Ok(());
            }
            let limit = Wait::from_millis(if drain_deadline.is_some() { 1 } else { 250 });
            // Keep draining multicast events during dump pacing pauses.
            let pause = if nfd == 2 {
                pace.pause(count, Instant::now())
            } else {
                None
            };
            let polled = if pause.is_some() { 1 } else { nfd };
            let events_only = polled == 1 && drain_deadline.is_none();
            let batch = if events_only { EVENTS } else { BATCH };
            let mut received = false;
            let ms = wait.min(pause.unwrap_or(limit)).as_millis().max(1);
            let timeout = PollTimeout::try_from(ms)?;
            match nix::poll::poll(&mut fds[..polled], timeout) {
                Ok(0) if drain_deadline.is_some() => return Ok(()),
                Ok(_) => {}
                Err(Errno::EINTR) => continue,
                Err(err) => return Err(err).context("poll conntrack"),
            }
            for (index_fd, fd) in fds[..polled].iter().enumerate() {
                if fd.any() == Some(false) {
                    continue;
                }
                for step in 0..batch {
                    if step > 0 {
                        ensure!(active(), "traffic collector canceled");
                        let now = Instant::now();
                        if now >= deadline || drain_deadline.is_some_and(|stop| now >= stop) {
                            break;
                        }
                    }
                    let Some(bytes) = receive(fd.as_fd(), &mut self.buf)? else {
                        break;
                    };
                    received = true;
                    if decode(
                        bytes,
                        (index_fd == 1).then_some(self.seq),
                        &mut count,
                        &mut visit,
                    )? {
                        // NLMSG_DONE closes only the dump socket; allow pending NEW events
                        // on the event socket to drain briefly before returning.
                        nfd = 1;
                        drain_deadline = Some(Instant::now() + Wait::from_millis(10));
                        break;
                    }
                }
            }
            if events_only && received {
                let left = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(GATHER.min(left));
            }
        }
    }
}

/// Non-Linux stub for `Collector`.
#[cfg(not(target_os = "linux"))]
pub struct Collector;

#[cfg(not(target_os = "linux"))]
impl Collector {
    /// Return an error on non-Linux hosts where netfilter conntrack does not exist.
    pub fn open() -> Result<Self> {
        bail!("netfilter conntrack collection requires Linux")
    }

    /// Return an error on non-Linux hosts where netfilter conntrack does not exist.
    pub fn read(
        &mut self,
        _dump: bool,
        _deadline: Instant,
        _active: impl Fn() -> bool,
        _visit: impl FnMut(Flow),
    ) -> Result<()> {
        bail!("netfilter conntrack collection requires Linux")
    }
}

/// Decode one or more Netlink netfilter conntrack messages, returning true on `NLMSG_DONE`.
pub fn decode(
    mut bytes: &[u8],
    seq: Option<u32>,
    count: &mut usize,
    visit: &mut impl FnMut(Flow),
) -> Result<bool> {
    while !bytes.is_empty() {
        ensure!(bytes.len() >= 16, "truncated netlink header");
        let len = u32::from_ne_bytes(bytes[..4].try_into()?) as usize;
        let ty = u16::from_ne_bytes(bytes[4..6].try_into()?);
        let flags = u16::from_ne_bytes(bytes[6..8].try_into()?);
        let id = u32::from_ne_bytes(bytes[8..12].try_into()?);
        ensure!(
            len >= 16 && len.next_multiple_of(4) <= bytes.len(),
            "invalid netlink length"
        );
        ensure!(seq.is_none_or(|n| id == n), "conntrack sequence mismatch");
        ensure!(flags & 16 == 0, "kernel interrupted conntrack dump");
        let msg = &bytes[16..len];
        match ty {
            1 => {}
            2 | 3 => {
                if ty == 2 || !msg.is_empty() {
                    let code = i32::from_ne_bytes(
                        msg.get(..4)
                            .context("truncated netlink error")?
                            .try_into()?,
                    );
                    if code != 0 {
                        return Err(io::Error::from_raw_os_error(code.saturating_abs()))
                            .context("conntrack kernel response");
                    }
                }
                if ty == 3 && seq.is_some() {
                    return Ok(true);
                }
            }
            4 => bail!("conntrack receive overrun"),
            CT_NEW | CT_DELETE => {
                if seq.is_some() {
                    *count += 1;
                    ensure!(
                        *count <= NF_CONNTRACK_LIMIT,
                        "conntrack dump exceeded {NF_CONNTRACK_LIMIT} entries"
                    );
                }
                let mut flow = parse(msg.get(4..).context("truncated netfilter header")?)?;
                flow.destroyed = ty == CT_DELETE;
                flow.new = seq.is_none() && ty == CT_NEW && flags & 0x600 != 0;
                if seq.is_some() || flow.new || flow.destroyed {
                    visit(flow);
                }
            }
            _ => bail!("unexpected conntrack message {ty}"),
        }
        bytes = &bytes[len.next_multiple_of(4)..];
    }
    Ok(false)
}

// Attribute headers use native byte order while conntrack payloads use network byte order.
#[inline(always)]
fn attrs(mut input: &[u8], mut visit: impl FnMut(u16, &[u8]) -> Result<()>) -> Result<()> {
    while !input.is_empty() {
        ensure!(input.len() >= 4, "truncated conntrack attribute header");
        let n = u16::from_ne_bytes(input[0..2].try_into()?) as usize;
        let ty = u16::from_ne_bytes(input[2..4].try_into()?) & 0x3fff;
        ensure!(
            n >= 4 && n.next_multiple_of(4) <= input.len(),
            "invalid conntrack attribute size"
        );
        visit(ty, &input[4..n])?;
        input = &input[n.next_multiple_of(4)..];
    }
    Ok(())
}

/// Parse a netfilter conntrack attribute payload into a `Flow`.
pub fn parse(bytes: &[u8]) -> Result<Flow> {
    let zero = IpAddr::from([0; 4]);
    let mut flow = Flow::empty(Pair {
        protocol: 0,
        source: zero,
        destination: zero,
        reply_source: zero,
        reply_destination: zero,
    });
    let mut tuples = 0u16;
    attrs(bytes, |field, payload| {
        match field {
            1 | 2 => {
                let reply = field == 2;
                tuples |= field;
                attrs(payload, |kind, val| {
                    match kind {
                        1 => attrs(val, |attr, ip| {
                            let address = match attr {
                                1 | 2 => IpAddr::from(<[u8; 4]>::try_from(ip)?),
                                3 | 4 => IpAddr::from(<[u8; 16]>::try_from(ip)?).to_canonical(),
                                _ => return Ok(()),
                            };
                            match (reply, attr % 2 == 1) {
                                (false, true) => flow.pair.source = address,
                                (false, false) => flow.pair.destination = address,
                                (true, true) => flow.pair.reply_source = address,
                                (true, false) => flow.pair.reply_destination = address,
                            }
                            Ok(())
                        })?,
                        2 => attrs(val, |attr, raw| {
                            match (reply, attr) {
                                (false, 1) => {
                                    flow.pair.protocol =
                                        raw.first().copied().context("missing protocol")?;
                                }
                                (false, 2) => {
                                    flow.source_port = u16::from_be_bytes(raw.try_into()?);
                                }
                                (false, 3) => {
                                    flow.destination_port = u16::from_be_bytes(raw.try_into()?);
                                }
                                (true, 2) => {
                                    flow.reply_source_port = u16::from_be_bytes(raw.try_into()?);
                                }
                                (true, 3) => {
                                    flow.reply_destination_port =
                                        u16::from_be_bytes(raw.try_into()?);
                                }
                                (false, 4 | 7) => {
                                    flow.icmp_id = u16::from_be_bytes(raw.try_into()?);
                                }
                                (false, 5 | 8) => {
                                    flow.icmp_type = *raw.first().context("missing ICMP type")?;
                                }
                                (false, 6 | 9) => {
                                    flow.icmp_code = *raw.first().context("missing ICMP code")?;
                                }
                                _ => {}
                            }
                            Ok(())
                        })?,
                        3 if reply => flow.reply_zone = u16::from_be_bytes(val.try_into()?),
                        3 => flow.source_zone = u16::from_be_bytes(val.try_into()?),
                        _ => {}
                    }
                    Ok(())
                })?;
            }
            3 => flow.status = u32::from_be_bytes(payload.try_into()?),
            4 => attrs(payload, |kind, val| {
                if kind == 1 {
                    attrs(val, |attr, raw| {
                        match attr {
                            1 => flow.tcp_state = *raw.first().context("missing TCP state")?,
                            4 => flow.tcp_original_flags = u16::from_be_bytes(raw.try_into()?),
                            5 => flow.tcp_reply_flags = u16::from_be_bytes(raw.try_into()?),
                            _ => {}
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            })?,
            8 => flow.mark = u32::from_be_bytes(payload.try_into()?),
            9 | 10 => attrs(payload, |kind, raw| {
                match (field, kind) {
                    (9, 1) => flow.original_packets = u64::from_be_bytes(raw.try_into()?),
                    (9, 2) => flow.uploaded = u64::from_be_bytes(raw.try_into()?),
                    (10, 1) => flow.reply_packets = u64::from_be_bytes(raw.try_into()?),
                    (10, 2) => flow.downloaded = u64::from_be_bytes(raw.try_into()?),
                    _ => {}
                }
                Ok(())
            })?,
            12 => flow.id = u32::from_be_bytes(payload.try_into()?),
            18 => flow.zone = u16::from_be_bytes(payload.try_into()?),
            _ => {}
        }
        Ok(())
    })?;
    ensure!(tuples == 3, "missing conntrack tuple");
    Ok(flow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pace_reads_large_table_at_constant_rate() {
        let start = Instant::now();
        let mut now = start;
        let mut pace = Pace::default();
        let mut count = 0;
        while count < 31_000 {
            count += 100;
            while let Some(pause) = pace.pause(count, now) {
                now += pause;
            }
        }
        assert_eq!(now - start, Wait::from_millis(3100));
        assert_eq!(Pace::default().pause(900, start), None);
    }

    #[test]
    fn conntrack_acct_and_count_enforce_bounds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let acct_path = dir.path().join("nf_conntrack_acct");
        fs::write(&acct_path, "0\n")?;
        assert!(verify_conntrack_acct(&acct_path).is_err());
        fs::write(&acct_path, "1\n")?;
        verify_conntrack_acct(&acct_path)?;

        let count_path = dir.path().join("nf_conntrack_count");
        assert!(read_count(&count_path).is_err());
        for bad in ["overflow", "32769"] {
            fs::write(&count_path, bad)?;
            assert!(read_count(&count_path).is_err());
        }
        fs::write(&count_path, "32768\n")?;
        assert_eq!(read_count(&count_path)?, 32_768);
        Ok(())
    }

    #[test]
    fn decode_rejects_truncated_or_interrupted_dumps() -> Result<()> {
        let mut msg = [0u8; 16];
        msg[0] = 16;
        msg[4] = 3;
        msg[8] = 8;
        let mut count = 0;
        let mut visit = |_: Flow| panic!("unexpected flow");
        assert!(decode(&msg, Some(8), &mut count, &mut visit)?);
        assert!(decode(&msg, Some(7), &mut count, &mut visit).is_err());
        msg[6] = 16;
        assert!(decode(&msg, Some(8), &mut count, &mut visit).is_err());
        assert!(decode(&msg[..15], Some(8), &mut count, &mut visit).is_err());
        Ok(())
    }
}
