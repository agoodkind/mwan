//! Linux Netlink route, address, and neighbor discovery.

use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use ipnet::IpNet;
use nix::net::if_::if_indextoname;
use nix::net::if_::if_nametoindex;
#[cfg(target_os = "linux")]
use nix::sys::socket;
#[cfg(target_os = "linux")]
use nix::sys::socket::AddressFamily;
#[cfg(target_os = "linux")]
use nix::sys::socket::MsgFlags;
#[cfg(target_os = "linux")]
use nix::sys::socket::SockFlag;
#[cfg(target_os = "linux")]
use nix::sys::socket::SockProtocol;
#[cfg(target_os = "linux")]
use nix::sys::socket::SockType;
use std::net::IpAddr;

const RT_TABLE_MAIN: u32 = 254;
const AF_INET_RAW: u8 = 2;
const AF_INET6_RAW: u8 = 10;
const RTN_UNICAST: u8 = 1;

const RTM_GETADDR: u16 = 22;
const RTM_GETROUTE: u16 = 26;
const RTM_GETNEIGH: u16 = 30;

const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;

/// A unicast default route discovered from Linux Netlink.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Route {
    pub v6: bool,
    pub table: u32,
    pub metric: u32,
    pub dev: String,
    pub gateway: Option<IpAddr>,
    pub source: Option<IpAddr>,
    pub protocol: u8,
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .context("short netlink integer")?
        .try_into()?;
    Ok(u32::from_ne_bytes(bytes))
}

fn attr(mut data: &[u8], kind: u16) -> Result<Option<&[u8]>> {
    while !data.is_empty() {
        ensure!(data.len() >= 4, "short netlink attribute");
        let size = u16::from_ne_bytes([data[0], data[1]]) as usize;
        ensure!(
            (4..=data.len()).contains(&size),
            "invalid netlink attribute length {size}"
        );
        if u16::from_ne_bytes([data[2], data[3]]) & 0x3fff == kind {
            return Ok(Some(&data[4..size]));
        }
        data = &data[size.next_multiple_of(4).min(data.len())..];
    }
    Ok(None)
}

fn parse_ip(bytes: &[u8]) -> Result<IpAddr> {
    match bytes.len() {
        4 => Ok(IpAddr::from(<[u8; 4]>::try_from(bytes)?)),
        16 => Ok(IpAddr::from(<[u8; 16]>::try_from(bytes)?)),
        len => bail!("invalid IP attribute length {len}"),
    }
}

fn iface_index(dev: &str) -> Result<u32> {
    if_nametoindex(dev)
        .ok()
        .with_context(|| format!("unknown network interface {dev}"))
}

fn iface_name(index: u32) -> Result<String> {
    let name = if_indextoname(index)
        .ok()
        .with_context(|| format!("interface index {index} disappeared"))?;
    name.into_string()
        .map_err(|_| anyhow::anyhow!("non-UTF-8 interface name for index {index}"))
}

#[cfg(target_os = "linux")]
struct DumpSocket {
    socket: std::os::fd::OwnedFd,
    sequence: u32,
    // Reuse a buffer of the maximum datagram size without zeroing it on each dump.
    buffer: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl DumpSocket {
    const BUFFER_BYTES: usize = 65536;

    fn open() -> Result<Self> {
        Ok(Self {
            socket: socket::socket(
                AddressFamily::Netlink,
                SockType::Raw,
                SockFlag::SOCK_CLOEXEC,
                SockProtocol::NetlinkRoute,
            )?,
            sequence: 1,
            buffer: vec![0; Self::BUFFER_BYTES],
        })
    }
}

#[cfg(target_os = "linux")]
thread_local! {
    static DUMP_SOCKET: std::cell::Cell<Option<DumpSocket>> = const { std::cell::Cell::new(None) };
}

#[cfg(target_os = "linux")]
fn dump(kind: u16, mut visit: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    use nix::poll::PollFd;
    use nix::poll::PollFlags;
    use nix::poll::PollTimeout;
    use std::io;
    use std::os::fd::AsFd;
    use std::os::fd::AsRawFd;
    use std::time::Instant;

    // Only a completed multipart reply leaves the socket safe for reuse.
    let mut state = match DUMP_SOCKET.take() {
        Some(state) => state,
        None => DumpSocket::open()?,
    };
    let sequence = state.sequence;
    let mut request = [0u8; 28];
    request[0..4].copy_from_slice(&28u32.to_ne_bytes());
    request[4..6].copy_from_slice(&kind.to_ne_bytes());
    // NLM_F_REQUEST | NLM_F_DUMP (0x0001 | 0x0300)
    request[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
    request[8..12].copy_from_slice(&sequence.to_ne_bytes());
    let kernel = socket::NetlinkAddr::new(0, 0);
    socket::sendto(
        state.socket.as_raw_fd(),
        &request,
        &kernel,
        MsgFlags::empty(),
    )?;
    let start = Instant::now();
    loop {
        let remaining_ms = 1000i32.saturating_sub(start.elapsed().as_millis() as i32);
        let mut fds = [PollFd::new(state.socket.as_fd(), PollFlags::POLLIN)];
        ensure!(
            remaining_ms > 0
                && nix::poll::poll(&mut fds, PollTimeout::try_from(remaining_ms)?)
                    .is_ok_and(|ready| ready > 0),
            "netlink dump timed out or was interrupted"
        );
        // MSG_TRUNC reports the full datagram length even when larger than the buffer.
        let size = socket::recv(
            state.socket.as_raw_fd(),
            &mut state.buffer,
            MsgFlags::MSG_TRUNC,
        )?;
        ensure!(
            (1..=state.buffer.len()).contains(&size),
            "truncated netlink dump ({size} bytes)"
        );
        let mut data = &state.buffer[..size];
        while !data.is_empty() {
            let len = u32_at(data, 0)? as usize;
            ensure!((16..=data.len()).contains(&len), "invalid netlink reply");
            let msg_type = u16::from_ne_bytes([data[4], data[5]]);
            ensure!(
                data[6] & 16 == 0 && u32_at(data, 8)? == sequence,
                "interrupted netlink dump"
            );
            let payload = &data[16..len];
            match msg_type {
                // NLMSG_ERROR (2) or NLMSG_DONE (3)
                2 | 3 => {
                    if payload.len() >= 4 {
                        let code = u32_at(payload, 0)? as i32;
                        if code != 0 {
                            return Err(io::Error::from_raw_os_error(-code).into());
                        }
                    }
                    if msg_type == 3 {
                        state.sequence = sequence.wrapping_add(1).max(1);
                        DUMP_SOCKET.set(Some(state));
                        return Ok(());
                    }
                }
                reply_type if reply_type == kind - 2 => visit(payload)?,
                _ => {}
            }
            data = &data[len.next_multiple_of(4).min(data.len())..];
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn dump(_kind: u16, _visit: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    bail!("netlink dumps require Linux")
}

/// Read all unicast default routes across routing tables from Linux Netlink.
pub fn read_routes(list: &mut Vec<Route>) -> Result<()> {
    list.clear();
    dump(RTM_GETROUTE, |body| {
        if body.len() >= 12
            && matches!(body[0], AF_INET_RAW | AF_INET6_RAW)
            && body[1] == 0
            && body[7] == RTN_UNICAST
        {
            let attrs = &body[12..];
            let table = attr(attrs, RTA_TABLE)?
                .map(|value| u32_at(value, 0))
                .transpose()?
                .unwrap_or(u32::from(body[4]));
            if let Some(oif) = attr(attrs, RTA_OIF)? {
                let dev = iface_name(u32_at(oif, 0)?)?;
                list.push(Route {
                    v6: body[0] == AF_INET6_RAW,
                    table,
                    metric: attr(attrs, RTA_PRIORITY)?
                        .map(|value| u32_at(value, 0))
                        .transpose()?
                        .unwrap_or(0),
                    dev,
                    gateway: attr(attrs, RTA_GATEWAY)?.map(parse_ip).transpose()?,
                    source: attr(attrs, RTA_PREFSRC)?.map(parse_ip).transpose()?,
                    protocol: body[5],
                });
            }
        }
        Ok(())
    })?;
    list.sort_unstable();
    Ok(())
}

/// Return all unicast default routes across routing tables.
pub fn routes() -> Result<Vec<Route>> {
    let mut list = Vec::new();
    read_routes(&mut list)?;
    Ok(list)
}

fn select_wan_gateway(routes: &[Route], iface: &str, v6: bool) -> Option<IpAddr> {
    let main_match = routes
        .iter()
        .filter(|route| {
            route.v6 == v6
                && route.table == RT_TABLE_MAIN
                && route.dev == iface
                && route.gateway.is_some()
        })
        .min_by_key(|route| route.metric)
        .and_then(|route| route.gateway);
    if main_match.is_some() {
        return main_match;
    }
    routes
        .iter()
        .filter(|route| route.v6 == v6 && route.dev == iface && route.gateway.is_some())
        .min_by_key(|route| (route.metric, route.table))
        .and_then(|route| route.gateway)
}

fn select_default_wan_iface(routes: &[Route], v6: bool) -> Option<String> {
    routes
        .iter()
        .filter(|route| route.v6 == v6 && route.table == RT_TABLE_MAIN)
        .min_by_key(|route| route.metric)
        .map(|route| route.dev.clone())
}

/// Return the next-hop gateway address for `iface` and address family `v6`.
///
/// Prefers the lowest-metric default route in the main routing table and falls back to
/// policy routing tables so multi-WAN per-provider tables work without platform branches.
pub fn wan_gateway(iface: &str, v6: bool) -> Result<Option<IpAddr>> {
    let all_routes = routes()?;
    Ok(select_wan_gateway(&all_routes, iface, v6))
}

/// Return the interface name of the lowest-metric default route in the main routing table.
pub fn default_wan_iface(v6: bool) -> Result<Option<String>> {
    let all_routes = routes()?;
    Ok(select_default_wan_iface(&all_routes, v6))
}

/// Return all IPv4 and IPv6 interface addresses configured on `iface`.
pub fn iface_addrs(iface: &str) -> Result<Vec<IpNet>> {
    let target_index = iface_index(iface)?;
    let mut list = Vec::new();
    dump(RTM_GETADDR, |body| {
        if body.len() >= 8
            && u32_at(body, 4)? == target_index
            && matches!(body[0], AF_INET_RAW | AF_INET6_RAW)
            && let Some(raw) = attr(&body[8..], IFA_LOCAL)?.or(attr(&body[8..], IFA_ADDRESS)?)
        {
            let addr = parse_ip(raw)?;
            let net = IpNet::new(addr, body[1])?;
            list.push(net);
        }
        Ok(())
    })?;
    Ok(list)
}

/// Return active `(ip, mac)` neighbor bindings learned on `iface`.
pub fn iface_neighbors(iface: &str) -> Result<Vec<(IpAddr, String)>> {
    let target_index = iface_index(iface)?;
    let mut list = Vec::new();
    dump(RTM_GETNEIGH, |body| {
        // Ignore NUD_INCOMPLETE (0x01) and NUD_FAILED (0x20) entries.
        if body.len() >= 12
            && u32_at(body, 4)? == target_index
            && matches!(body[0], AF_INET_RAW | AF_INET6_RAW)
            && body[8] & 0x21 == 0
            && let (Some(dst), Some([a, b, c, d, e, f])) =
                (attr(&body[12..], NDA_DST)?, attr(&body[12..], NDA_LLADDR)?)
        {
            list.push((
                parse_ip(dst)?,
                format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}"),
            ));
        }
        Ok(())
    })?;
    Ok(list)
}

/// Choose a source IP on `iface` suitable for sending probes to `target`.
pub fn iface_source_addr(iface: &str, target: IpAddr) -> Result<Option<IpAddr>> {
    let addrs = iface_addrs(iface)?;
    Ok(select_source_addr(&addrs, target))
}

fn select_source_addr(addrs: &[IpNet], target: IpAddr) -> Option<IpAddr> {
    match target {
        IpAddr::V4(_) => addrs
            .iter()
            .map(IpNet::addr)
            .find(|addr| matches!(addr, IpAddr::V4(v4) if !v4.is_loopback())),
        IpAddr::V6(dst_v6) => {
            let dst_link_local = dst_v6.is_unicast_link_local();
            addrs.iter().map(IpNet::addr).find(|addr| match addr {
                IpAddr::V6(src_v6) => {
                    !src_v6.is_loopback() && src_v6.is_unicast_link_local() == dst_link_local
                }
                IpAddr::V4(_) => false,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;

    #[test]
    fn reply_attributes() -> Result<()> {
        let bytes = [5, 0, 1, 0, 7, 0, 0, 0, 8, 0, 5, 0, 10, 230, 0, 1];
        assert_eq!(
            parse_ip(attr(&bytes, RTA_GATEWAY)?.unwrap())?.to_string(),
            "10.230.0.1"
        );
        assert!(attr(&bytes[..14], RTA_GATEWAY).is_err());
        assert!(attr(&[0; 4], IFA_LOCAL).is_err());
        Ok(())
    }

    #[test]
    fn route_selection_prefers_main_table_and_lowest_metric() {
        let gw_main_hi = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let gw_main_lo = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let gw_policy = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let routes = vec![
            Route {
                v6: false,
                table: RT_TABLE_MAIN,
                metric: 200,
                dev: "wan0".to_owned(),
                gateway: Some(gw_main_hi),
                source: None,
                protocol: 2,
            },
            Route {
                v6: false,
                table: RT_TABLE_MAIN,
                metric: 100,
                dev: "wan0".to_owned(),
                gateway: Some(gw_main_lo),
                source: None,
                protocol: 2,
            },
            Route {
                v6: false,
                table: 101,
                metric: 50,
                dev: "wan1".to_owned(),
                gateway: Some(gw_policy),
                source: None,
                protocol: 2,
            },
        ];

        assert_eq!(select_wan_gateway(&routes, "wan0", false), Some(gw_main_lo));
        assert_eq!(select_wan_gateway(&routes, "wan1", false), Some(gw_policy));
        assert_eq!(select_wan_gateway(&routes, "wan2", false), None);
        assert_eq!(
            select_default_wan_iface(&routes, false).as_deref(),
            Some("wan0")
        );
        assert_eq!(select_default_wan_iface(&routes, true), None);
    }

    #[test]
    fn source_addr_matches_family_and_ipv6_scope() -> Result<()> {
        let addrs = vec![
            IpNet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 24)?,
            IpNet::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 64)?,
            IpNet::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10)),
                64,
            )?,
        ];
        assert_eq!(
            select_source_addr(&addrs, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))
        );
        assert_eq!(
            select_source_addr(
                &addrs,
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111))
            ),
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10)))
        );
        assert_eq!(
            select_source_addr(
                &addrs,
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2))
            ),
            Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)))
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_loopback() -> Result<()> {
        let addrs = iface_addrs("lo")?;
        assert!(addrs.iter().any(|net| net.addr().is_loopback()));
        let error = dump(RTM_GETADDR, |_| bail!("stop before multipart completion")).unwrap_err();
        assert_eq!(error.to_string(), "stop before multipart completion");
        assert!(DUMP_SOCKET.take().is_none());
        assert!(
            iface_addrs("lo")?
                .iter()
                .any(|net| net.addr().is_loopback())
        );
        routes()?;
        iface_neighbors("lo")?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn netlink_identity_reads_live_loopback_tables() -> Result<()> {
        use crate::backends::platform::debian::NetlinkIdentitySource;
        use crate::core::hooks::ClientIdentitySource;
        use chrono::Utc;

        let source = NetlinkIdentitySource::new(vec!["lo".to_owned()]);
        let snapshot = source.read(Utc::now())?;
        assert!(snapshot.router.iter().any(IpAddr::is_loopback));
        Ok(())
    }
}
