//! Linux datagram ICMPv4/ICMPv6 echo sockets with kernel `SO_TIMESTAMPNS` receive times.

use crate::core::loss::probe::Outcome;
use pnet_packet::Packet;
use pnet_packet::icmp;
use pnet_packet::icmpv6;
use socket2::Domain;
use socket2::Protocol;
use socket2::Socket;
use socket2::Type;
use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::time::Duration;
use std::time::SystemTime;

/// Byte length of the ICMP echo payload containing the 64-bit monotonic probe counter.
pub const PAYLOAD_LEN: usize = 56;

/// Total byte length of an ICMPv4 or ICMPv6 echo packet (8-byte header + 56-byte payload).
pub const PACKET_LEN: usize = 64;

/// A connected nonblocking Linux datagram ping socket.
pub struct Echo {
    pub(super) socket: UdpSocket,
    identifier: u16,
    v6: bool,
}

/// Decoded ICMP echo reply and its kernel receive timestamp metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    pub number: u64,
    pub arrival: Option<SystemTime>,
    pub cmsg_truncated: bool,
}

/// Encode a 64-bit probe sequence counter into the first 8 bytes of the 56-byte echo payload.
pub fn encode_payload(number: u64) -> [u8; PAYLOAD_LEN] {
    let mut bytes = [0u8; PAYLOAD_LEN];
    // The 16-bit ICMP sequence field wraps every 65,536 requests on a persistent socket.
    bytes[..8].copy_from_slice(&number.to_be_bytes());
    bytes
}

/// Decode the 64-bit probe sequence counter from a 56-byte echo payload.
pub fn decode_payload(data: &[u8]) -> Option<u64> {
    if data.len() != PAYLOAD_LEN {
        return None;
    }
    let prefix: [u8; 8] = data.get(..8)?.try_into().ok()?;
    Some(u64::from_be_bytes(prefix))
}

/// Build an ICMPv4 or ICMPv6 echo request packet for `number`.
pub fn build_request(v6: bool, number: u64) -> io::Result<[u8; PACKET_LEN]> {
    let mut buf = [0u8; PACKET_LEN];
    let payload = encode_payload(number);
    if v6 {
        let mut packet = icmpv6::echo_request::MutableEchoRequestPacket::new(&mut buf)
            .ok_or(io::ErrorKind::InvalidInput)?;
        packet.set_icmpv6_type(icmpv6::Icmpv6Types::EchoRequest);
        packet.set_sequence_number(number as u16);
        packet.set_payload(&payload);
    } else {
        let mut packet = icmp::echo_request::MutableEchoRequestPacket::new(&mut buf)
            .ok_or(io::ErrorKind::InvalidInput)?;
        packet.set_icmp_type(icmp::IcmpTypes::EchoRequest);
        packet.set_sequence_number(number as u16);
        packet.set_payload(&payload);
    }
    Ok(buf)
}

/// Validate an ICMPv4 or ICMPv6 echo reply and extract its 64-bit sequence counter.
pub fn parse_reply(bytes: &[u8], v6: bool, identifier: u16) -> Option<u64> {
    let decode = |id: u16, seq: u16, data: &[u8]| {
        let number = decode_payload(data)?;
        (id == identifier && seq == number as u16).then_some(number)
    };
    if v6 {
        let packet = icmpv6::echo_reply::EchoReplyPacket::new(bytes)?;
        if packet.get_icmpv6_type() != icmpv6::Icmpv6Types::EchoReply
            || packet.get_icmpv6_code().0 != 0
        {
            return None;
        }
        decode(
            packet.get_identifier(),
            packet.get_sequence_number(),
            packet.payload(),
        )
    } else {
        let packet = icmp::echo_reply::EchoReplyPacket::new(bytes)?;
        if packet.get_icmp_type() != icmp::IcmpTypes::EchoReply || packet.get_icmp_code().0 != 0 {
            return None;
        }
        decode(
            packet.get_identifier(),
            packet.get_sequence_number(),
            packet.payload(),
        )
    }
}

/// Classify an echo reply from its kernel `SO_TIMESTAMPNS` receive timestamp and monotonic elapsed time.
pub fn classify_reply(
    sent_wall: SystemTime,
    elapsed: Duration,
    arrival: Option<SystemTime>,
    cmsg_truncated: bool,
    timeout: Duration,
) -> Outcome {
    if cmsg_truncated {
        return Outcome::Unmeasured;
    }
    let Some(rtt) = arrival.and_then(|timestamp| timestamp.duration_since(sent_wall).ok()) else {
        return Outcome::Unmeasured;
    };
    if rtt > elapsed {
        return Outcome::Unmeasured;
    }
    if rtt > timeout {
        return Outcome::Lost;
    }
    Outcome::Reply { rtt }
}

fn can_answer(target: IpAddr, source: IpAddr) -> bool {
    let is_link_local = |ip: IpAddr| matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
    !is_link_local(source) || is_link_local(target)
}

/// Build a `SocketAddr` with port 0 and the IPv6 `scope_id` for `device` when applicable.
pub fn scoped_addr(ip: IpAddr, device: Option<&str>) -> io::Result<SocketAddr> {
    let mut addr = SocketAddr::new(ip, 0);
    if let SocketAddr::V6(ref mut v6) = addr
        && v6.ip().is_unicast_link_local()
        && let Some(dev) = device.filter(|name| !name.is_empty())
    {
        let scope = nix::net::if_::if_nametoindex(dev)
            .map_err(|err| io::Error::new(io::ErrorKind::NotFound, err))?;
        v6.set_scope_id(scope);
    }
    Ok(addr)
}

impl Echo {
    /// Open a connected nonblocking ICMPv4 or ICMPv6 datagram socket.
    ///
    /// When `device` is provided on Linux, binds the socket to that interface with
    /// `SO_BINDTODEVICE`. When `source` is provided, binds the local source address before
    /// connecting to `addr`.
    pub fn open(
        addr: SocketAddr,
        device: Option<&str>,
        source: Option<IpAddr>,
    ) -> io::Result<Self> {
        let v6 = addr.is_ipv6();
        let protocol = if v6 {
            Protocol::ICMPV6
        } else {
            Protocol::ICMPV4
        };
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(protocol))?;
        socket.set_nonblocking(true)?;
        #[cfg(target_os = "linux")]
        if let Some(dev) = device.filter(|name| !name.is_empty()) {
            socket.bind_device(Some(dev.as_bytes()))?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = device;
        if let Some(src_ip) = source {
            let src_addr = scoped_addr(src_ip, device)?;
            socket.bind(&src_addr.into())?;
        }
        socket.connect(&addr.into())?;
        let socket: UdpSocket = socket.into();
        #[cfg(target_os = "linux")]
        nix::sys::socket::setsockopt(
            &socket,
            nix::sys::socket::sockopt::ReceiveTimestampns,
            &true,
        )?;
        let local = socket.local_addr()?;
        // connect selects the source once. Replies cannot return to a link-local source
        // from a global network while IPv6 addresses are still initializing.
        if !can_answer(addr.ip(), local.ip()) {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let identifier = local.port();
        Ok(Self {
            socket,
            identifier,
            v6,
        })
    }

    /// Return the bound local address assigned by the kernel.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Send one ICMP echo request with the 64-bit sequence `number`.
    pub fn send(&self, number: u64) -> io::Result<()> {
        let packet = build_request(self.v6, number)?;
        if self.socket.send(&packet)? != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    /// Read one ICMP echo reply without blocking, returning its kernel receive timestamp.
    pub fn recv(&self) -> io::Result<Option<Reply>> {
        let mut bytes = [0u8; 128];
        let (size, arrival, cmsg_truncated) = receive(&self.socket, &mut bytes)?;
        Ok(
            parse_reply(&bytes[..size], self.v6, self.identifier).map(|number| Reply {
                number,
                arrival,
                cmsg_truncated,
            }),
        )
    }
}

#[cfg(target_os = "linux")]
fn receive(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, Option<SystemTime>, bool)> {
    use nix::sys::socket::ControlMessageOwned;
    use nix::sys::socket::MsgFlags;
    use nix::sys::socket::cmsg_space;
    use nix::sys::socket::recvmsg;
    use std::io::IoSliceMut;
    use std::os::fd::AsRawFd;

    // A userspace timestamp includes time the monitor spent waiting for CPU.
    let mut ancillary = [0u8; cmsg_space::<libc::timespec>()];
    let mut slices = [IoSliceMut::new(buf)];
    let message = recvmsg::<()>(
        socket.as_raw_fd(),
        &mut slices,
        Some(&mut ancillary),
        MsgFlags::MSG_DONTWAIT,
    )?;
    if message.flags.contains(MsgFlags::MSG_CTRUNC) {
        return Ok((message.bytes, None, true));
    }
    for control in message.cmsgs()? {
        if let ControlMessageOwned::ScmTimestampns(stamp) = control
            && let (Ok(secs), Ok(nanos)) = (
                u64::try_from(stamp.tv_sec()),
                u32::try_from(stamp.tv_nsec()),
            )
        {
            let since_epoch = Duration::new(secs, nanos);
            return Ok((
                message.bytes,
                SystemTime::UNIX_EPOCH.checked_add(since_epoch),
                false,
            ));
        }
    }
    Ok((message.bytes, None, false))
}

#[cfg(not(target_os = "linux"))]
fn receive(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, Option<SystemTime>, bool)> {
    Ok((socket.recv(buf)?, Some(SystemTime::now()), false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_counter_roundtrip() {
        for value in [0u64, 1, 65_535, 65_536, 0x0123_4567_89ab_cdef, u64::MAX] {
            let encoded = encode_payload(value);
            assert_eq!(encoded.len(), PAYLOAD_LEN);
            assert_eq!(decode_payload(&encoded), Some(value));
            assert!(encoded[8..].iter().all(|&byte| byte == 0));
        }
        assert_eq!(decode_payload(&[0u8; 8]), None);
        assert_eq!(decode_payload(&[0u8; 55]), None);
        assert_eq!(decode_payload(&[0u8; 57]), None);
    }

    #[test]
    fn validate_reply_identity_and_sequence_wrap() {
        for v6 in [false, true] {
            let identifier = 128u16;
            let mut data = build_request(v6, 65_538).unwrap();
            assert_eq!(parse_reply(&data, v6, identifier), None);
            data[0] = if v6 {
                icmpv6::Icmpv6Types::EchoReply.0
            } else {
                icmp::IcmpTypes::EchoReply.0
            };
            data[4..6].copy_from_slice(&identifier.to_be_bytes());
            assert_eq!(parse_reply(&data, v6, identifier), Some(65_538));
            assert_eq!(parse_reply(&data, !v6, identifier), None);
            assert_eq!(parse_reply(&data, v6, identifier + 1), None);
            assert_eq!(parse_reply(&data[..16], v6, identifier), None);
            // Corrupting the 16-bit sequence byte must reject the reply.
            data[7] = 3;
            assert_eq!(parse_reply(&data, v6, identifier), None);
        }
    }

    #[test]
    fn link_local_source_guard() -> anyhow::Result<()> {
        for (target, source, expected) in [
            ("2620:fe::fe", "fe80::1", false),
            ("2620:fe::fe", "2001:db8::1", true),
            ("fe80::2", "fe80::1", true),
            ("9.9.9.9", "192.0.2.1", true),
        ] {
            assert_eq!(can_answer(target.parse()?, source.parse()?), expected);
        }
        Ok(())
    }

    #[test]
    fn classify_reply_timestamp_validation() {
        let sent_wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let timeout = Duration::from_millis(800);
        let elapsed = Duration::from_millis(50);

        // Valid kernel timestamp within elapsed and timeout.
        assert_eq!(
            classify_reply(
                sent_wall,
                elapsed,
                Some(sent_wall + Duration::from_millis(12)),
                false,
                timeout,
            ),
            Outcome::Reply {
                rtt: Duration::from_millis(12),
            }
        );

        // MSG_CTRUNC invalidates timing evidence.
        assert_eq!(
            classify_reply(
                sent_wall,
                elapsed,
                Some(sent_wall + Duration::from_millis(12)),
                true,
                timeout,
            ),
            Outcome::Unmeasured
        );

        // Missing kernel timestamp produces Unmeasured.
        assert_eq!(
            classify_reply(sent_wall, elapsed, None, false, timeout),
            Outcome::Unmeasured
        );

        // Backward wall-clock jump (arrival < sent_wall) produces Unmeasured.
        assert_eq!(
            classify_reply(
                sent_wall,
                elapsed,
                Some(sent_wall - Duration::from_millis(1)),
                false,
                timeout,
            ),
            Outcome::Unmeasured
        );

        // Forward wall-clock jump (rtt > monotonic elapsed) produces Unmeasured.
        assert_eq!(
            classify_reply(
                sent_wall,
                elapsed,
                Some(sent_wall + Duration::from_millis(60)),
                false,
                timeout,
            ),
            Outcome::Unmeasured
        );

        // Valid reply that arrived after timeout is classified as Lost.
        assert_eq!(
            classify_reply(
                sent_wall,
                Duration::from_secs(2),
                Some(sent_wall + Duration::from_millis(801)),
                false,
                timeout,
            ),
            Outcome::Lost
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires privileged Linux network namespace (run via make test-netns)"]
    fn netns_echo_v4_v6_replies_and_blackhole_loss() -> anyhow::Result<()> {
        use crate::backends::probe::ping;
        use std::net::Ipv4Addr;
        use std::net::Ipv6Addr;
        use std::process::Command;

        struct NetnsGuard {
            ns: String,
            host_if: String,
        }

        impl Drop for NetnsGuard {
            fn drop(&mut self) {
                let _ = Command::new("ip")
                    .args(["link", "del", &self.host_if])
                    .status();
                let _ = Command::new("ip").args(["netns", "del", &self.ns]).status();
            }
        }

        fn run_cmd(program: &str, args: &[&str]) -> anyhow::Result<()> {
            let status = Command::new(program).args(args).status()?;
            anyhow::ensure!(
                status.success(),
                "{program} {} exited with {status}",
                args.join(" ")
            );
            Ok(())
        }

        let pid = std::process::id();
        let ns = format!("mwan-echo-{pid}");
        let host_if = format!("ve-h{pid}");
        let peer_if = format!("ve-p{pid}");
        let _guard = NetnsGuard {
            ns: ns.clone(),
            host_if: host_if.clone(),
        };

        // Ensure ICMP datagram sockets are permitted in the test container.
        let _ = std::fs::write("/proc/sys/net/ipv4/ping_group_range", "0 2147483647\n");

        run_cmd("ip", &["netns", "add", &ns])?;
        run_cmd(
            "ip",
            &[
                "link", "add", &host_if, "type", "veth", "peer", "name", &peer_if,
            ],
        )?;
        run_cmd("ip", &["link", "set", &peer_if, "netns", &ns])?;

        run_cmd("ip", &["addr", "add", "198.51.100.1/30", "dev", &host_if])?;
        run_cmd(
            "ip",
            &[
                "-6",
                "addr",
                "add",
                "fd00:db8:cafe::1/64",
                "dev",
                &host_if,
                "nodad",
            ],
        )?;
        run_cmd("ip", &["link", "set", &host_if, "up"])?;

        run_cmd(
            "ip",
            &[
                "netns",
                "exec",
                &ns,
                "ip",
                "addr",
                "add",
                "198.51.100.2/30",
                "dev",
                &peer_if,
            ],
        )?;
        run_cmd(
            "ip",
            &[
                "netns",
                "exec",
                &ns,
                "ip",
                "-6",
                "addr",
                "add",
                "fd00:db8:cafe::2/64",
                "dev",
                &peer_if,
                "nodad",
            ],
        )?;
        run_cmd(
            "ip",
            &["netns", "exec", &ns, "ip", "link", "set", &peer_if, "up"],
        )?;

        let src_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let dst_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let src_v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0db8, 0xcafe, 0, 0, 0, 0, 1));
        let dst_v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0db8, 0xcafe, 0, 0, 0, 0, 2));

        // Verify Netlink discovers both addresses on the test veth interface.
        let discovered = crate::backends::net::iface_addrs(&host_if)?;
        assert!(discovered.iter().any(|net| net.addr() == src_v4));
        assert!(discovered.iter().any(|net| net.addr() == src_v6));

        let timeout = Duration::from_millis(500);
        let reply_v4 = ping(dst_v4, Some(&host_if), Some(src_v4), timeout)?;
        assert!(
            matches!(reply_v4, Outcome::Reply { rtt } if rtt <= timeout),
            "expected IPv4 reply, got {reply_v4:?}"
        );

        let reply_v6 = ping(dst_v6, Some(&host_if), Some(src_v6), timeout)?;
        assert!(
            matches!(reply_v6, Outcome::Reply { rtt } if rtt <= timeout),
            "expected IPv6 reply, got {reply_v6:?}"
        );

        // Simulate a path outage by taking the peer interface down.
        run_cmd(
            "ip",
            &["netns", "exec", &ns, "ip", "link", "set", &peer_if, "down"],
        )?;

        let drop_timeout = Duration::from_millis(200);
        let lost_v4 = ping(dst_v4, Some(&host_if), Some(src_v4), drop_timeout)?;
        assert_eq!(lost_v4, Outcome::Lost, "expected IPv4 loss when peer down");

        let lost_v6 = ping(dst_v6, Some(&host_if), Some(src_v6), drop_timeout)?;
        assert_eq!(lost_v6, Outcome::Lost, "expected IPv6 loss when peer down");

        Ok(())
    }
}
