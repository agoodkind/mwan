//! Platform-agnostic multi-WAN conntrack traffic accounting and counter corroboration.

pub mod accounting;
pub mod collector;
pub mod coverage;
pub mod history;
pub mod netfilter;
pub mod reports;
pub mod restart;

use crate::platform::ClientIdentitySnapshot;
use crate::platform::ProviderInfo;
use anyhow::Context;
use anyhow::Result;
use chrono::DateTime;
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;

/// Timestamp type used across traffic accounting and coverage spans.
pub type Time = DateTime<Utc>;

/// Attribution source identifier recorded on corroborated traffic buckets.
pub const ATTRIBUTION_SOURCE: &str = "conntrack-interval-v2";

/// Original and reply IP tuples for a single tracked connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct Pair {
    pub protocol: u8,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub reply_source: IpAddr,
    pub reply_destination: IpAddr,
}

/// Attributed per-flow byte delta for a single client and remote destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlowDelta {
    pub client_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub protocol: u8,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Return true when `ip` belongs to any local prefix in `identity`.
pub fn is_local(identity: &ClientIdentitySnapshot, ip: IpAddr) -> bool {
    identity.prefixes.iter().any(|net| net.contains(&ip))
}

fn is_routable_unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && match ip {
            IpAddr::V4(addr) => !addr.is_link_local() && !addr.is_broadcast(),
            IpAddr::V6(addr) => !addr.is_unicast_link_local(),
        }
}

/// Identify `(client_ip, remote_ip, reverse)` for a connection pair relative to `identity`.
///
/// When `reverse` is `false`, the client initiated the connection so original bytes are
/// client uploads (`tx_bytes`) and reply bytes are client downloads (`rx_bytes`).
/// When `reverse` is `true`, the remote host initiated the connection so original bytes are
/// client downloads (`rx_bytes`) and reply bytes are client uploads (`tx_bytes`).
pub fn client_direction(
    identity: &ClientIdentitySnapshot,
    pair: &Pair,
) -> Option<(IpAddr, IpAddr, bool)> {
    [
        (pair.source, pair.destination, false),
        (pair.reply_source, pair.reply_destination, true),
    ]
    .into_iter()
    .find(|&(client, remote, _)| {
        is_routable_unicast(client)
            && is_routable_unicast(remote)
            && is_local(identity, client)
            && !identity.router.contains(&client)
            && !is_local(identity, remote)
    })
}

/// Parse cumulative `(rx_bytes, tx_bytes)` counters for named interfaces from `/proc/net/dev` text.
pub fn parse_proc_net_dev(
    content: &str,
    interfaces: &[&str],
) -> Result<HashMap<String, (u64, u64)>> {
    let mut result = HashMap::with_capacity(interfaces.len());
    for line in content.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = name.trim();
        if !interfaces.contains(&iface) {
            continue;
        }
        let mut columns = rest.split_ascii_whitespace();
        let rx_bytes: u64 = columns
            .next()
            .with_context(|| format!("missing RX byte counter for {iface}"))?
            .parse()
            .with_context(|| format!("invalid RX byte counter for {iface}"))?;
        let tx_bytes: u64 = columns
            .nth(7)
            .with_context(|| format!("missing TX byte counter for {iface}"))?
            .parse()
            .with_context(|| format!("invalid TX byte counter for {iface}"))?;
        result.insert(iface.to_owned(), (rx_bytes, tx_bytes));
    }
    Ok(result)
}

/// Read cumulative `/proc/net/dev` byte counters for all active WAN providers.
pub fn read_wan_uplinks(
    providers: &[ProviderInfo],
) -> Result<HashMap<String, accounting::WanUplink>> {
    let content = fs::read_to_string("/proc/net/dev").context("read /proc/net/dev")?;
    let iface_refs: Vec<&str> = providers
        .iter()
        .map(|provider| provider.interface_name.as_str())
        .collect();
    let counters = parse_proc_net_dev(&content, &iface_refs)?;
    let mut uplinks = HashMap::with_capacity(providers.len());
    for provider in providers {
        if let Some(&(rx_bytes, tx_bytes)) = counters.get(&provider.interface_name) {
            uplinks.insert(
                provider.name.clone(),
                accounting::WanUplink {
                    iface: provider.interface_name.clone(),
                    rx_bytes,
                    tx_bytes,
                },
            );
        }
    }
    Ok(uplinks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_net_dev_extracts_selected_interfaces() -> Result<()> {
        let sample = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   12345     100    0    0    0     0          0         0    12345     100    0    0    0     0       0          0
  eth0: 1000000     500    0    0    0     0          0         0   250000     300    0    0    0     0       0          0
  eth2: 5000000    2000    0    0    0     0          0         0   750000     900    0    0    0     0       0          0
";
        let parsed = parse_proc_net_dev(sample, &["eth0", "eth2"])?;
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.get("eth0"), Some(&(1_000_000, 250_000)));
        assert_eq!(parsed.get("eth2"), Some(&(5_000_000, 750_000)));
        assert!(!parsed.contains_key("lo"));
        Ok(())
    }
}
