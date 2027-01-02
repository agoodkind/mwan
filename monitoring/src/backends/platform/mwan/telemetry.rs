//! Gateway daemon telemetry collector backed by `mwan-daemon` gRPC RPCs.

use crate::backends::platform::mwan::Endpoint;
use crate::backends::platform::mwan::MwanRpcClient;
use crate::backends::platform::mwan::map_provider_status;
use crate::core::hooks::BgpPeerSnapshot;
use crate::core::hooks::BgpSnapshot;
use crate::core::hooks::CardMetricsSnapshot;
use crate::core::hooks::DaemonSnapshot;
use crate::core::hooks::ForwardingSnapshot;
use crate::core::hooks::ForwardingState;
use crate::core::hooks::OvsRuleSnapshot;
use crate::core::hooks::OvsSnapshot;
use crate::core::hooks::SystemInfoSnapshot;
use crate::core::hooks::TelemetrySource;
use crate::proto;
use anyhow::Result;
use chrono::Utc;
use std::time::Duration;
use tonic::Request;

/// Telemetry collector polling `mwan-daemon` for forwarding, BGP, OVS, card, and host metrics.
pub struct MwanTelemetry {
    client: MwanRpcClient,
}

impl MwanTelemetry {
    /// Create a new gateway telemetry collector for `endpoint` with per-RPC `timeout`.
    pub fn new(endpoint: Endpoint, timeout: Duration) -> Result<Self> {
        let client = MwanRpcClient::new(endpoint, timeout)?;
        Ok(Self { client })
    }

    /// Return the configured `mwan-daemon` transport endpoint.
    pub fn endpoint(&self) -> &Endpoint {
        self.client.endpoint()
    }
}

impl TelemetrySource for MwanTelemetry {
    fn poll_telemetry(&mut self) -> Result<Option<DaemonSnapshot>> {
        let status = self.client.call_unary("GetStatus", |mut client, timeout| {
            let mut request = Request::new(proto::GetStatusRequest {});
            request.set_timeout(timeout);
            async move { client.get_status(request).await }
        })?;

        let forwarding = match status.forwarding {
            Some(fwd) => map_forwarding(fwd),
            None => self
                .client
                .call_optional("GetForwardingStatus", |mut client, timeout| {
                    let mut request = Request::new(proto::GetForwardingStatusRequest {});
                    request.set_timeout(timeout);
                    async move { client.get_forwarding_status(request).await }
                })?
                .map_or(
                    ForwardingSnapshot {
                        ipv4: ForwardingState::Unknown,
                        ipv6: ForwardingState::Unknown,
                    },
                    map_forwarding,
                ),
        };

        let bgp = match status.bgp {
            Some(bgp) => Some(map_bgp(bgp)),
            None => self
                .client
                .call_optional("GetBGPStatus", |mut client, timeout| {
                    let mut request = Request::new(proto::GetBgpStatusRequest {});
                    request.set_timeout(timeout);
                    async move { client.get_bgp_status(request).await }
                })?
                .map(map_bgp),
        };

        let ovs = self
            .client
            .call_optional("GetOVSRules", |mut client, timeout| {
                let mut request = Request::new(proto::GetOvsRulesRequest {});
                request.set_timeout(timeout);
                async move { client.get_ovs_rules(request).await }
            })?
            .and_then(map_ovs_rules);

        let card_metrics = self
            .client
            .call_optional("GetCardMetrics", |mut client, timeout| {
                let mut request = Request::new(proto::GetCardMetricsRequest {});
                request.set_timeout(timeout);
                async move { client.get_card_metrics(request).await }
            })?
            .and_then(map_card_metrics);

        let system_info = self
            .client
            .call_optional("GetSystemInfo", |mut client, timeout| {
                let mut request = Request::new(proto::GetSystemInfoRequest {});
                request.set_timeout(timeout);
                async move { client.get_system_info(request).await }
            })?
            .map(map_system_info);

        let providers = status
            .providers
            .into_iter()
            .map(map_provider_status)
            .collect();
        let failed_units = status
            .health
            .map(|health| health.failed_units)
            .unwrap_or_default();

        Ok(Some(DaemonSnapshot {
            collected_at: Utc::now(),
            role: status.role,
            dataplane: status.dataplane,
            forwarding,
            providers,
            bgp,
            ovs,
            card_metrics,
            system_info,
            failed_units,
        }))
    }
}

fn map_forwarding_state(raw: i32) -> ForwardingState {
    match proto::ForwardingState::try_from(raw) {
        Ok(proto::ForwardingState::Up) => ForwardingState::Up,
        Ok(proto::ForwardingState::Down) => ForwardingState::Down,
        Ok(proto::ForwardingState::Unknown) | Ok(proto::ForwardingState::Unspecified) | Err(_) => {
            ForwardingState::Unknown
        }
    }
}

fn map_forwarding(response: proto::GetForwardingStatusResponse) -> ForwardingSnapshot {
    ForwardingSnapshot {
        ipv4: map_forwarding_state(response.ipv4),
        ipv6: map_forwarding_state(response.ipv6),
    }
}

fn map_bgp(response: proto::GetBgpStatusResponse) -> BgpSnapshot {
    let peers = response
        .peers
        .into_iter()
        .map(|peer| BgpPeerSnapshot {
            address: peer.address,
            afi: peer.afi,
            session_state: peer.session_state,
            established: peer.established,
            up_since_epoch: peer.up_since_epoch,
        })
        .collect();
    BgpSnapshot {
        announcing: response.announcing,
        all_established: response.all_established,
        announcing_ipv4: response.announcing_ipv4,
        announcing_ipv6: response.announcing_ipv6,
        peers,
    }
}

fn map_ovs_rules(response: proto::GetOvsRulesResponse) -> Option<OvsSnapshot> {
    if !response.configured {
        return None;
    }
    let rules = response
        .rules
        .into_iter()
        .map(|rule| OvsRuleSnapshot {
            name: rule.name,
            definition: rule.definition,
            forwarding: rule.forwarding,
            packets: rule.packets,
            offloaded_packets: rule.offloaded_packets,
        })
        .collect();
    Some(OvsSnapshot {
        configured: response.configured,
        bridge: response.bridge,
        rules,
    })
}

fn map_card_metrics(response: proto::GetCardMetricsResponse) -> Option<CardMetricsSnapshot> {
    if !response.configured {
        return None;
    }
    let summary = response.summary.unwrap_or_default();
    Some(CardMetricsSnapshot {
        configured: response.configured,
        available: response.available,
        bridge: response.bridge,
        interval_millis: response.interval_millis,
        collected_at_epoch: response.collected_at_epoch,
        sample_sequence: response.sample_sequence,
        chip_internal_oob_total: summary.chip_internal_oob_total,
        chip_internal_oob_per_sec: summary.chip_internal_oob_per_sec,
        hairpin_oob_total: summary.hairpin_oob_total,
        dp_flows_total: summary.dp_flows_total,
        dp_flows_offloaded: summary.dp_flows_offloaded,
        dp_flows_software: summary.dp_flows_software,
        sw_packets_per_sec: summary.sw_packets_per_sec,
        chip_share_percent: summary.chip_share_percent,
        stuck_drop_flows: summary.stuck_drop_flows,
        conntrack_total: summary.conntrack_total,
        conntrack_ipv6_destinations: summary.conntrack_ipv6_destinations,
        learned_table6_entries: summary.learned_table6_entries,
        rev_flow_table_per_sec: summary.rev_flow_table_per_sec,
        table0_refreshes_per_min: summary.table0_refreshes_per_min,
        ovs_pid: summary.ovs_pid,
        ovs_restarts: summary.ovs_restarts,
        ovs_uptime_seconds: summary.ovs_uptime_seconds,
        temperature_millicelsius: summary.temperature_millicelsius,
        active_alerts: response.active_alerts,
    })
}

fn map_system_info(response: proto::GetSystemInfoResponse) -> SystemInfoSnapshot {
    SystemInfoSnapshot {
        hostname: response.hostname,
        uptime_seconds: response.uptime_seconds,
        load_average: response.load_average,
        memory_used_bytes: response.memory_used_bytes,
        memory_total_bytes: response.memory_total_bytes,
        disk_used_bytes: response.disk_used_bytes,
        disk_total_bytes: response.disk_total_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::platform::mwan::DEFAULT_RPC_TIMEOUT;
    use crate::backends::platform::mwan::test_support::MockDaemonState;
    use crate::backends::platform::mwan::test_support::MockUnixServer;
    use anyhow::Context;
    use tonic::Status;

    #[test]
    fn poll_telemetry_decodes_bgp_forwarding_ovs_card_metrics_and_system_info() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket_path = dir.path().join("telemetry.sock");

        let mut state = MockDaemonState::new(proto::GetStatusResponse {
            role: "primary".to_owned(),
            dataplane: "bluefield-ovs".to_owned(),
            forwarding: Some(proto::GetForwardingStatusResponse {
                ipv4: proto::ForwardingState::Up as i32,
                ipv6: proto::ForwardingState::Down as i32,
            }),
            providers: vec![proto::ProviderStatus {
                name: "sonic".to_owned(),
                interface_name: "wan0".to_owned(),
                tier: 1,
                weight: 100,
                link_up: true,
                ipv4_healthy: true,
                ipv6_healthy: true,
                ipv4_eligible: true,
                ipv6_eligible: true,
                delegated_prefix: "2600:1700:abcd::/56".to_owned(),
            }],
            bgp: Some(proto::GetBgpStatusResponse {
                announcing: true,
                all_established: true,
                announcing_ipv4: true,
                announcing_ipv6: true,
                peers: vec![
                    proto::BgpPeerStatus {
                        address: "198.51.100.1".to_owned(),
                        afi: "ipv4".to_owned(),
                        session_state: "Established".to_owned(),
                        established: true,
                        up_since_epoch: 1_700_000_000,
                    },
                    proto::BgpPeerStatus {
                        address: "2001:db8::1".to_owned(),
                        afi: "ipv6".to_owned(),
                        session_state: "Established".to_owned(),
                        established: true,
                        up_since_epoch: 1_700_000_010,
                    },
                ],
            }),
            health: Some(proto::GetHealthResponse {
                failed_units: vec!["frr.service".to_owned()],
                ..Default::default()
            }),
        });

        state.ovs_rules = Ok(proto::GetOvsRulesResponse {
            configured: true,
            bridge: "br-wan".to_owned(),
            rules: vec![proto::OvsRule {
                name: "wan-ingress".to_owned(),
                definition: "in_port=1".to_owned(),
                forwarding: "normal".to_owned(),
                packets: Some(12_345),
                offloaded_packets: Some(12_000),
            }],
        });

        state.card_metrics = Ok(proto::GetCardMetricsResponse {
            configured: true,
            available: true,
            bridge: "br-wan".to_owned(),
            interval_millis: 1000,
            collected_at_epoch: 1_700_000_500,
            sample_sequence: 42,
            summary: Some(proto::CardMetricsSummary {
                chip_internal_oob_total: 100,
                chip_internal_oob_per_sec: 5,
                hairpin_oob_total: 2,
                dp_flows_total: 500,
                dp_flows_offloaded: 490,
                dp_flows_software: 10,
                sw_packets_per_sec: 25,
                chip_share_percent: 98,
                stuck_drop_flows: 0,
                conntrack_total: 1200,
                conntrack_ipv6_destinations: 80,
                learned_table6_entries: 64,
                rev_flow_table_per_sec: 3,
                table0_refreshes_per_min: 1,
                ovs_pid: 999,
                ovs_restarts: 1,
                ovs_uptime_seconds: 86_400,
                temperature_millicelsius: Some(54_200),
            }),
            active_alerts: vec!["high_sw_packets".to_owned()],
            snapshot_json: "{}".to_owned(),
        });

        state.system_info = Ok(proto::GetSystemInfoResponse {
            hostname: "gw-primary".to_owned(),
            uptime_seconds: 123_456,
            load_average: "0.25 0.30 0.28".to_owned(),
            memory_used_bytes: 2_000_000_000,
            memory_total_bytes: 16_000_000_000,
            disk_used_bytes: 5_000_000_000,
            disk_total_bytes: 100_000_000_000,
            components: Vec::new(),
        });

        let _server = MockUnixServer::start(&socket_path, state)?;

        let mut collector = MwanTelemetry::new(Endpoint::Unix(socket_path), DEFAULT_RPC_TIMEOUT)?;
        let snapshot = collector
            .poll_telemetry()?
            .context("expected telemetry snapshot")?;

        assert_eq!(snapshot.role, "primary");
        assert_eq!(snapshot.dataplane, "bluefield-ovs");
        assert_eq!(
            snapshot.forwarding,
            ForwardingSnapshot {
                ipv4: ForwardingState::Up,
                ipv6: ForwardingState::Down,
            }
        );
        assert_eq!(snapshot.providers.len(), 1);
        assert_eq!(snapshot.failed_units, vec!["frr.service"]);

        let bgp = snapshot.bgp.context("expected BGP snapshot")?;
        assert!(bgp.announcing);
        assert!(bgp.all_established);
        assert_eq!(bgp.peers.len(), 2);
        assert_eq!(bgp.peers[0].address, "198.51.100.1");
        assert_eq!(bgp.peers[1].afi, "ipv6");

        let ovs = snapshot.ovs.context("expected OVS snapshot")?;
        assert!(ovs.configured);
        assert_eq!(ovs.bridge, "br-wan");
        assert_eq!(ovs.rules.len(), 1);
        assert_eq!(ovs.rules[0].packets, Some(12_345));
        assert_eq!(ovs.rules[0].offloaded_packets, Some(12_000));

        let card = snapshot
            .card_metrics
            .context("expected card metrics snapshot")?;
        assert!(card.configured);
        assert!(card.available);
        assert_eq!(card.sample_sequence, 42);
        assert_eq!(card.dp_flows_offloaded, 490);
        assert_eq!(card.temperature_millicelsius, Some(54_200));
        assert_eq!(card.active_alerts, vec!["high_sw_packets"]);

        let sys = snapshot
            .system_info
            .context("expected system info snapshot")?;
        assert_eq!(sys.hostname, "gw-primary");
        assert_eq!(sys.uptime_seconds, 123_456);
        Ok(())
    }

    #[test]
    fn poll_telemetry_returns_none_when_ovs_and_card_metrics_unconfigured_or_unimplemented()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket_path = dir.path().join("kernel-host.sock");

        let mut state = MockDaemonState::new(proto::GetStatusResponse {
            role: "kernel".to_owned(),
            dataplane: "linux".to_owned(),
            forwarding: Some(proto::GetForwardingStatusResponse {
                ipv4: proto::ForwardingState::Up as i32,
                ipv6: proto::ForwardingState::Up as i32,
            }),
            ..Default::default()
        });
        state.ovs_rules = Ok(proto::GetOvsRulesResponse {
            configured: false,
            ..Default::default()
        });
        state.card_metrics = Ok(proto::GetCardMetricsResponse {
            configured: false,
            ..Default::default()
        });
        state.system_info = Err(Status::unimplemented("system info unavailable"));

        let _server = MockUnixServer::start(&socket_path, state)?;

        let mut collector = MwanTelemetry::new(Endpoint::Unix(socket_path), DEFAULT_RPC_TIMEOUT)?;
        let snapshot = collector
            .poll_telemetry()?
            .context("expected telemetry snapshot")?;

        assert_eq!(snapshot.role, "kernel");
        assert!(snapshot.ovs.is_none());
        assert!(snapshot.card_metrics.is_none());
        assert!(snapshot.system_info.is_none());
        assert!(snapshot.bgp.is_none());
        Ok(())
    }
}
