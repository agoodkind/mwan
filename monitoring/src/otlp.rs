//! Lightweight OTLP/HTTP JSON metrics exporter for ClickStack / OpenTelemetry Collectors.

use crate::config::MetricsConfig;
use crate::loss::DnsSample;
use crate::loss::HostSample;
use crate::loss::RrdSystemSample;
use crate::loss::WanSample;
use anyhow::Result;
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;

/// One per-target ICMP probe summary exported over OTLP.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpProbeMetric {
    pub wan: String,
    pub target: String,
    pub ip_family: String,
    pub internal: bool,
    pub loss_ratio: Option<f64>,
    pub rtt_avg_ms: Option<f64>,
    pub rtt_min_ms: Option<f64>,
    pub rtt_max_ms: Option<f64>,
    pub sent: u32,
    pub lost: u32,
    pub not_sent: u32,
    pub failed: u32,
}

/// One verified per-device traffic byte total exported over OTLP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpDeviceTrafficMetric {
    pub wan: String,
    pub device_mac: String,
    pub hostname: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// One completed minute's monitoring metrics ready for OTLP/HTTP JSON export.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OtlpMinuteBatch {
    pub timestamp_secs: i64,
    pub hostname: String,
    pub probes: Vec<OtlpProbeMetric>,
    pub wans: BTreeMap<String, WanSample>,
    pub host: Option<HostSample>,
    pub system: Option<RrdSystemSample>,
    pub dns: Option<DnsSample>,
    pub dns_attempts: u32,
    pub dns_failures: u32,
    pub conntrack_count: Option<u64>,
    pub softnet_drops: Option<u64>,
    pub device_traffic: Vec<OtlpDeviceTrafficMetric>,
}

fn kv_str(key: &str, value: &str) -> serde_json::Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

fn kv_bool(key: &str, value: bool) -> serde_json::Value {
    json!({ "key": key, "value": { "boolValue": value } })
}

fn gauge_f64(
    name: &str,
    unit: &str,
    time_unix_nano: String,
    value: f64,
    attributes: Vec<serde_json::Value>,
) -> serde_json::Value {
    json!({
        "name": name,
        "unit": unit,
        "gauge": {
            "dataPoints": [{
                "timeUnixNano": time_unix_nano,
                "asDouble": value,
                "attributes": attributes,
            }]
        }
    })
}

fn gauge_i64(
    name: &str,
    unit: &str,
    time_unix_nano: String,
    value: i64,
    attributes: Vec<serde_json::Value>,
) -> serde_json::Value {
    json!({
        "name": name,
        "unit": unit,
        "gauge": {
            "dataPoints": [{
                "timeUnixNano": time_unix_nano,
                "asInt": value.to_string(),
                "attributes": attributes,
            }]
        }
    })
}

/// Serialize `batch` into an OTLP/HTTP JSON `ExportMetricsServiceRequest` document.
pub fn build_payload(cfg: &MetricsConfig, batch: &OtlpMinuteBatch) -> serde_json::Value {
    let service_name = cfg
        .service_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mwan-monitoring");
    let time_ns = (batch.timestamp_secs.max(0) as u128 * 1_000_000_000).to_string();
    let mut metrics = Vec::new();

    for probe in &batch.probes {
        let attrs = vec![
            kv_str("wan", &probe.wan),
            kv_str("target", &probe.target),
            kv_str("ip_family", &probe.ip_family),
            kv_bool("internal", probe.internal),
        ];
        if let Some(loss) = probe.loss_ratio {
            metrics.push(gauge_f64(
                "mwan.probe.loss_ratio",
                "1",
                time_ns.clone(),
                loss,
                attrs.clone(),
            ));
        }
        if let Some(avg) = probe.rtt_avg_ms {
            metrics.push(gauge_f64(
                "mwan.probe.rtt_avg_ms",
                "ms",
                time_ns.clone(),
                avg,
                attrs.clone(),
            ));
        }
        if let Some(min) = probe.rtt_min_ms {
            metrics.push(gauge_f64(
                "mwan.probe.rtt_min_ms",
                "ms",
                time_ns.clone(),
                min,
                attrs.clone(),
            ));
        }
        if let Some(max) = probe.rtt_max_ms {
            metrics.push(gauge_f64(
                "mwan.probe.rtt_max_ms",
                "ms",
                time_ns.clone(),
                max,
                attrs.clone(),
            ));
        }
        metrics.push(gauge_i64(
            "mwan.probe.sent",
            "{probe}",
            time_ns.clone(),
            i64::from(probe.sent),
            attrs.clone(),
        ));
        metrics.push(gauge_i64(
            "mwan.probe.lost",
            "{probe}",
            time_ns.clone(),
            i64::from(probe.lost),
            attrs.clone(),
        ));
        metrics.push(gauge_i64(
            "mwan.probe.not_sent",
            "{probe}",
            time_ns.clone(),
            i64::from(probe.not_sent),
            attrs.clone(),
        ));
        metrics.push(gauge_i64(
            "mwan.probe.failed",
            "{probe}",
            time_ns.clone(),
            i64::from(probe.failed),
            attrs,
        ));
    }

    if let Some(dns) = &batch.dns {
        metrics.push(gauge_i64(
            "mwan.dns.attempts",
            "{query}",
            time_ns.clone(),
            i64::from(batch.dns_attempts),
            Vec::new(),
        ));
        metrics.push(gauge_i64(
            "mwan.dns.failures",
            "{query}",
            time_ns.clone(),
            i64::from(batch.dns_failures),
            Vec::new(),
        ));
        if let Some(udp_drops) = dns.udp_drops {
            metrics.push(gauge_f64(
                "mwan.dns.udp_drops",
                "{packet}",
                time_ns.clone(),
                udp_drops,
                Vec::new(),
            ));
        }
        if let Some(send_errors) = dns.send_errors {
            metrics.push(gauge_f64(
                "mwan.dns.send_errors",
                "{error}",
                time_ns.clone(),
                send_errors,
                Vec::new(),
            ));
        }
    }

    for (wan, sample) in &batch.wans {
        let attrs = vec![kv_str("wan", wan)];
        if let Some(rx) = sample.rx_bps {
            metrics.push(gauge_f64(
                "mwan.wan.rx_bps",
                "bit/s",
                time_ns.clone(),
                rx,
                attrs.clone(),
            ));
        }
        if let Some(tx) = sample.tx_bps {
            metrics.push(gauge_f64(
                "mwan.wan.tx_bps",
                "bit/s",
                time_ns.clone(),
                tx,
                attrs.clone(),
            ));
        }
        if let Some(drops) = sample.drops {
            metrics.push(gauge_f64(
                "mwan.wan.interface_drops",
                "{packet}",
                time_ns.clone(),
                drops,
                attrs,
            ));
        }
    }

    if let Some(host) = &batch.host {
        if let Some(cpu) = host.overall_cpu {
            metrics.push(gauge_f64(
                "mwan.host.cpu_pct",
                "%",
                time_ns.clone(),
                cpu,
                Vec::new(),
            ));
        }
        for (idx, val) in host.core_cpu.iter().enumerate() {
            if let Some(pct) = val {
                metrics.push(gauge_f64(
                    "mwan.host.cpu_core_pct",
                    "%",
                    time_ns.clone(),
                    *pct,
                    vec![kv_str("core", &format!("cpu{idx}"))],
                ));
            }
        }
        if let Some(mem) = host.mem_used {
            metrics.push(gauge_f64(
                "mwan.host.mem_used_pct",
                "%",
                time_ns.clone(),
                mem,
                Vec::new(),
            ));
        }
    }

    if let Some(sys) = &batch.system {
        for (name, unit, value) in [
            ("mwan.host.cpu_user_pct", "%", sys.user),
            ("mwan.host.cpu_nice_pct", "%", sys.nice),
            ("mwan.host.cpu_system_pct", "%", sys.system),
            ("mwan.host.cpu_interrupt_pct", "%", sys.interrupt),
            ("mwan.host.threads", "{thread}", sys.threads),
            ("mwan.host.mem_active_pct", "%", sys.mem_active),
            ("mwan.host.mem_inactive_pct", "%", sys.mem_inactive),
            ("mwan.host.mem_free_pct", "%", sys.mem_free),
            ("mwan.host.mem_cached_pct", "%", sys.mem_cached),
            (
                "mwan.host.mem_unreclaimable_pct",
                "%",
                sys.mem_unreclaimable,
            ),
        ] {
            if let Some(val) = value {
                metrics.push(gauge_f64(name, unit, time_ns.clone(), val, Vec::new()));
            }
        }
    }

    if let Some(ct) = batch.conntrack_count {
        metrics.push(gauge_i64(
            "mwan.host.conntrack_count",
            "{entry}",
            time_ns.clone(),
            i64::try_from(ct).unwrap_or(i64::MAX),
            Vec::new(),
        ));
    }
    if let Some(softnet) = batch.softnet_drops {
        metrics.push(gauge_i64(
            "mwan.host.softnet_drops",
            "{packet}",
            time_ns.clone(),
            i64::try_from(softnet).unwrap_or(i64::MAX),
            Vec::new(),
        ));
    }

    if cfg.export_device_traffic {
        for dev in &batch.device_traffic {
            let attrs = vec![
                kv_str("wan", &dev.wan),
                kv_str("device_mac", &dev.device_mac),
                kv_str("hostname", &dev.hostname),
            ];
            metrics.push(gauge_i64(
                "mwan.traffic.device_rx_bytes",
                "By",
                time_ns.clone(),
                i64::try_from(dev.rx_bytes).unwrap_or(i64::MAX),
                attrs.clone(),
            ));
            metrics.push(gauge_i64(
                "mwan.traffic.device_tx_bytes",
                "By",
                time_ns.clone(),
                i64::try_from(dev.tx_bytes).unwrap_or(i64::MAX),
                attrs,
            ));
        }
    }

    let mut resource_attrs = vec![kv_str("service.name", service_name)];
    if !batch.hostname.is_empty() {
        resource_attrs.push(kv_str("host.name", &batch.hostname));
    }

    json!({
        "resourceMetrics": [{
            "resource": { "attributes": resource_attrs },
            "scopeMetrics": [{
                "scope": { "name": "goodkind.io/mwan/monitoring" },
                "metrics": metrics,
            }]
        }]
    })
}

/// Resolve the full `/v1/metrics` URL from `cfg.otlp_endpoint` and `cfg.otlp_insecure`.
pub fn metrics_url(endpoint: &str, insecure: bool) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let base = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else if insecure {
        format!("http://{trimmed}")
    } else {
        format!("https://{trimmed}")
    };
    if base.ends_with("/v1/metrics") {
        base
    } else {
        format!("{base}/v1/metrics")
    }
}

/// Export `batch` to the configured OTLP/HTTP endpoint when `otlp_endpoint` is set.
#[cfg(feature = "otlp")]
pub fn export_minute(cfg: &MetricsConfig, batch: &OtlpMinuteBatch) -> Result<()> {
    use anyhow::Context;
    use anyhow::ensure;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use std::fs::File;
    use std::io::BufReader;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::OnceLock;
    use std::time::Duration;
    use ureq::tls::Certificate;
    use ureq::tls::RootCerts;
    use ureq::tls::TlsConfig;

    const CA_BUNDLE_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";
    const TIMEOUT: Duration = Duration::from_secs(3);

    let Some(endpoint) = cfg.active_otlp_endpoint() else {
        return Ok(());
    };
    let url = metrics_url(endpoint, cfg.otlp_insecure);
    ensure!(
        cfg.otlp_insecure || url.starts_with("https://"),
        "OTLP endpoint requires https:// unless metrics.otlp_insecure = true"
    );

    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    let agent = AGENT.get_or_init(|| {
        let mut roots = Vec::new();
        if let Ok(bundle) = File::open(Path::new(CA_BUNDLE_PATH)) {
            for cert in CertificateDer::pem_reader_iter(BufReader::new(bundle)).flatten() {
                roots.push(Certificate::from_der(&cert).to_owned());
            }
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::Specific(Arc::new(roots)))
            .unversioned_rustls_crypto_provider(provider)
            .build();
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_connect(Some(TIMEOUT))
            .timeout_global(Some(TIMEOUT))
            .tls_config(tls)
            .build()
            .into()
    });

    let body =
        serde_json::to_vec(&build_payload(cfg, batch)).context("serialize OTLP metrics payload")?;
    let response = agent
        .post(&url)
        .header("Content-Type", "application/json")
        .send(&body[..])
        .with_context(|| format!("POST OTLP metrics to {url}"))?;
    ensure!(
        response.status().is_success(),
        "OTLP collector returned HTTP {}",
        response.status().as_u16()
    );
    Ok(())
}

/// Export stub when built without the `otlp` Cargo feature.
#[cfg(not(feature = "otlp"))]
pub fn export_minute(cfg: &MetricsConfig, _batch: &OtlpMinuteBatch) -> Result<()> {
    if cfg.active_otlp_endpoint().is_some() {
        eprintln!(
            "metrics.otlp_endpoint is configured, but mwan-monitoring was built without the otlp feature"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_payload_emits_expected_otlp_resource_metrics() {
        let cfg = MetricsConfig {
            otlp_endpoint: Some("http://127.0.0.1:4318".to_owned()),
            otlp_insecure: true,
            service_name: Some("berylax".to_owned()),
            export_device_traffic: true,
        };
        let mut wans = BTreeMap::new();
        wans.insert(
            "sonic".to_owned(),
            WanSample {
                rx_bps: Some(125_000_000.0),
                tx_bps: Some(25_000_000.0),
                drops: Some(2.0),
                ..WanSample::default()
            },
        );
        let batch = OtlpMinuteBatch {
            timestamp_secs: 1_767_000_000,
            hostname: "berylax".to_owned(),
            probes: vec![OtlpProbeMetric {
                wan: "sonic".to_owned(),
                target: "Quad9".to_owned(),
                ip_family: "ipv4".to_owned(),
                internal: false,
                loss_ratio: Some(0.0),
                rtt_avg_ms: Some(3.4),
                rtt_min_ms: Some(2.1),
                rtt_max_ms: Some(9.8),
                sent: 60,
                lost: 0,
                not_sent: 0,
                failed: 0,
            }],
            wans,
            host: Some(HostSample {
                overall_cpu: Some(3.5),
                core_cpu: vec![Some(3.0), Some(4.0)],
                mem_used: Some(28.5),
            }),
            system: Some(RrdSystemSample {
                user: Some(1.0),
                threads: Some(108.0),
                ..RrdSystemSample::default()
            }),
            dns: Some(DnsSample {
                fail_pct: Some(0.0),
                udp_drops: Some(0.0),
                send_errors: Some(0.0),
            }),
            dns_attempts: 60,
            dns_failures: 0,
            conntrack_count: Some(412),
            softnet_drops: Some(0),
            device_traffic: vec![OtlpDeviceTrafficMetric {
                wan: "sonic".to_owned(),
                device_mac: "c4:f7:c1:11:36:ba".to_owned(),
                hostname: "LivingRmAppleTV".to_owned(),
                rx_bytes: 1_000_000,
                tx_bytes: 50_000,
            }],
        };
        let payload = build_payload(&cfg, &batch);
        let text = payload.to_string();
        assert!(text.contains("mwan.probe.rtt_avg_ms"));
        assert!(text.contains("mwan.wan.rx_bps"));
        assert!(text.contains("mwan.host.threads"));
        assert!(text.contains("mwan.traffic.device_rx_bytes"));
        assert!(text.contains("LivingRmAppleTV"));
        assert_eq!(
            metrics_url("127.0.0.1:4318", true),
            "http://127.0.0.1:4318/v1/metrics"
        );
        assert_eq!(
            metrics_url("https://otel.example.com/v1/metrics", false),
            "https://otel.example.com/v1/metrics"
        );
    }

    #[cfg(feature = "otlp")]
    #[test]
    fn export_minute_posts_otlp_json_to_local_http_collector() -> Result<()> {
        use std::io::Read;
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || -> Result<String> {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf)?;
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            )?;
            Ok(req)
        });

        let cfg = MetricsConfig {
            otlp_endpoint: Some(format!("http://{addr}")),
            otlp_insecure: true,
            service_name: Some("test-router".to_owned()),
            export_device_traffic: false,
        };
        let batch = OtlpMinuteBatch {
            timestamp_secs: 1_767_000_000,
            hostname: "router01".to_owned(),
            conntrack_count: Some(123),
            ..OtlpMinuteBatch::default()
        };
        export_minute(&cfg, &batch)?;
        let received = server
            .join()
            .map_err(|_| anyhow::anyhow!("collector thread panicked"))??;
        assert!(received.starts_with("POST /v1/metrics HTTP/1.1"));
        assert!(received.contains("mwan.host.conntrack_count"));
        assert!(received.contains("test-router"));
        Ok(())
    }
}
