//! Lightweight OTLP/HTTP JSON metrics exporter for ClickStack / OpenTelemetry Collectors.

use crate::config::MetricsConfig;
pub use crate::core::hooks::OtlpDeviceTrafficMetric;
use crate::core::hooks::OtlpExporter;
pub use crate::core::hooks::OtlpMinuteBatch;
pub use crate::core::hooks::OtlpProbeMetric;
pub use crate::core::hooks::build_otlp_payload as build_payload;
pub use crate::core::hooks::otlp_metrics_url as metrics_url;
use anyhow::Result;

/// `OtlpExporter` implementation backed by OTLP/HTTP JSON.
#[derive(Debug, Clone)]
pub struct HttpOtlpExporter {
    config: MetricsConfig,
}

impl HttpOtlpExporter {
    /// Create an OTLP exporter bound to `config`.
    pub fn new(config: MetricsConfig) -> Self {
        Self { config }
    }
}

impl OtlpExporter for HttpOtlpExporter {
    fn export_minute(&self, batch: &OtlpMinuteBatch) -> Result<()> {
        export_minute(&self.config, batch)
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
    use crate::core::hooks::DnsSample;
    use crate::core::hooks::HostSample;
    use crate::core::hooks::RrdSystemSample;
    use crate::core::hooks::WanSample;
    use std::collections::BTreeMap;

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
