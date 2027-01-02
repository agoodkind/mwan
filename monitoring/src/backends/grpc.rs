//! gRPC `mwan-daemon` backend implementing `DaemonMetricsClient`, `WanSource`, and `TelemetrySource`.

#[cfg(feature = "grpc")]
pub use imp::GrpcDaemonClient;

#[cfg(feature = "grpc")]
mod imp {
    use crate::backends::platform::mwan::Endpoint;
    use crate::backends::platform::mwan::MwanDaemonSource;
    use crate::backends::platform::mwan::telemetry::MwanTelemetry;
    use crate::core::hooks::DaemonMetricsClient;
    use crate::core::hooks::DaemonSnapshot;
    use crate::core::hooks::ProviderInfo;
    use crate::core::hooks::TelemetrySource;
    use crate::core::hooks::WanSource;
    use anyhow::Result;
    use std::time::Duration;

    /// Combined gRPC client for `mwan-daemon` WAN provider and telemetry RPCs.
    pub struct GrpcDaemonClient {
        wan: MwanDaemonSource,
        telemetry: MwanTelemetry,
    }

    impl GrpcDaemonClient {
        /// Connect both WAN provider and telemetry gRPC clients to `endpoint`.
        pub fn new(endpoint: Endpoint, timeout: Duration) -> Result<Self> {
            let wan = MwanDaemonSource::new(endpoint.clone(), timeout)?;
            let telemetry = MwanTelemetry::new(endpoint, timeout)?;
            Ok(Self { wan, telemetry })
        }
    }

    impl DaemonMetricsClient for GrpcDaemonClient {
        fn providers(&mut self) -> Result<Vec<ProviderInfo>> {
            self.wan.providers()
        }

        fn poll_telemetry(&mut self) -> Result<Option<DaemonSnapshot>> {
            self.telemetry.poll_telemetry()
        }
    }

    impl WanSource for GrpcDaemonClient {
        fn providers(&mut self) -> Result<Vec<ProviderInfo>> {
            self.wan.providers()
        }
    }

    impl TelemetrySource for GrpcDaemonClient {
        fn poll_telemetry(&mut self) -> Result<Option<DaemonSnapshot>> {
            self.telemetry.poll_telemetry()
        }
    }
}
