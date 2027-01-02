//! gRPC client for `mwan-daemon` implementing `WanSource` and gateway telemetry collection.

pub mod telemetry;

use crate::config::SourceConfig;
use crate::core::hooks::ProviderInfo;
use crate::core::hooks::WanSource;
use crate::proto;
use crate::proto::mwan_daemon_client::MwanDaemonClient;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use hyper_util::rt::TokioIo;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::runtime::Builder;
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tonic::Code;
use tonic::Request;
use tonic::Status;
use tonic::transport::Channel;
use tonic::transport::Endpoint as TonicEndpoint;
use tonic::transport::Uri;
use tower::service_fn;

/// Default Unix domain socket path where `mwan-daemon` listens.
pub const DEFAULT_SOCKET_PATH: &str = "/run/mwan-daemon.sock";

/// Default per-RPC deadline applied to unary `mwan-daemon` calls.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(5);

const WATCH_BACKOFF_INITIAL: Duration = Duration::from_millis(250);
const WATCH_BACKOFF_MAX: Duration = Duration::from_secs(30);
const WATCH_CHANNEL_CAPACITY: usize = 64;
const UNIX_PLACEHOLDER_URI: &str = "http://[::]:50051";

/// Transport endpoint for connecting to `mwan-daemon`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Unix(PathBuf),
    Tcp(String),
}

impl Endpoint {
    /// Build an endpoint from `[source]` configuration, preferring `socket_path` over `tcp_addr`.
    pub fn from_source_config(config: &SourceConfig) -> Result<Self> {
        if let Some(path) = config
            .socket_path
            .as_ref()
            .filter(|path| !path.as_os_str().is_empty())
        {
            return Ok(Self::Unix(path.clone()));
        }
        if let Some(addr) = config
            .tcp_addr
            .as_deref()
            .map(str::trim)
            .filter(|addr| !addr.is_empty())
        {
            return Ok(Self::Tcp(addr.to_owned()));
        }
        bail!("mwan-daemon source requires source.socket_path or source.tcp_addr")
    }

    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            Self::Unix(path) => {
                ensure!(
                    !path.as_os_str().is_empty(),
                    "mwan-daemon Unix socket path must not be empty"
                );
            }
            Self::Tcp(addr) => {
                let uri = normalize_tcp_uri(addr);
                TonicEndpoint::from_shared(uri.clone())
                    .with_context(|| format!("invalid mwan-daemon TCP endpoint \"{uri}\""))?;
            }
        }
        Ok(())
    }

    pub(crate) async fn connect(&self, timeout: Duration) -> Result<Channel> {
        match self {
            Self::Unix(path) => {
                let socket_path = path.clone();
                let endpoint = TonicEndpoint::try_from(UNIX_PLACEHOLDER_URI)
                    .context("build placeholder URI for Unix domain socket")?
                    .connect_timeout(timeout);
                endpoint
                    .connect_with_connector(service_fn(move |_: Uri| {
                        let socket_path = socket_path.clone();
                        async move {
                            let stream = UnixStream::connect(socket_path).await?;
                            Ok::<_, std::io::Error>(TokioIo::new(stream))
                        }
                    }))
                    .await
                    .with_context(|| {
                        format!("connect to mwan-daemon Unix socket {}", path.display())
                    })
            }
            Self::Tcp(addr) => {
                let uri = normalize_tcp_uri(addr);
                TonicEndpoint::from_shared(uri.clone())
                    .with_context(|| format!("invalid mwan-daemon TCP endpoint \"{uri}\""))?
                    .connect_timeout(timeout)
                    .connect()
                    .await
                    .with_context(|| format!("connect to mwan-daemon TCP endpoint \"{uri}\""))
            }
        }
    }
}

fn normalize_tcp_uri(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    }
}

/// Typed payload emitted by `mwan-daemon`'s `WatchEvents` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonEventKind {
    ConfigChanged {
        old_hash: String,
        new_hash: String,
    },
    HealthTransition {
        interface_name: String,
        old_state: String,
        new_state: String,
    },
}

/// Timestamped daemon event forwarded by [`EventWatcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEvent {
    pub timestamp_epoch: i64,
    pub kind: DaemonEventKind,
}

/// Background `WatchEvents` subscription handle with automatic reconnect backoff.
pub struct EventWatcher {
    events: mpsc::Receiver<WatchEvent>,
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    _runtime: Arc<Runtime>,
}

impl EventWatcher {
    /// Return a reference to the channel receiver delivering daemon events.
    pub fn receiver(&self) -> &mpsc::Receiver<WatchEvent> {
        &self.events
    }

    /// Receive the next event without blocking.
    pub fn try_recv(&self) -> std::result::Result<WatchEvent, mpsc::TryRecvError> {
        self.events.try_recv()
    }

    /// Wait up to `timeout` for the next event.
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> std::result::Result<WatchEvent, mpsc::RecvTimeoutError> {
        self.events.recv_timeout(timeout)
    }

    /// Signal the background subscription task to stop.
    pub fn stop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for EventWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Shared synchronous-over-async gRPC client wrapper with reconnect-on-failure semantics.
pub(crate) struct MwanRpcClient {
    endpoint: Endpoint,
    timeout: Duration,
    runtime: Arc<Runtime>,
    channel: Option<Channel>,
}

impl MwanRpcClient {
    pub(crate) fn new(endpoint: Endpoint, timeout: Duration) -> Result<Self> {
        endpoint.validate()?;
        ensure!(
            !timeout.is_zero(),
            "mwan-daemon RPC timeout must be greater than zero"
        );
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .context("create tokio runtime for mwan-daemon gRPC client")?;
        Ok(Self {
            endpoint,
            timeout,
            runtime: Arc::new(runtime),
            channel: None,
        })
    }

    pub(crate) fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    pub(crate) fn runtime(&self) -> Arc<Runtime> {
        Arc::clone(&self.runtime)
    }

    /// Execute a unary RPC, reconnecting once when a cached channel has gone stale.
    pub(crate) fn call_unary<F, Fut, Resp>(&mut self, rpc_name: &str, mut call: F) -> Result<Resp>
    where
        F: FnMut(MwanDaemonClient<Channel>, Duration) -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<Resp>, Status>>,
    {
        let runtime = Arc::clone(&self.runtime);
        let endpoint = self.endpoint.clone();
        let timeout = self.timeout;
        let had_cached_channel = self.channel.is_some();

        let channel = match self.channel.clone() {
            Some(existing) => existing,
            None => {
                let connected = runtime.block_on(endpoint.connect(timeout))?;
                self.channel = Some(connected.clone());
                connected
            }
        };

        let first = runtime.block_on(call(MwanDaemonClient::new(channel), timeout));
        match first {
            Ok(response) => Ok(response.into_inner()),
            Err(status) if should_reconnect(&status) => {
                self.channel = None;
                if !had_cached_channel {
                    return Err(status)
                        .with_context(|| format!("mwan-daemon {rpc_name} RPC failed"));
                }
                let reconnected = runtime.block_on(endpoint.connect(timeout))?;
                self.channel = Some(reconnected.clone());
                let retry = runtime.block_on(call(MwanDaemonClient::new(reconnected), timeout));
                match retry {
                    Ok(response) => Ok(response.into_inner()),
                    Err(retry_status) => {
                        if should_reconnect(&retry_status) {
                            self.channel = None;
                        }
                        Err(retry_status)
                            .with_context(|| format!("mwan-daemon {rpc_name} RPC failed"))
                    }
                }
            }
            Err(status) => {
                Err(status).with_context(|| format!("mwan-daemon {rpc_name} RPC failed"))
            }
        }
    }

    /// Execute a unary RPC where `Code::Unimplemented` maps to `Ok(None)`.
    pub(crate) fn call_optional<F, Fut, Resp>(
        &mut self,
        rpc_name: &str,
        call: F,
    ) -> Result<Option<Resp>>
    where
        F: FnMut(MwanDaemonClient<Channel>, Duration) -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<Resp>, Status>>,
    {
        match self.call_unary(rpc_name, call) {
            Ok(resp) => Ok(Some(resp)),
            Err(err) => {
                if let Some(status) = err.downcast_ref::<Status>()
                    && status.code() == Code::Unimplemented
                {
                    return Ok(None);
                }
                Err(err)
            }
        }
    }
}

fn should_reconnect(status: &Status) -> bool {
    matches!(
        status.code(),
        Code::Unavailable | Code::Unknown | Code::DeadlineExceeded | Code::Cancelled
    )
}

/// WAN provider source backed by `mwan-daemon`'s `GetStatus` and `WatchEvents` RPCs.
pub struct MwanDaemonSource {
    client: MwanRpcClient,
    cached_providers: Option<Vec<ProviderInfo>>,
    daemon_available: bool,
}

impl MwanDaemonSource {
    /// Create a new `mwan-daemon` WAN source for `endpoint` with per-RPC `timeout`.
    pub fn new(endpoint: Endpoint, timeout: Duration) -> Result<Self> {
        let client = MwanRpcClient::new(endpoint, timeout)?;
        Ok(Self {
            client,
            cached_providers: None,
            daemon_available: false,
        })
    }

    /// Return the configured `mwan-daemon` transport endpoint.
    pub fn endpoint(&self) -> &Endpoint {
        self.client.endpoint()
    }

    /// Report whether the most recent `GetStatus` call succeeded.
    pub fn daemon_available(&self) -> bool {
        self.daemon_available
    }

    /// Start a background `WatchEvents` stream forwarding daemon events with bounded backoff.
    pub fn watch_events(&self) -> EventWatcher {
        self.watch_events_with_backoff(WATCH_BACKOFF_INITIAL, WATCH_BACKOFF_MAX)
    }

    pub(crate) fn watch_events_with_backoff(
        &self,
        initial_backoff: Duration,
        max_backoff: Duration,
    ) -> EventWatcher {
        let (event_tx, event_rx) = mpsc::sync_channel(WATCH_CHANNEL_CAPACITY);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let runtime = self.client.runtime();
        let endpoint = self.client.endpoint().clone();
        let connect_timeout = self.client.timeout();

        let task = runtime.spawn(async move {
            let mut backoff = initial_backoff.max(Duration::from_millis(1));
            let max_backoff = max_backoff.max(backoff);

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }

                let connect_result = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    res = endpoint.connect(connect_timeout) => res,
                };

                let channel = match connect_result {
                    Ok(channel) => channel,
                    Err(_) => {
                        if sleep_or_shutdown(backoff, &mut shutdown_rx).await {
                            break;
                        }
                        backoff = next_backoff(backoff, max_backoff);
                        continue;
                    }
                };

                let mut client = MwanDaemonClient::new(channel);
                let stream_result = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    res = client.watch_events(Request::new(proto::WatchEventsRequest {})) => res,
                };

                let mut stream = match stream_result {
                    Ok(response) => {
                        backoff = initial_backoff.max(Duration::from_millis(1));
                        response.into_inner()
                    }
                    Err(_) => {
                        if sleep_or_shutdown(backoff, &mut shutdown_rx).await {
                            break;
                        }
                        backoff = next_backoff(backoff, max_backoff);
                        continue;
                    }
                };

                loop {
                    let next_item = tokio::select! {
                        _ = shutdown_rx.changed() => return,
                        item = stream.message() => item,
                    };

                    match next_item {
                        Ok(Some(raw_event)) => {
                            if let Some(event) = map_daemon_event(raw_event) {
                                match event_tx.try_send(event) {
                                    Ok(()) => {}
                                    Err(mpsc::TrySendError::Full(_)) => {}
                                    Err(mpsc::TrySendError::Disconnected(_)) => return,
                                }
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }

                if sleep_or_shutdown(backoff, &mut shutdown_rx).await {
                    break;
                }
                backoff = next_backoff(backoff, max_backoff);
            }
        });

        EventWatcher {
            events: event_rx,
            shutdown: shutdown_tx,
            task: Some(task),
            _runtime: runtime,
        }
    }
}

impl WanSource for MwanDaemonSource {
    fn providers(&mut self) -> Result<Vec<ProviderInfo>> {
        let result = self.client.call_unary("GetStatus", |mut client, timeout| {
            let mut request = Request::new(proto::GetStatusRequest {});
            request.set_timeout(timeout);
            async move { client.get_status(request).await }
        });

        match result {
            Ok(status) => {
                let providers = status
                    .providers
                    .into_iter()
                    .map(map_provider_status)
                    .collect::<Vec<_>>();
                self.cached_providers = Some(providers.clone());
                self.daemon_available = true;
                Ok(providers)
            }
            Err(err) => {
                self.daemon_available = false;
                if let Some(cached) = &self.cached_providers {
                    eprintln!(
                        "mwan-daemon GetStatus unavailable ({err:#}); retaining {} cached WAN providers",
                        cached.len()
                    );
                    Ok(cached.clone())
                } else {
                    Err(err)
                }
            }
        }
    }
}

async fn sleep_or_shutdown(duration: Duration, shutdown_rx: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = shutdown_rx.changed() => true,
        _ = tokio::time::sleep(duration) => false,
    }
}

fn next_backoff(current: Duration, max: Duration) -> Duration {
    current.checked_mul(2).unwrap_or(max).min(max)
}

pub(crate) fn map_provider_status(status: proto::ProviderStatus) -> ProviderInfo {
    ProviderInfo {
        name: status.name,
        interface_name: status.interface_name,
        tier: status.tier,
        weight: status.weight,
        link_up: status.link_up,
        ipv4_healthy: status.ipv4_healthy,
        ipv6_healthy: status.ipv6_healthy,
        ipv4_eligible: status.ipv4_eligible,
        ipv6_eligible: status.ipv6_eligible,
        delegated_prefix: status.delegated_prefix,
    }
}

fn map_daemon_event(event: proto::DaemonEvent) -> Option<WatchEvent> {
    let kind = match event.event? {
        proto::daemon_event::Event::ConfigChanged(changed) => DaemonEventKind::ConfigChanged {
            old_hash: changed.old_hash,
            new_hash: changed.new_hash,
        },
        proto::daemon_event::Event::HealthTransition(transition) => {
            DaemonEventKind::HealthTransition {
                interface_name: transition.interface_name,
                old_state: transition.old_state,
                new_state: transition.new_state,
            }
        }
    };
    Some(WatchEvent {
        timestamp_epoch: event.timestamp_epoch,
        kind,
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::proto;
    use crate::proto::mwan_daemon_server::MwanDaemon;
    use crate::proto::mwan_daemon_server::MwanDaemonServer;
    use anyhow::Context;
    use anyhow::Result;
    use std::path::Path;
    use std::path::PathBuf;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::Mutex;
    use tokio::net::UnixListener;
    use tokio::runtime::Builder;
    use tokio::runtime::Runtime;
    use tokio::sync::watch;
    use tokio::task::JoinHandle;
    use tokio_stream::Stream;
    use tokio_stream::wrappers::ReceiverStream;
    use tokio_stream::wrappers::UnixListenerStream;
    use tonic::Request;
    use tonic::Response;
    use tonic::Status;
    use tonic::transport::Server;

    #[derive(Clone)]
    pub(crate) struct MockDaemonState {
        pub status: proto::GetStatusResponse,
        pub ovs_rules: std::result::Result<proto::GetOvsRulesResponse, Status>,
        pub card_metrics: std::result::Result<proto::GetCardMetricsResponse, Status>,
        pub system_info: std::result::Result<proto::GetSystemInfoResponse, Status>,
        pub events: Vec<proto::DaemonEvent>,
    }

    impl MockDaemonState {
        pub(crate) fn new(status: proto::GetStatusResponse) -> Self {
            Self {
                status,
                ovs_rules: Ok(proto::GetOvsRulesResponse::default()),
                card_metrics: Ok(proto::GetCardMetricsResponse::default()),
                system_info: Ok(proto::GetSystemInfoResponse::default()),
                events: Vec::new(),
            }
        }
    }

    #[derive(Clone)]
    struct MockDaemonService {
        state: Arc<Mutex<MockDaemonState>>,
        shutdown: watch::Receiver<bool>,
    }

    #[tonic::async_trait]
    impl MwanDaemon for MockDaemonService {
        type WatchEventsStream =
            Pin<Box<dyn Stream<Item = std::result::Result<proto::DaemonEvent, Status>> + Send>>;

        async fn get_health(
            &self,
            _request: Request<proto::GetHealthRequest>,
        ) -> std::result::Result<Response<proto::GetHealthResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn ping(
            &self,
            _request: Request<proto::PingRequest>,
        ) -> std::result::Result<Response<proto::PingResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn get_config_state(
            &self,
            _request: Request<proto::GetConfigStateRequest>,
        ) -> std::result::Result<Response<proto::GetConfigStateResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn get_system_info(
            &self,
            _request: Request<proto::GetSystemInfoRequest>,
        ) -> std::result::Result<Response<proto::GetSystemInfoResponse>, Status> {
            let guard = self
                .state
                .lock()
                .map_err(|_| Status::internal("mock state poisoned"))?;
            guard.system_info.clone().map(Response::new)
        }

        async fn watch_events(
            &self,
            _request: Request<proto::WatchEventsRequest>,
        ) -> std::result::Result<Response<Self::WatchEventsStream>, Status> {
            let events = {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| Status::internal("mock state poisoned"))?;
                guard.events.clone()
            };
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            let mut shutdown = self.shutdown.clone();
            tokio::spawn(async move {
                for event in events {
                    if tx.send(Ok(event)).await.is_err() {
                        return;
                    }
                }
                // Keep the stream open like a real daemon until client disconnect or server stop.
                tokio::select! {
                    _ = tx.closed() => {}
                    _ = shutdown.changed() => {}
                }
            });
            Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
        }

        async fn get_bgp_status(
            &self,
            _request: Request<proto::GetBgpStatusRequest>,
        ) -> std::result::Result<Response<proto::GetBgpStatusResponse>, Status> {
            let guard = self
                .state
                .lock()
                .map_err(|_| Status::internal("mock state poisoned"))?;
            match &guard.status.bgp {
                Some(bgp) => Ok(Response::new(bgp.clone())),
                None => Err(Status::unimplemented("bgp not configured")),
            }
        }

        async fn announce_routes(
            &self,
            _request: Request<proto::AnnounceRoutesRequest>,
        ) -> std::result::Result<Response<proto::AnnounceRoutesResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn withdraw_routes(
            &self,
            _request: Request<proto::WithdrawRoutesRequest>,
        ) -> std::result::Result<Response<proto::WithdrawRoutesResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn get_forwarding_status(
            &self,
            _request: Request<proto::GetForwardingStatusRequest>,
        ) -> std::result::Result<Response<proto::GetForwardingStatusResponse>, Status> {
            let guard = self
                .state
                .lock()
                .map_err(|_| Status::internal("mock state poisoned"))?;
            match &guard.status.forwarding {
                Some(fwd) => Ok(Response::new(*fwd)),
                None => Err(Status::unimplemented("forwarding not configured")),
            }
        }

        async fn get_status(
            &self,
            _request: Request<proto::GetStatusRequest>,
        ) -> std::result::Result<Response<proto::GetStatusResponse>, Status> {
            let guard = self
                .state
                .lock()
                .map_err(|_| Status::internal("mock state poisoned"))?;
            Ok(Response::new(guard.status.clone()))
        }

        async fn get_ovs_rules(
            &self,
            _request: Request<proto::GetOvsRulesRequest>,
        ) -> std::result::Result<Response<proto::GetOvsRulesResponse>, Status> {
            let guard = self
                .state
                .lock()
                .map_err(|_| Status::internal("mock state poisoned"))?;
            guard.ovs_rules.clone().map(Response::new)
        }

        async fn get_card_metrics(
            &self,
            _request: Request<proto::GetCardMetricsRequest>,
        ) -> std::result::Result<Response<proto::GetCardMetricsResponse>, Status> {
            let guard = self
                .state
                .lock()
                .map_err(|_| Status::internal("mock state poisoned"))?;
            guard.card_metrics.clone().map(Response::new)
        }
    }

    pub(crate) struct MockUnixServer {
        socket_path: PathBuf,
        runtime: Runtime,
        shutdown: Option<watch::Sender<bool>>,
        task: Option<JoinHandle<()>>,
    }

    impl MockUnixServer {
        pub(crate) fn start(socket_path: &Path, state: MockDaemonState) -> Result<Self> {
            if socket_path.exists() {
                std::fs::remove_file(socket_path).with_context(|| {
                    format!("remove stale test socket {}", socket_path.display())
                })?;
            }
            let runtime = Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .context("create mock server runtime")?;

            let listener = runtime.block_on(async {
                UnixListener::bind(socket_path)
                    .with_context(|| format!("bind Unix test socket {}", socket_path.display()))
            })?;
            let incoming = UnixListenerStream::new(listener);
            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
            let service = MockDaemonService {
                state: Arc::new(Mutex::new(state)),
                shutdown: shutdown_rx.clone(),
            };

            let task = runtime.spawn(async move {
                let _ = Server::builder()
                    .add_service(MwanDaemonServer::new(service))
                    .serve_with_incoming_shutdown(incoming, async move {
                        let _ = shutdown_rx.changed().await;
                    })
                    .await;
            });

            Ok(Self {
                socket_path: socket_path.to_path_buf(),
                runtime,
                shutdown: Some(shutdown_tx),
                task: Some(task),
            })
        }

        pub(crate) fn stop(mut self) {
            self.shutdown_inner();
        }

        fn shutdown_inner(&mut self) {
            if let Some(tx) = self.shutdown.take() {
                let _ = tx.send(true);
            }
            if let Some(task) = self.task.take() {
                let _ = self.runtime.block_on(task);
            }
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    impl Drop for MockUnixServer {
        fn drop(&mut self) {
            self.shutdown_inner();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::MockDaemonState;
    use super::test_support::MockUnixServer;
    use super::*;

    fn sample_providers() -> Vec<proto::ProviderStatus> {
        vec![
            proto::ProviderStatus {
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
            },
            proto::ProviderStatus {
                name: "monkeybrains".to_owned(),
                interface_name: "wan1".to_owned(),
                tier: 2,
                weight: 50,
                link_up: true,
                ipv4_healthy: true,
                ipv6_healthy: false,
                ipv4_eligible: true,
                ipv6_eligible: false,
                delegated_prefix: String::new(),
            },
        ]
    }

    #[test]
    fn providers_decodes_multiple_provider_statuses_over_unix_socket() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket_path = dir.path().join("mwan-daemon.sock");
        let state = MockDaemonState::new(proto::GetStatusResponse {
            role: "active".to_owned(),
            dataplane: "ovs".to_owned(),
            providers: sample_providers(),
            ..Default::default()
        });
        let _server = MockUnixServer::start(&socket_path, state)?;

        let mut source = MwanDaemonSource::new(Endpoint::Unix(socket_path), DEFAULT_RPC_TIMEOUT)?;
        let providers = source.providers()?;
        assert!(source.daemon_available());
        assert_eq!(providers.len(), 2);
        assert_eq!(
            providers[0],
            ProviderInfo {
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
            }
        );
        assert_eq!(
            providers[1],
            ProviderInfo {
                name: "monkeybrains".to_owned(),
                interface_name: "wan1".to_owned(),
                tier: 2,
                weight: 50,
                link_up: true,
                ipv4_healthy: true,
                ipv6_healthy: false,
                ipv4_eligible: true,
                ipv6_eligible: false,
                delegated_prefix: String::new(),
            }
        );
        Ok(())
    }

    #[test]
    fn providers_retains_cache_across_daemon_stop_and_reconnects_on_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket_path = dir.path().join("mwan-daemon.sock");

        let initial_state = MockDaemonState::new(proto::GetStatusResponse {
            providers: sample_providers(),
            ..Default::default()
        });
        let server = MockUnixServer::start(&socket_path, initial_state)?;

        let mut source =
            MwanDaemonSource::new(Endpoint::Unix(socket_path.clone()), Duration::from_secs(2))?;
        let first = source.providers()?;
        assert_eq!(first.len(), 2);
        assert!(source.daemon_available());

        server.stop();

        let cached = source.providers()?;
        assert!(!source.daemon_available());
        assert_eq!(cached, first);

        let updated_providers = vec![proto::ProviderStatus {
            name: "sonic".to_owned(),
            interface_name: "wan0".to_owned(),
            tier: 1,
            weight: 100,
            link_up: false,
            ipv4_healthy: false,
            ipv6_healthy: false,
            ipv4_eligible: false,
            ipv6_eligible: false,
            delegated_prefix: "2600:1700:abcd::/56".to_owned(),
        }];
        let _restarted = MockUnixServer::start(
            &socket_path,
            MockDaemonState::new(proto::GetStatusResponse {
                providers: updated_providers,
                ..Default::default()
            }),
        )?;

        let refreshed = source.providers()?;
        assert!(source.daemon_available());
        assert_eq!(refreshed.len(), 1);
        assert!(!refreshed[0].link_up);
        Ok(())
    }

    #[test]
    fn providers_errors_when_daemon_unreachable_without_initial_snapshot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket_path = dir.path().join("missing.sock");
        let mut source =
            MwanDaemonSource::new(Endpoint::Unix(socket_path), Duration::from_secs(1))?;
        assert!(source.providers().is_err());
        assert!(!source.daemon_available());
        Ok(())
    }

    #[test]
    fn watch_events_streams_config_and_health_transitions() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket_path = dir.path().join("watch.sock");
        let mut state = MockDaemonState::new(proto::GetStatusResponse::default());
        state.events = vec![
            proto::DaemonEvent {
                timestamp_epoch: 1_700_000_001,
                event: Some(proto::daemon_event::Event::ConfigChanged(
                    proto::ConfigChangedEvent {
                        old_hash: "aaa".to_owned(),
                        new_hash: "bbb".to_owned(),
                    },
                )),
            },
            proto::DaemonEvent {
                timestamp_epoch: 1_700_000_002,
                event: Some(proto::daemon_event::Event::HealthTransition(
                    proto::HealthTransitionEvent {
                        interface_name: "wan0".to_owned(),
                        old_state: "up".to_owned(),
                        new_state: "down".to_owned(),
                    },
                )),
            },
        ];
        let _server = MockUnixServer::start(&socket_path, state)?;

        let source = MwanDaemonSource::new(Endpoint::Unix(socket_path), Duration::from_secs(2))?;
        let mut watcher =
            source.watch_events_with_backoff(Duration::from_millis(20), Duration::from_millis(100));

        let first = watcher.recv_timeout(Duration::from_secs(3))?;
        assert_eq!(
            first,
            WatchEvent {
                timestamp_epoch: 1_700_000_001,
                kind: DaemonEventKind::ConfigChanged {
                    old_hash: "aaa".to_owned(),
                    new_hash: "bbb".to_owned(),
                },
            }
        );

        let second = watcher.recv_timeout(Duration::from_secs(3))?;
        assert_eq!(
            second,
            WatchEvent {
                timestamp_epoch: 1_700_000_002,
                kind: DaemonEventKind::HealthTransition {
                    interface_name: "wan0".to_owned(),
                    old_state: "up".to_owned(),
                    new_state: "down".to_owned(),
                },
            }
        );

        watcher.stop();
        Ok(())
    }

    #[test]
    fn watch_events_reconnects_after_server_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket_path = dir.path().join("watch-reconnect.sock");

        let mut first_state = MockDaemonState::new(proto::GetStatusResponse::default());
        first_state.events = vec![proto::DaemonEvent {
            timestamp_epoch: 1_700_000_100,
            event: Some(proto::daemon_event::Event::ConfigChanged(
                proto::ConfigChangedEvent {
                    old_hash: "v1".to_owned(),
                    new_hash: "v2".to_owned(),
                },
            )),
        }];
        let first_server = MockUnixServer::start(&socket_path, first_state)?;

        let source =
            MwanDaemonSource::new(Endpoint::Unix(socket_path.clone()), Duration::from_secs(2))?;
        let mut watcher =
            source.watch_events_with_backoff(Duration::from_millis(20), Duration::from_millis(100));

        let first = watcher.recv_timeout(Duration::from_secs(3))?;
        assert_eq!(first.timestamp_epoch, 1_700_000_100);

        first_server.stop();

        let mut second_state = MockDaemonState::new(proto::GetStatusResponse::default());
        second_state.events = vec![proto::DaemonEvent {
            timestamp_epoch: 1_700_000_200,
            event: Some(proto::daemon_event::Event::HealthTransition(
                proto::HealthTransitionEvent {
                    interface_name: "wan1".to_owned(),
                    old_state: "down".to_owned(),
                    new_state: "up".to_owned(),
                },
            )),
        }];
        let _second_server = MockUnixServer::start(&socket_path, second_state)?;

        let second = watcher.recv_timeout(Duration::from_secs(3))?;
        assert_eq!(
            second,
            WatchEvent {
                timestamp_epoch: 1_700_000_200,
                kind: DaemonEventKind::HealthTransition {
                    interface_name: "wan1".to_owned(),
                    old_state: "down".to_owned(),
                    new_state: "up".to_owned(),
                },
            }
        );

        watcher.stop();
        Ok(())
    }
}
