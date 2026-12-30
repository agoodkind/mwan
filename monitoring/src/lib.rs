use std::io;
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

pub mod cli;
pub mod config;
pub mod loss;
pub mod mail;
pub mod net;
pub mod otlp;
pub mod platform;
pub mod traffic;

#[cfg(feature = "grpc")]
#[allow(clippy::all, dead_code)]
pub mod proto {
    tonic::include_proto!("mwan.v1");
}

static STOPPED: LazyLock<Arc<AtomicBool>> = LazyLock::new(Arc::default);

/// Return `true` while monitoring loops should continue running.
pub fn running() -> bool {
    !STOPPED.load(Ordering::Relaxed)
}

/// Signal all monitoring loops and supervisors to stop cleanly.
pub fn request_shutdown() {
    STOPPED.store(true, Ordering::Relaxed);
}

/// Register `SIGTERM` and `SIGINT` handlers that trigger graceful shutdown.
pub fn install_signal_handlers() -> io::Result<()> {
    for signal in [libc::SIGTERM, libc::SIGINT] {
        signal_hook::flag::register(signal, Arc::clone(&STOPPED))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_defaults_to_true() {
        assert!(running());
    }

    #[cfg(feature = "grpc")]
    #[test]
    fn proto_types_compile() {
        let request = proto::GetHealthRequest::default();
        assert_eq!(request, proto::GetHealthRequest {});
    }
}
