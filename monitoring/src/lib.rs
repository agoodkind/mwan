use std::sync::atomic::{AtomicBool, Ordering};

pub mod config;
pub mod loss;
pub mod mail;
pub mod net;
pub mod platform;
pub mod traffic;

#[cfg(feature = "grpc")]
#[allow(clippy::all, dead_code)]
pub mod proto {
    tonic::include_proto!("mwan.v1");
}

static RUNNING: AtomicBool = AtomicBool::new(true);

pub fn running() -> bool {
    RUNNING.load(Ordering::Relaxed)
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
