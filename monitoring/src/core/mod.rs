//! Pure monitoring domain logic and narrow port traits.
//!
//! Modules under `crate::core` hold pure state machines, calculations, chart
//! rendering to bytes, and report formatting without OS sockets, filesystem
//! I/O, HTTP/gRPC clients, or FFI bindings.

pub mod hooks;
pub mod loss;
pub mod traffic;
