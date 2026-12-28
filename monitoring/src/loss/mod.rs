//! Multi-WAN active ICMP and DNS loss monitoring.

pub mod probe;

pub use probe::DnsMinuteStats;
pub use probe::MinuteStats;
pub use probe::MultiWanProber;
pub use probe::Outcome;
pub use probe::ProbeKind;
pub use probe::TargetKey;
pub use probe::TargetStats;
