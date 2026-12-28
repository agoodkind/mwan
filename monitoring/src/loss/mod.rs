//! Multi-WAN active ICMP and DNS loss monitoring, host sampling, RRD storage, and usage history.

pub mod delivery;
pub mod graph;
pub mod history;
pub mod incident;
pub mod probe;
pub mod report;
pub mod rrd;
pub mod storage;
pub mod usage;

pub use delivery::DeliveryGate;
pub use delivery::PendingQueue;
pub use delivery::PendingReport;
pub use graph::ChartRange;
pub use graph::RenderedChart;

pub use history::InterfaceCounters;
pub use history::RingBuffer;
pub use history::Sampler;
pub use history::SystemSample;
pub use incident::GatewayFault;
pub use incident::IncidentNotice;
pub use incident::IncidentNoticeKind;
pub use incident::IncidentTracker;
pub use incident::WanIncidentDetail;
pub use probe::DnsMinuteStats;
pub use probe::MinuteStats;
pub use probe::MultiWanProber;
pub use probe::Outcome;
pub use probe::ProbeKind;
pub use probe::TargetKey;
pub use probe::TargetStats;
pub use report::PreparedEmail;
pub use report::ReportInput;
pub use report::build_daily_report;
pub use report::build_incident_report;
pub use rrd::DaemonSample;
pub use rrd::DnsSample;
pub use rrd::HostSample;
pub use rrd::Series;
pub use rrd::Store as RrdStore;
pub use rrd::WanSample;
pub use usage::UsageBucket;
pub use usage::UsageStore;
pub use usage::UsageSummary;
pub use usage::WanUsage;
