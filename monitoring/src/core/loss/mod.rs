//! Pure multi-WAN loss monitoring domain logic: incidents, probe planning,
//! host metric parsing, usage accounting, delivery gating, journal aggregation,
//! PNG chart rendering to bytes, and report formatting.

pub mod delivery;
pub mod graph;
pub mod history;
pub mod incident;
pub mod journal;
pub mod probe;
pub mod report;
pub mod usage;

pub use delivery::DeliveryGate;
pub use delivery::PendingReport;
pub use delivery::QueueState;
pub use graph::ChartRange;
pub use graph::RenderedChart;
pub use history::InterfaceCounters;
pub use history::RingBuffer;
pub use history::SystemSample;
pub use incident::GatewayFault;
pub use incident::IncidentNotice;
pub use incident::IncidentNoticeKind;
pub use incident::IncidentTracker;
pub use incident::WanIncidentDetail;
pub use probe::DnsMinuteStats;
pub use probe::MinuteStats;
pub use probe::Outcome;
pub use probe::ProbeKind;
pub use probe::ScheduledTarget;
pub use probe::TargetKey;
pub use probe::TargetStats;
pub use report::DailyReportContext;
pub use report::ReportInput;
pub use report::build_daily_report;
pub use report::build_daily_report_with_hooks;
pub use report::build_incident_report;
pub use usage::UsageBucket;
pub use usage::UsageStore;
pub use usage::UsageSummary;
pub use usage::WanUsage;
