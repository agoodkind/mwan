//! Per-WAN traffic coverage verification and link-rate plausibility bounds.

use super::ATTRIBUTION_SOURCE;
use super::FlowDelta;
use super::Time;
use serde::Deserialize;
use serde::Serialize;
use std::borrow::Cow;

/// Half-open time interval `[start, end)` covered by traffic collection or validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Span {
    pub start: Time,
    pub end: Time,
}

/// Merge overlapping or adjacent time spans in place.
pub fn merge_spans(spans: &mut Vec<Span>) {
    spans.sort_unstable();
    spans.dedup_by(|next, previous| {
        if next.start <= previous.end {
            previous.end = previous.end.max(next.end);
            true
        } else {
            false
        }
    });
}

fn union(spans: &[Span]) -> Cow<'_, [Span]> {
    if spans
        .windows(2)
        .all(|window| window[0].end < window[1].start)
    {
        return Cow::Borrowed(spans);
    }
    let mut sorted = spans.to_vec();
    merge_spans(&mut sorted);
    Cow::Owned(sorted)
}

/// Compute the maximum plausible byte count over `millis` at `max_link_mbps`.
///
/// Allows one second of scheduling skew in addition to the elapsed window so burst
/// flushes remain within the configured link rate (`1 Mbps = 125 bytes/ms`).
pub fn byte_limit(millis: u64, max_link_mbps: u64) -> u64 {
    let bytes_per_ms = max_link_mbps.saturating_mul(125);
    millis.saturating_add(1000).saturating_mul(bytes_per_ms)
}

/// Reason a `WanBucket` failed coverage, counter-limit, or link-rate verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    Incomplete,
    Coverage,
    Limits,
    Rate,
}

impl Rejection {
    /// Return the report text for a bucket that fails this check when a report reads it.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Incomplete => UNRECORDED_REJECTION,
            Self::Coverage => "counter check does not cover the interval",
            Self::Limits => CLIENTS_EXCEED_WAN,
            Self::Rate => "byte counts exceed the link rate",
        }
    }
}

/// Rejection text for a stored bucket that predates recorded rejection reasons.
pub const UNRECORDED_REJECTION: &str = "reason not recorded";

/// Rejection text when connection tracking attributes more bytes than the WAN interface counted.
pub const CLIENTS_EXCEED_WAN: &str = "client bytes exceed WAN interface bytes";

/// Measured evidence for one interval that failed verification.
///
/// `mark_incomplete` discards the flow list of a rejected bucket. This record keeps the
/// client byte totals of those flows. A report compares them with the interface counters
/// in `rx_bytes` and `tx_bytes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectionRecord {
    pub reason: String,
    pub client_rx_bytes: u64,
    pub client_tx_bytes: u64,
}

/// Per-WAN attributed traffic bucket for one corroborated or incomplete interval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanBucket {
    pub wan: String,
    pub attribution_source: String,
    pub complete: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub flows: Vec<FlowDelta>,
    #[serde(default)]
    pub coverage: Vec<Span>,
    #[serde(default)]
    pub check_coverage: Vec<Span>,
    #[serde(default)]
    pub rx_limit: u64,
    #[serde(default)]
    pub tx_limit: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<RejectionRecord>,
}

impl WanBucket {
    /// Mark this WAN bucket as incomplete for `reason` while retaining both interface-level
    /// `rx_bytes` and `tx_bytes` counters and the raw `flows` list for inspection.
    ///
    /// The first reason and the client byte totals at that moment stay in `rejection`.
    pub fn mark_incomplete(&mut self, reason: &str) {
        if self.rejection.is_none() {
            let (client_rx_bytes, client_tx_bytes) = self.attributed_totals();
            self.rejection = Some(RejectionRecord {
                reason: reason.to_owned(),
                client_rx_bytes,
                client_tx_bytes,
            });
        }
        self.complete = false;
        self.check_coverage.clear();
    }

    /// Return the summed `(rx_bytes, tx_bytes)` across all attributed flow deltas in this bucket.
    pub fn attributed_totals(&self) -> (u64, u64) {
        self.flows.iter().fold((0u64, 0u64), |(rx, tx), flow| {
            (
                rx.saturating_add(flow.rx_bytes),
                tx.saturating_add(flow.tx_bytes),
            )
        })
    }

    /// Validate bucket completeness, coverage spans, counter limits, and link-rate bounds.
    ///
    /// Returns `None` when the bucket passes all checks.
    pub fn check_reason(&self, max_link_mbps: u64) -> Option<Rejection> {
        if !self.complete {
            return Some(Rejection::Incomplete);
        }
        if self.attribution_source != ATTRIBUTION_SOURCE || self.coverage.is_empty() {
            return Some(Rejection::Coverage);
        }
        let checks = union(&self.check_coverage);
        let mut index = 0;
        for span in union(&self.coverage).iter() {
            while checks
                .get(index)
                .is_some_and(|check| check.end <= span.start)
            {
                index += 1;
            }
            if !checks
                .get(index)
                .is_some_and(|check| check.start <= span.start && check.end >= span.end)
            {
                return Some(Rejection::Coverage);
            }
        }
        let (flow_rx, flow_tx) = self.attributed_totals();
        if flow_rx > self.rx_limit || flow_tx > self.tx_limit {
            return Some(Rejection::Limits);
        }
        let nanos = checks.iter().try_fold(0_i64, |total, span| {
            total.checked_add((span.end - span.start).num_nanoseconds()?)
        });
        let Some(nanos) = nanos else {
            return Some(Rejection::Coverage);
        };
        if nanos < 0 {
            return Some(Rejection::Coverage);
        }
        // Only the interface counters must fit the link rate of this interval. Connection
        // tracking can report hardware-forwarded bytes after the interval that forwarded
        // them, and `rx_limit` and `tx_limit` already bound those late client bytes.
        let limit = byte_limit(nanos as u64 / 1_000_000, max_link_mbps);
        if self.rx_bytes > limit || self.tx_bytes > limit {
            return Some(Rejection::Rate);
        }
        None
    }

    /// Return true when this WAN bucket is complete and corroborated within `max_link_mbps`.
    pub fn check(&self, max_link_mbps: u64) -> bool {
        self.check_reason(max_link_mbps).is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use core::net::IpAddr;
    use core::net::Ipv4Addr;

    fn sample_bucket(duration_secs: i64, bytes: u64) -> WanBucket {
        let start = Time::default();
        let end = start + Duration::seconds(duration_secs);
        let span = Span { start, end };
        WanBucket {
            wan: "wan1".to_owned(),
            attribution_source: ATTRIBUTION_SOURCE.to_owned(),
            complete: true,
            rx_bytes: bytes,
            tx_bytes: 0,
            flows: vec![FlowDelta {
                client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                destination_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                protocol: 6,
                rx_bytes: bytes,
                tx_bytes: 0,
            }],
            coverage: vec![span],
            check_coverage: vec![span],
            rx_limit: bytes,
            tx_limit: 0,
            rejection: None,
        }
    }

    #[test]
    fn configurable_max_link_mbps_distinguishes_1g_and_10g() {
        // 5-second window plus 1-second skew = 6 seconds:
        // At 1 Gbps (1000 Mbps): limit = 750_000_000 bytes.
        // At 10 Gbps (10000 Mbps): limit = 7_500_000_000 bytes.
        assert_eq!(byte_limit(5_000, 1_000), 750_000_000);
        assert_eq!(byte_limit(5_000, 10_000), 7_500_000_000);

        let transfer_2gbps = sample_bucket(5, 1_500_000_000);
        assert_eq!(transfer_2gbps.check_reason(1_000), Some(Rejection::Rate));
        assert!(!transfer_2gbps.check(1_000));
        assert_eq!(transfer_2gbps.check_reason(10_000), None);
        assert!(transfer_2gbps.check(10_000));
    }

    #[test]
    fn mark_incomplete_preserves_flows_and_interface_counters() {
        let mut bucket = sample_bucket(5, 50_000);
        assert!(bucket.check(1_000));

        bucket.mark_incomplete(CLIENTS_EXCEED_WAN);
        bucket.mark_incomplete("a later reason");
        assert!(!bucket.complete);
        assert_eq!(bucket.flows.len(), 1);
        assert_eq!(bucket.attributed_totals(), (50_000, 0));
        assert_eq!(bucket.rx_bytes, 50_000);
        assert_eq!(
            bucket.rejection,
            Some(RejectionRecord {
                reason: CLIENTS_EXCEED_WAN.to_owned(),
                client_rx_bytes: 50_000,
                client_tx_bytes: 0,
            })
        );
        assert_eq!(bucket.check_reason(1_000), Some(Rejection::Incomplete));
        assert!(!bucket.check(1_000));
    }

    #[test]
    fn coverage_check_rejects_uncovered_span_and_limit_overflow() {
        let mut bucket = sample_bucket(5, 10_000);
        bucket.rx_limit = 9_999;
        assert_eq!(bucket.check_reason(1_000), Some(Rejection::Limits));

        bucket.rx_limit = 10_000;
        bucket.check_coverage.clear();
        assert_eq!(bucket.check_reason(1_000), Some(Rejection::Coverage));
    }
}
