use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::RequestId;

/// HTTP protocol version taken from a request or response line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    Http10,
    Http11,
}

/// Where a captured exchange came from. Only the proxy produces traffic today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficSource {
    Proxy,
    Repeater,
    Intruder,
}

/// One intruder (payload fuzzing) run header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntruderRun {
    pub id: crate::IntruderRunId,
    pub started_at: DateTime<Utc>,
    pub total: u32,
    pub template_scheme: String,
    pub template_host: String,
    pub template_port: u16,
}

/// One payload attempt within an intruder run. `exchange_id` is `None` when
/// the payload failed validation before any request could be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntruderResultSummary {
    pub exchange_id: Option<RequestId>,
    pub payload: String,
    pub status: Option<u16>,
    pub response_length: u64,
    pub duration_ms: u64,
    pub error: Option<String>,
}

/// A request composed in the Repeater: structured fields the send engine
/// serializes onto the wire. Headers carry no framing/Host guarantees; the
/// engine canonicalizes both at send time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectRequest {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub origin_form: String,
    pub headers: Vec<HeaderField>,
    pub body: Vec<u8>,
}

/// Scope decision recorded for an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeStatus {
    InScope,
    OutOfScope,
    Unknown,
}

/// One header field. Values are raw bytes and may contain obs-text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderField {
    pub name: String,
    pub value: Vec<u8>,
}

/// Captured body bytes plus the full observed length and digest of the captured bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyRef {
    pub captured: Vec<u8>,
    pub observed_len: u64,
    pub truncated: bool,
    pub sha256: [u8; 32],
}

/// Request side of an exchange: the raw head plus the typed parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedRequest {
    pub raw_head: Vec<u8>,
    pub method: String,
    pub target: String,
    pub version: HttpVersion,
    pub headers: Vec<HeaderField>,
    pub body: BodyRef,
}

/// Origin response side of an exchange. `status` and `version` are `None` when
/// the head arrived but was malformed; a locally generated response has no
/// `CapturedResponse` at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedResponse {
    pub raw_head: Vec<u8>,
    pub status: Option<u16>,
    pub version: Option<HttpVersion>,
    pub headers: Vec<HeaderField>,
    pub body: BodyRef,
}

/// Wall-clock and phase timings for one exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeTiming {
    pub duration: Duration,
    pub connect: Option<Duration>,
    pub ttfb: Option<Duration>,
}

/// One request/response exchange as captured by the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedExchange {
    pub id: RequestId,
    pub started_at: DateTime<Utc>,
    pub source: TrafficSource,
    pub scope: ScopeStatus,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub request: CapturedRequest,
    pub response: Option<CapturedResponse>,
    pub timing: ExchangeTiming,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub error: Option<String>,
}

/// Row-shaped view of an exchange for the history list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeSummary {
    pub id: RequestId,
    pub started_at: DateTime<Utc>,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub target: String,
    pub status: Option<u16>,
    pub duration: Duration,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub scope: ScopeStatus,
    pub truncated: bool,
    pub error: Option<String>,
}

/// Full exchange plus the preview truncation flags for the detail screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeDetail {
    pub exchange: CapturedExchange,
    pub request_preview_truncated: bool,
    pub response_preview_truncated: bool,
}

/// Filters applied to the history list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HistoryFilter {
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
}

impl CapturedExchange {
    #[must_use]
    pub fn summary(&self) -> ExchangeSummary {
        ExchangeSummary {
            id: self.id,
            started_at: self.started_at,
            method: self.request.method.clone(),
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            port: self.port,
            target: self.request.target.clone(),
            status: self.response.as_ref().and_then(|response| response.status),
            duration: self.timing.duration,
            bytes_sent: self.bytes_sent,
            bytes_received: self.bytes_received,
            scope: self.scope,
            truncated: self.request.body.truncated
                || self
                    .response
                    .as_ref()
                    .is_some_and(|response| response.body.truncated),
            error: self.error.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use chrono::Utc;

    use super::*;
    use crate::RequestId;

    fn exchange_fixture() -> CapturedExchange {
        CapturedExchange {
            id: RequestId::generate(),
            started_at: Utc::now(),
            source: TrafficSource::Proxy,
            scope: ScopeStatus::InScope,
            scheme: "http".to_owned(),
            host: "example.com".to_owned(),
            port: 80,
            request: CapturedRequest {
                raw_head: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
                method: "GET".to_owned(),
                target: "/".to_owned(),
                version: HttpVersion::Http11,
                headers: vec![HeaderField {
                    name: "host".to_owned(),
                    value: b"example.com".to_vec(),
                }],
                body: BodyRef {
                    captured: Vec::new(),
                    observed_len: 0,
                    truncated: false,
                    sha256: [0; 32],
                },
            },
            response: Some(CapturedResponse {
                raw_head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
                status: Some(200),
                version: Some(HttpVersion::Http11),
                headers: Vec::new(),
                body: BodyRef {
                    captured: Vec::new(),
                    observed_len: 0,
                    truncated: false,
                    sha256: [0; 32],
                },
            }),
            timing: ExchangeTiming {
                duration: Duration::from_millis(42),
                connect: None,
                ttfb: None,
            },
            bytes_sent: 100,
            bytes_received: 1234,
            error: None,
        }
    }

    #[test]
    fn exchange_summary_preserves_decision_and_metrics() {
        let exchange = exchange_fixture(); // helper with method GET, host example.com, status 200
        let summary = exchange.summary();
        assert_eq!(summary.method, "GET");
        assert_eq!(summary.status, Some(200));
        assert_eq!(summary.scope, ScopeStatus::InScope);
        assert_eq!(summary.bytes_received, exchange.bytes_received);
    }

    #[test]
    fn generated_response_has_no_origin_provenance() {
        let mut exchange = exchange_fixture();
        exchange.response = None;
        exchange.scope = ScopeStatus::Unknown;
        exchange.error = Some("connect failed".to_owned());

        let summary = exchange.summary();
        assert_eq!(summary.status, None);
        assert_eq!(summary.scope, ScopeStatus::Unknown);
        assert_eq!(summary.error.as_deref(), Some("connect failed"));
        assert!(!summary.truncated);
    }

    #[test]
    fn malformed_origin_head_keeps_raw_bytes_without_status() {
        let mut exchange = exchange_fixture();
        exchange.response = Some(CapturedResponse {
            raw_head: b"not http".to_vec(),
            status: None,
            version: None,
            headers: Vec::new(),
            body: BodyRef {
                captured: Vec::new(),
                observed_len: 0,
                truncated: false,
                sha256: [0; 32],
            },
        });

        let summary = exchange.summary();
        assert_eq!(summary.status, None);
        assert_eq!(summary.duration, exchange.timing.duration);
        assert_eq!(
            exchange.response.as_ref().unwrap().raw_head,
            b"not http".to_vec()
        );
    }

    #[test]
    fn summary_flags_truncation_from_either_body() {
        let mut exchange = exchange_fixture();
        exchange.request.body.truncated = true;
        assert!(exchange.summary().truncated);

        let mut exchange = exchange_fixture();
        exchange.response.as_mut().unwrap().body.truncated = true;
        assert!(exchange.summary().truncated);
    }
}
