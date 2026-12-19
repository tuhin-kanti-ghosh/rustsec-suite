//! Scope-enforced HTTP/1.1 forward proxy with captured evidence.
//!
//! The listener runs on its own thread and Tokio runtime; see `server`.

mod body;
mod client;
mod error;
mod forward;
mod http;
mod intercept;
mod intruder;
mod pool;
mod scan_engine;
mod scanner;
mod server;

pub use client::{DirectSettings, send_direct};
pub use error::ProxyError;
pub use intercept::InterceptControl;
pub use intruder::{
    IntruderHandle, IntruderRunStatus, IntruderSpec, MARKER, MAX_PAYLOAD_SETS, MAX_PAYLOADS,
    template_has_marker, template_marker_count, validate_intruder_request,
};
pub use scan_engine::{ScannerHandle, ScannerSpec};
pub use scanner::analyze_exchange;
pub use server::{ProxyCounters, ProxyHandle, ProxySettings};
