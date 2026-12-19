//! Application orchestration and the non-blocking command bridge.

mod core;
mod error;
mod ops;
mod report;

pub use self::core::{BODY_PREVIEW_LIMIT, PROJECT_DB_FILE, SuiteCore};
pub use error::CoreError;
pub use ops::{CoreOps, OpOutcome, OpRequest, SubmitError};
pub use rustsec_proxy::{
    MARKER as INTRUDER_MARKER, MAX_PAYLOAD_SETS as MAX_INTRUDER_PAYLOAD_SETS,
    MAX_PAYLOADS as MAX_INTRUDER_PAYLOADS, template_marker_count as intruder_marker_count,
};
