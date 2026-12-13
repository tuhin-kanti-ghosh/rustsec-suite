//! Application orchestration and the non-blocking command bridge.

mod core;
mod error;
mod ops;
mod report;

pub use self::core::{BODY_PREVIEW_LIMIT, PROJECT_DB_FILE, SuiteCore};
pub use error::CoreError;
pub use ops::{CoreOps, OpOutcome, OpRequest, SubmitError};
