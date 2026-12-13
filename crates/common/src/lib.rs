//! Domain types shared by every crate. This crate has no workspace dependencies.

pub mod capture;
pub mod fs;
pub mod ids;
pub mod project;
pub mod proxy;
pub mod scope;

pub use capture::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, DirectRequest, ExchangeDetail,
    ExchangeSummary, ExchangeTiming, HeaderField, HistoryFilter, HttpVersion,
    IntruderResultSummary, IntruderRun, ScopeStatus, TrafficSource,
};
pub use fs::{create_private_dir, ensure_private_dir, write_private_file_atomic};
pub use ids::{IdParseError, IntruderRunId, ProjectId, RequestId, ScopeRuleId};
pub use project::{
    MAX_DESCRIPTION_CHARS, MAX_NAME_CHARS, NameError, NewProject, ProjectSummary,
    normalize_description, normalize_project_name, slugify,
};
pub use proxy::{CaInfo, ProxyMetrics, ProxyState};
pub use scope::{
    ScopeBlock, ScopeError, ScopeKind, ScopePolicy, ScopeRule, ScopeSpec, is_restricted_address,
    normalize_host,
};
