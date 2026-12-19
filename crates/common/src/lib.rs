//! Domain types shared by every crate. This crate has no workspace dependencies.

pub mod auth;
pub mod capture;
pub mod fs;
pub mod ids;
pub mod intercept;
pub mod project;
pub mod proxy;
pub mod report;
pub mod scope;

pub use auth::{
    AuthProfile, AuthProfileError, MAX_AUTH_HEADER_NAME_BYTES, MAX_AUTH_HEADER_VALUE_BYTES,
    MAX_AUTH_HEADERS_BYTES, MAX_AUTH_PROFILE_HEADERS, MAX_AUTH_PROFILE_NAME_CHARS,
    MAX_AUTH_PROFILES, apply_auth_headers, normalize_auth_profile_name,
    validate_auth_profile_headers,
};
pub use capture::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, DirectRequest, ExchangeDetail,
    ExchangeSummary, ExchangeTiming, Finding, FindingStatus, HeaderField, HistoryFilter,
    HttpVersion, IntruderMode, IntruderResultSummary, IntruderRun, NewWsFrame, Note, NoteParent,
    PluginHook, PluginInfo, ScanMode, ScanRun, ScanRunStatus, ScanRunSummary, ScopeStatus,
    Severity, SiteMapNode, TrafficSource, WsDirection, WsFrameSummary,
};
pub use fs::{create_private_dir, ensure_private_dir, write_private_file_atomic};
pub use ids::{
    AuthProfileId, FindingId, IdParseError, IntruderRunId, NoteId, PluginId, ProjectId,
    ReportTemplateId, RequestId, ScanRunId, ScopeRuleId,
};
pub use intercept::{
    InterceptAction, InterceptConfig, InterceptDirection, InterceptEdit, InterceptPart,
    InterceptStage, MAX_INTERCEPT_BODY, MAX_INTERCEPT_HOLD_SECS, MAX_INTERCEPT_RULES,
    MIN_INTERCEPT_BODY, MIN_INTERCEPT_HOLD_SECS, MatchReplaceRule, PendingIntercept,
};
pub use project::{
    MAX_DESCRIPTION_CHARS, MAX_NAME_CHARS, NameError, NewProject, ProjectSummary,
    normalize_description, normalize_project_name, slugify,
};
pub use proxy::{CaInfo, ProxyMetrics, ProxyState};
pub use report::{
    DEFAULT_REPORT_TEMPLATE, MAX_REPORT_TEMPLATE_BYTES, MAX_REPORT_TEMPLATE_NAME_CHARS,
    MAX_REPORT_TEMPLATES, REPORT_TEMPLATE_PLACEHOLDERS, ReportTemplate, ReportTemplateError,
    normalize_report_template_name, validate_report_template_body,
};
pub use scope::{
    ScopeBlock, ScopeError, ScopeKind, ScopePolicy, ScopeRule, ScopeSpec, is_restricted_address,
    normalize_host,
};
