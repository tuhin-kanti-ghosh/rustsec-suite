//! Custom HTML report templates: stored body, limits, and placeholder validation.

use chrono::{DateTime, Utc};

use crate::ReportTemplateId;

pub const MAX_REPORT_TEMPLATES: usize = 32;
pub const MAX_REPORT_TEMPLATE_NAME_CHARS: usize = 128;
pub const MAX_REPORT_TEMPLATE_BYTES: usize = 64 * 1024;

pub const REPORT_TEMPLATE_PLACEHOLDERS: [&str; 6] = [
    "project_name",
    "generated_at",
    "disclaimer",
    "scope",
    "findings",
    "scan_runs",
];

/// The built-in layout. Any saved template can reuse or rearrange its placeholders.
pub const DEFAULT_REPORT_TEMPLATE: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>RustSec Suite report — {{project_name}}</title><style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2em auto;padding:0 1em;color:#111} table{border-collapse:collapse}td,th{border:1px solid #bbb;padding:4px 8px;text-align:left} .finding{border-top:1px solid #ccc;padding:8px 0}pre{background:#f4f4f4;padding:8px;white-space:pre-wrap} .check{color:#555;font-size:0.85em}</style></head><body><h1>RustSec Suite report — {{project_name}}</h1><p>Generated {{generated_at}}.</p>{{disclaimer}}<h2>Scope</h2>{{scope}}<h2>Findings</h2>{{findings}}<h2>Scan runs</h2>{{scan_runs}}<footer><p>Generated locally by RustSec Suite. Evidence snippets only; no traffic bodies are included.</p></footer></body></html>"#;

/// One saved HTML report template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportTemplate {
    pub id: ReportTemplateId,
    pub name: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReportTemplateError {
    #[error("report template name must not be empty")]
    EmptyName,
    #[error("report template name is longer than {max} characters")]
    NameTooLong { max: usize },
    #[error("report template name contains control characters")]
    NameControlCharacters,
    #[error("report template body must not be empty")]
    EmptyBody,
    #[error("report template body is larger than {max} bytes")]
    BodyTooLarge { max: usize },
    #[error("report template has an unclosed placeholder at byte {offset}")]
    UnclosedPlaceholder { offset: usize },
    #[error("report template has an invalid placeholder at byte {offset}")]
    InvalidPlaceholder { offset: usize },
    #[error("report template uses unknown placeholder {{{name}}}")]
    UnknownPlaceholder { name: String },
    #[error("report template must include the {{{{findings}}}} placeholder")]
    MissingFindingsPlaceholder,
}

/// Trims and validates a report template name.
pub fn normalize_report_template_name(input: &str) -> Result<String, ReportTemplateError> {
    let name = input.trim();
    if name.is_empty() {
        return Err(ReportTemplateError::EmptyName);
    }
    if name.chars().count() > MAX_REPORT_TEMPLATE_NAME_CHARS {
        return Err(ReportTemplateError::NameTooLong {
            max: MAX_REPORT_TEMPLATE_NAME_CHARS,
        });
    }
    if name.chars().any(char::is_control) {
        return Err(ReportTemplateError::NameControlCharacters);
    }
    Ok(name.to_owned())
}

/// Checks size, placeholder syntax, known names, and that findings are rendered.
pub fn validate_report_template_body(body: &str) -> Result<(), ReportTemplateError> {
    if body.trim().is_empty() {
        return Err(ReportTemplateError::EmptyBody);
    }
    if body.len() > MAX_REPORT_TEMPLATE_BYTES {
        return Err(ReportTemplateError::BodyTooLarge {
            max: MAX_REPORT_TEMPLATE_BYTES,
        });
    }
    let mut has_findings = false;
    let mut rest = body;
    let mut base = 0usize;
    while let Some(start) = rest.find("{{") {
        let offset = base + start;
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(ReportTemplateError::UnclosedPlaceholder { offset });
        };
        let name = after[..end].trim();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return Err(ReportTemplateError::InvalidPlaceholder { offset });
        }
        if !REPORT_TEMPLATE_PLACEHOLDERS.contains(&name) {
            return Err(ReportTemplateError::UnknownPlaceholder {
                name: name.to_owned(),
            });
        }
        if name == "findings" {
            has_findings = true;
        }
        let consumed = start + 2 + end + 2;
        base += consumed;
        rest = &rest[consumed..];
    }
    if !has_findings {
        return Err(ReportTemplateError::MissingFindingsPlaceholder);
    }
    Ok(())
}
