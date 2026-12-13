use chrono::{DateTime, Utc};
use rustsec_common::{Finding, FindingStatus, ScanRunSummary, ScopeRule, Severity};

fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "Info",
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
    }
}

fn finding_block(finding: &Finding) -> String {
    format!(
        "<div class=\"finding\"><h3>{} <span class=\"check\">{}</span></h3>\
         <p>{}://{}:{} {} &middot; status: {} &middot; found {}</p>\
         <pre>{}</pre></div>",
        escape_html(&finding.title),
        escape_html(&finding.check_id),
        escape_html(&finding.scheme),
        escape_html(&finding.host),
        finding.port,
        escape_html(&finding.path),
        escape_html(finding.status.as_str()),
        finding.created_at.format("%Y-%m-%d %H:%M:%S UTC"),
        escape_html(&finding.evidence),
    )
}

/// Renders the self-contained HTML report. Pure function of its inputs;
/// every interpolated string is escaped. Findings marked false positive are
/// excluded unless `include_false_positives` is set, in which case they are
/// listed in their own final section.
fn pushf(out: &mut String, args: std::fmt::Arguments<'_>) {
    let _ = std::fmt::Write::write_fmt(out, args);
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render_report(
    project_name: &str,
    generated_at: DateTime<Utc>,
    scope_rules: &[ScopeRule],
    findings: &[Finding],
    runs: &[ScanRunSummary],
    include_false_positives: bool,
) -> String {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    pushf(
        &mut out,
        format_args!(
            "<title>RustSec Suite report — {}</title>",
            escape_html(project_name)
        ),
    );
    out.push_str(
        "<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2em auto;padding:0 1em;color:#111} \
         table{border-collapse:collapse}td,th{border:1px solid #bbb;padding:4px 8px;text-align:left} \
         .finding{border-top:1px solid #ccc;padding:8px 0}pre{background:#f4f4f4;padding:8px;white-space:pre-wrap} \
         .check{color:#555;font-size:0.85em}</style></head><body>",
    );
    pushf(
        &mut out,
        format_args!(
            "<h1>RustSec Suite report — {}</h1><p>Generated {} UTC.</p>",
            escape_html(project_name),
            generated_at.format("%Y-%m-%d %H:%M:%S")
        ),
    );
    out.push_str(
        "<p><em>Observations only: this report lists what the installed checks \
         observed. Absence of a finding is not proof that an issue is absent.</em></p>",
    );

    out.push_str("<h2>Scope</h2>");
    if scope_rules.is_empty() {
        out.push_str("<p>No scope rules configured — the proxy blocks all traffic by default.</p>");
    } else {
        out.push_str("<table><tr><th>Pattern</th><th>Kind</th></tr>");
        for rule in scope_rules {
            pushf(
                &mut out,
                format_args!(
                    "<tr><td>{}</td><td>{}</td></tr>",
                    escape_html(&rule.spec.pattern),
                    escape_html(rule.spec.kind.as_str())
                ),
            );
        }
        out.push_str("</table>");
    }

    let main_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status != FindingStatus::FalsePositive)
        .collect();
    let false_positives: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == FindingStatus::FalsePositive)
        .collect();

    out.push_str("<h2>Findings</h2>");
    if main_findings.is_empty() {
        out.push_str("<p>No findings recorded.</p>");
    } else {
        for severity in [
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            let group: Vec<&&Finding> = main_findings
                .iter()
                .filter(|f| f.severity == severity)
                .collect();
            if group.is_empty() {
                continue;
            }
            pushf(
                &mut out,
                format_args!("<h3>{} ({})</h3>", severity_label(severity), group.len()),
            );
            for finding in group {
                out.push_str(&finding_block(finding));
            }
        }
    }

    if include_false_positives && !false_positives.is_empty() {
        pushf(
            &mut out,
            format_args!("<h2>False positives ({})</h2>", false_positives.len()),
        );
        for finding in &false_positives {
            out.push_str(&finding_block(finding));
        }
    }

    out.push_str("<h2>Scan runs</h2>");
    if runs.is_empty() {
        out.push_str("<p>No scans recorded.</p>");
    } else {
        out.push_str(
            "<table><tr><th>Started</th><th>Mode</th><th>Status</th><th>Targets</th><th>Findings</th></tr>",
        );
        for run in runs {
            pushf(
                &mut out,
                format_args!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    run.started_at.format("%Y-%m-%d %H:%M:%S UTC"),
                    escape_html(run.mode.as_str()),
                    escape_html(&run.status),
                    run.targets_checked,
                    run.findings_created
                ),
            );
        }
        out.push_str("</table>");
    }

    out.push_str(
        "<footer><p>Generated locally by RustSec Suite. Evidence snippets only; \
         no traffic bodies are included.</p></footer></body></html>",
    );
    out
}

#[cfg(test)]
mod tests {
    use rustsec_common::{FindingId, ScanMode, ScanRunId};

    use super::*;

    #[test]
    fn render_escapes_and_filters() {
        let finding = Finding {
            id: FindingId::generate(),
            check_id: "missing-hsts".into(),
            title: "Missing <b>HSTS</b>".into(),
            severity: Severity::Medium,
            status: FindingStatus::Open,
            scheme: "https".into(),
            host: "example.com".into(),
            port: 443,
            path: "/".into(),
            exchange_id: None,
            evidence: "<script>alert(1)</script>".into(),
            created_at: Utc::now(),
        };
        let html = render_report("proj", Utc::now(), &[], &[finding], &[], false);
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("Absence of a finding is not proof"));
        let run = ScanRunSummary {
            id: ScanRunId::generate(),
            started_at: Utc::now(),
            finished_at: None,
            mode: ScanMode::Passive,
            status: "complete".into(),
            targets_checked: 3,
            findings_created: 1,
            error: None,
        };
        let html = render_report("proj", Utc::now(), &[], &[], &[run], false);
        assert!(html.contains("passive"));
    }
}
