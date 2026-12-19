use chrono::{DateTime, Utc};
use rustsec_common::{
    DEFAULT_REPORT_TEMPLATE, Finding, FindingStatus, ScanRunSummary, ScopeRule, Severity,
};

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

fn pushf(out: &mut String, args: std::fmt::Arguments<'_>) {
    let _ = std::fmt::Write::write_fmt(out, args);
}

fn scope_block(scope_rules: &[ScopeRule]) -> String {
    let mut out = String::new();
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
    out
}

fn findings_block(findings: &[Finding], include_false_positives: bool) -> String {
    let mut out = String::new();
    let main_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status != FindingStatus::FalsePositive)
        .collect();
    let false_positives: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == FindingStatus::FalsePositive)
        .collect();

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
    out
}

fn scan_runs_block(runs: &[ScanRunSummary]) -> String {
    let mut out = String::new();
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
    out
}

/// Renders the self-contained HTML report from an optional custom template.
/// Every interpolated value is escaped and inserted in one pass, so placeholder
/// text inside evidence is never expanded. `None` uses the built-in layout.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn render_report(
    project_name: &str,
    generated_at: DateTime<Utc>,
    scope_rules: &[ScopeRule],
    findings: &[Finding],
    runs: &[ScanRunSummary],
    include_false_positives: bool,
    template: Option<&str>,
) -> String {
    let template = template.unwrap_or(DEFAULT_REPORT_TEMPLATE);
    let project = escape_html(project_name);
    let generated_at = generated_at.format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let disclaimer = "<p><em>Observations only: this report lists what the installed checks \
         observed. Absence of a finding is not proof that an issue is absent.</em></p>";
    let scope = scope_block(scope_rules);
    let findings_html = findings_block(findings, include_false_positives);
    let runs_html = scan_runs_block(runs);

    let mut out = String::with_capacity(template.len() + findings_html.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str("{{");
            rest = after;
            continue;
        };
        let name = after[..end].trim();
        let value = match name {
            "project_name" => Some(project.as_str()),
            "generated_at" => Some(generated_at.as_str()),
            "disclaimer" => Some(disclaimer),
            "scope" => Some(scope.as_str()),
            "findings" => Some(findings_html.as_str()),
            "scan_runs" => Some(runs_html.as_str()),
            _ => None,
        };
        if let Some(value) = value {
            out.push_str(value);
        } else {
            out.push_str("{{");
            out.push_str(&after[..end]);
            out.push_str("}}");
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use rustsec_common::{FindingId, ScanMode, ScanRunId, ScopeKind, ScopeRuleId, ScopeSpec};

    use super::*;

    fn finding(
        check_id: &str,
        title: &str,
        evidence: &str,
        severity: Severity,
        status: FindingStatus,
    ) -> Finding {
        Finding {
            id: FindingId::generate(),
            check_id: check_id.into(),
            title: title.into(),
            severity,
            status,
            scheme: "https".into(),
            host: "example.com".into(),
            port: 443,
            path: "/".into(),
            exchange_id: None,
            evidence: evidence.into(),
            created_at: Utc::now(),
        }
    }

    #[test]
    fn render_escapes_and_filters() {
        let finding = finding(
            "missing-hsts",
            "Missing <b>HSTS</b>",
            "<script>alert(1)</script>",
            Severity::Medium,
            FindingStatus::Open,
        );
        let html = render_report("proj", Utc::now(), &[], &[finding], &[], false, None);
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
        let html = render_report("proj", Utc::now(), &[], &[], &[run], false, None);
        assert!(html.contains("passive"));
        assert!(html.contains("<h2>Scan runs</h2>"));
    }

    #[test]
    fn custom_template_reorders_sections_and_escapes_once() {
        let generated_at = DateTime::from_timestamp(0, 0).unwrap();
        let finding = finding(
            "missing-csp",
            "Bad <b>title</b> & stuff",
            "<script>alert(1)</script> {{project_name}}",
            Severity::High,
            FindingStatus::Open,
        );
        let rule = ScopeRule {
            id: ScopeRuleId::generate(),
            spec: ScopeSpec {
                pattern: "*.example.test".into(),
                kind: ScopeKind::Include,
                host: "example.test".into(),
                port: None,
                wildcard: true,
                cidr_prefix: None,
            },
            created_at: generated_at,
        };
        let run = ScanRunSummary {
            id: ScanRunId::generate(),
            started_at: generated_at,
            finished_at: None,
            mode: ScanMode::Active,
            status: "complete".into(),
            targets_checked: 2,
            findings_created: 1,
            error: None,
        };
        let template = "<!DOCTYPE html><html><head><title>{{ project_name }}</title></head>\
            <body>{{disclaimer}}<p>{{generated_at}}</p>{{scope}}{{findings}}{{scan_runs}}</body></html>";
        let html = render_report(
            "Acme <North> & Co",
            generated_at,
            &[rule],
            &[finding],
            &[run],
            false,
            Some(template),
        );
        assert!(
            !html.contains("Scan runs"),
            "custom template should control headings: {html}"
        );
        assert!(
            html.contains("<title>Acme &lt;North&gt; &amp; Co</title>"),
            "{html}"
        );
        assert!(html.contains("1970-01-01 00:00:00 UTC"), "{html}");
        assert!(html.contains("Absence of a finding is not proof"), "{html}");
        assert!(html.contains("*.example.test"), "{html}");
        assert!(
            html.contains("Bad &lt;b&gt;title&lt;/b&gt; &amp; stuff"),
            "{html}"
        );
        assert!(
            html.contains("&lt;script&gt;alert(1)&lt;/script&gt; {{project_name}}"),
            "{html}"
        );
        assert!(!html.contains("<script>alert(1)</script>"), "{html}");
        assert_eq!(
            html.matches("Acme").count(),
            1,
            "evidence placeholder must not be expanded: {html}"
        );
        assert!(html.contains("active"), "{html}");
    }

    #[test]
    fn custom_template_false_positive_toggle() {
        let open = finding(
            "open",
            "Open finding",
            "open-evidence",
            Severity::Medium,
            FindingStatus::Open,
        );
        let fp = finding(
            "fp",
            "False positive finding",
            "<script>fp-evidence</script>",
            Severity::Low,
            FindingStatus::FalsePositive,
        );
        let findings = [open, fp];
        let template = "<main>{{findings}}</main>";

        let excluded = render_report(
            "proj",
            Utc::now(),
            &[],
            &findings,
            &[],
            false,
            Some(template),
        );
        assert!(excluded.contains("Open finding"), "{excluded}");
        assert!(!excluded.contains("fp-evidence"), "{excluded}");
        assert!(!excluded.contains("False positives"), "{excluded}");

        let included = render_report(
            "proj",
            Utc::now(),
            &[],
            &findings,
            &[],
            true,
            Some(template),
        );
        assert!(included.contains("False positives (1)"), "{included}");
        assert!(
            included.contains("&lt;script&gt;fp-evidence&lt;/script&gt;"),
            "{included}"
        );
        assert!(
            !included.contains("<script>fp-evidence</script>"),
            "{included}"
        );
    }
}
