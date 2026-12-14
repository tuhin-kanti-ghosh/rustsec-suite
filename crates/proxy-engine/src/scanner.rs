use rustsec_common::{CapturedExchange, Finding, FindingId, FindingStatus, HeaderField, Severity};

fn header_values<'a>(headers: &'a [HeaderField], name: &str) -> Vec<&'a [u8]> {
    headers
        .iter()
        .filter_map(|header| {
            header
                .name
                .eq_ignore_ascii_case(name)
                .then_some(header.value.as_slice())
        })
        .collect()
}

fn header_text(headers: &[HeaderField], name: &str) -> Option<String> {
    header_values(headers, name)
        .first()
        .map(|value| String::from_utf8_lossy(value).into_owned())
}

fn path_of(target: &str) -> String {
    target.split('?').next().unwrap_or(target).to_owned()
}

/// Passive checks over one captured exchange. Pure: no traffic is sent and
/// exchanges without a response yield nothing.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn analyze_exchange(exchange: &CapturedExchange) -> Vec<Finding> {
    let Some(response) = &exchange.response else {
        return Vec::new();
    };
    let headers = &response.headers;
    let path = path_of(&exchange.request.target);
    let mut findings = Vec::new();
    let mut add = |check_id: &str, title: &str, severity: Severity, evidence: String| {
        findings.push(Finding {
            id: FindingId::generate(),
            check_id: check_id.to_owned(),
            title: title.to_owned(),
            severity,
            status: FindingStatus::Open,
            scheme: exchange.scheme.clone(),
            host: exchange.host.clone(),
            port: exchange.port,
            path: path.clone(),
            exchange_id: Some(exchange.id),
            evidence,
            created_at: exchange.started_at,
        });
    };

    let csp = header_text(headers, "content-security-policy");
    if csp.is_none() {
        add(
            "missing-content-security-policy",
            "Missing Content-Security-Policy",
            Severity::Low,
            "No Content-Security-Policy response header.".into(),
        );
    }
    if exchange.scheme == "https" && header_text(headers, "strict-transport-security").is_none() {
        add(
            "missing-hsts",
            "Missing HTTP Strict Transport Security",
            Severity::Medium,
            "No Strict-Transport-Security response header on an HTTPS response.".into(),
        );
    }
    match header_text(headers, "x-content-type-options") {
        Some(value) if value.trim().eq_ignore_ascii_case("nosniff") => {}
        Some(value) => add(
            "missing-x-content-type-options",
            "X-Content-Type-Options is not nosniff",
            Severity::Low,
            format!("X-Content-Type-Options is {value:?}, expected nosniff."),
        ),
        None => add(
            "missing-x-content-type-options",
            "Missing X-Content-Type-Options",
            Severity::Low,
            "No X-Content-Type-Options response header.".into(),
        ),
    }
    let csp_has_frame_ancestors = csp
        .as_deref()
        .is_some_and(|value| value.to_ascii_lowercase().contains("frame-ancestors"));
    if header_text(headers, "x-frame-options").is_none() && !csp_has_frame_ancestors {
        add(
            "missing-frame-protection",
            "Missing clickjacking protection",
            Severity::Low,
            "No X-Frame-Options header and no CSP frame-ancestors directive.".into(),
        );
    }
    for cookie in header_values(headers, "set-cookie") {
        let text = String::from_utf8_lossy(cookie);
        let mut parts = text.split(';').map(str::trim);
        let name_value = parts.next().unwrap_or_default();
        let cookie_name = name_value.split('=').next().unwrap_or_default();
        let attrs: Vec<String> = parts.map(str::to_ascii_lowercase).collect();
        let mut missing: Vec<&str> = Vec::new();
        if exchange.scheme == "https" && !attrs.iter().any(|a| a == "secure") {
            missing.push("Secure");
        }
        if !attrs.iter().any(|a| a == "httponly") {
            missing.push("HttpOnly");
        }
        if !attrs.iter().any(|a| a.starts_with("samesite")) {
            missing.push("SameSite");
        }
        if !missing.is_empty() {
            add(
                "cookie-flags",
                "Cookie missing security flags",
                Severity::Medium,
                format!(
                    "Cookie {cookie_name} is missing flags: {}.",
                    missing.join(", ")
                ),
            );
        }
    }
    if let Some(acao) = header_text(headers, "access-control-allow-origin")
        && acao.trim() == "*"
    {
        let credentials = header_text(headers, "access-control-allow-credentials")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        add(
            "cors-wildcard",
            "Wildcard CORS policy",
            Severity::Medium,
            if credentials {
                "Access-Control-Allow-Origin is * with credentials allowed.".into()
            } else {
                "Access-Control-Allow-Origin is *.".into()
            },
        );
    }
    if let Some(server) = header_text(headers, "server") {
        add(
            "server-disclosure",
            "Server banner disclosed",
            Severity::Info,
            format!("Server header: {}", server.trim()),
        );
    }
    if header_text(headers, "referrer-policy").is_none() {
        add(
            "missing-referrer-policy",
            "Missing Referrer-Policy",
            Severity::Info,
            "No Referrer-Policy response header.".into(),
        );
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use chrono::Utc;
    use rustsec_common::{
        BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, HeaderField,
        HttpVersion, RequestId, ScopeStatus, TrafficSource,
    };

    use super::analyze_exchange;

    fn exchange(scheme: &str, headers: Vec<(&str, &str)>) -> CapturedExchange {
        let empty = || BodyRef {
            captured: Vec::new(),
            observed_len: 0,
            truncated: false,
            sha256: [0; 32],
        };
        CapturedExchange {
            id: RequestId::generate(),
            started_at: Utc::now(),
            source: TrafficSource::Proxy,
            scope: ScopeStatus::InScope,
            scheme: scheme.into(),
            host: "example.com".into(),
            port: 443,
            request: CapturedRequest {
                raw_head: b"GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
                method: "GET".into(),
                target: "/login".into(),
                version: HttpVersion::Http11,
                headers: Vec::new(),
                body: empty(),
            },
            response: Some(CapturedResponse {
                raw_head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
                status: Some(200),
                version: Some(HttpVersion::Http11),
                headers: headers
                    .into_iter()
                    .map(|(name, value)| HeaderField {
                        name: name.into(),
                        value: value.as_bytes().to_vec(),
                    })
                    .collect(),
                body: empty(),
            }),
            timing: ExchangeTiming {
                duration: Duration::from_millis(1),
                connect: None,
                ttfb: None,
            },
            bytes_sent: 0,
            bytes_received: 0,
            error: None,
        }
    }

    fn check_ids(findings: &[rustsec_common::Finding]) -> Vec<String> {
        findings.iter().map(|f| f.check_id.clone()).collect()
    }

    #[test]
    fn compliant_response_has_no_findings() {
        let ex = exchange(
            "https",
            vec![
                (
                    "Content-Security-Policy",
                    "default-src 'self'; frame-ancestors 'none'",
                ),
                ("Strict-Transport-Security", "max-age=63072000"),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax"),
            ],
        );
        assert!(
            analyze_exchange(&ex).is_empty(),
            "{:?}",
            check_ids(&analyze_exchange(&ex))
        );
    }

    #[test]
    fn missing_headers_are_reported() {
        let ex = exchange("https", vec![]);
        let ids = check_ids(&analyze_exchange(&ex));
        assert!(
            ids.iter().any(|c| c == "missing-content-security-policy"),
            "{ids:?}"
        );
        assert!(ids.iter().any(|c| c == "missing-hsts"), "{ids:?}");
        assert!(
            ids.iter().any(|c| c == "missing-x-content-type-options"),
            "{ids:?}"
        );
        assert!(
            ids.iter().any(|c| c == "missing-frame-protection"),
            "{ids:?}"
        );
        assert!(
            ids.iter().any(|c| c == "missing-referrer-policy"),
            "{ids:?}"
        );
    }

    #[test]
    fn hsts_only_applies_to_https() {
        let ex = exchange("http", vec![]);
        let ids = check_ids(&analyze_exchange(&ex));
        assert!(!ids.iter().any(|c| c == "missing-hsts"), "{ids:?}");
    }

    #[test]
    fn cookie_flags_and_cors_and_server_are_reported() {
        let ex = exchange(
            "https",
            vec![
                ("Content-Security-Policy", "default-src 'self'"),
                ("Strict-Transport-Security", "max-age=1"),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Set-Cookie", "sid=1; Path=/"),
                ("Access-Control-Allow-Origin", "*"),
                ("Server", "nginx"),
            ],
        );
        let findings = analyze_exchange(&ex);
        let ids = check_ids(&findings);
        assert!(ids.iter().any(|c| c == "cookie-flags"), "{ids:?}");
        let cookie = findings
            .iter()
            .find(|f| f.check_id == "cookie-flags")
            .unwrap();
        assert!(cookie.evidence.contains("Secure"), "{}", cookie.evidence);
        assert!(cookie.evidence.contains("HttpOnly"), "{}", cookie.evidence);
        assert!(ids.iter().any(|c| c == "cors-wildcard"), "{ids:?}");
        assert!(ids.iter().any(|c| c == "server-disclosure"), "{ids:?}");
    }

    #[test]
    fn exchange_without_response_is_skipped() {
        let mut ex = exchange("https", vec![]);
        ex.response = None;
        assert!(
            analyze_exchange(&ex).is_empty(),
            "response-less exchange should produce no findings"
        );
    }
}
