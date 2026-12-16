use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, DirectRequest, HeaderField,
    HttpVersion, RequestId, ScopeBlock, ScopePolicy, ScopeStatus, TrafficSource, normalize_host,
};
use tokio::io::{AsyncWriteExt, BufReader};

use crate::{
    body::{BodyCapture, relay_body},
    forward::{build_exchange, connect_failure_parts, resolve_and_connect},
    http::{
        BodyFraming, ConnectionMode, HttpError, MAX_HEAD_BYTES, is_token, parse_request,
        parse_response, read_head, serialize_request_head,
    },
};

/// Bounds and optional TLS override for one direct send. The TLS override is
/// for tests (trusting a throwaway origin CA); production passes `None` and
/// gets native roots from `rustsec_tls::upstream_client_config`.
#[derive(Debug, Clone)]
pub struct DirectSettings {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub capture_limit: u64,
    pub tls_client_config: Option<Arc<rustls::ClientConfig>>,
}

fn empty_body() -> BodyRef {
    BodyCapture::new(0).finish()
}

fn validate(request: &DirectRequest) -> Result<(String, String), String> {
    let scheme = request.scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("unsupported scheme {:?}", request.scheme));
    }
    if !is_token(&request.method) {
        return Err(format!("invalid method {:?}", request.method));
    }
    if request.host.trim().is_empty() {
        return Err("host must not be empty".into());
    }
    if request.port == 0 {
        return Err("port must not be 0".into());
    }
    if !request.origin_form.starts_with('/') {
        return Err("path must start with '/'".into());
    }
    for header in &request.headers {
        if !is_token(&header.name) {
            return Err(format!("invalid header name {:?}", header.name));
        }
        if header.value.iter().any(|b| *b == b'\r' || *b == b'\n') {
            return Err(format!("header value for {:?} contains CR/LF", header.name));
        }
    }
    Ok((scheme, normalize_host(&request.host)))
}

fn authority_string(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Sends one request directly (no proxy hop), always returning the recorded
/// exchange. `Err` is reserved for validation failures where nothing was
/// attempted and nothing should be recorded.
#[allow(clippy::too_many_lines)]
pub async fn send_direct(
    request: &DirectRequest,
    policy: &ScopePolicy,
    settings: &DirectSettings,
) -> Result<CapturedExchange, String> {
    let started_at = Utc::now();
    let started = Instant::now();
    let (scheme, host) = validate(request)?;
    let port = request.port;

    // Canonical sent headers: framing stripped/recomputed, Host replaced.
    let mut sent_headers: Vec<HeaderField> = Vec::with_capacity(request.headers.len() + 2);
    sent_headers.push(HeaderField {
        name: "Host".into(),
        value: authority_string(&host, port).into_bytes(),
    });
    for header in &request.headers {
        if header.name.eq_ignore_ascii_case("host")
            || header.name.eq_ignore_ascii_case("content-length")
            || header.name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        sent_headers.push(header.clone());
    }
    if !request.body.is_empty() {
        sent_headers.push(HeaderField {
            name: "Content-Length".into(),
            value: request.body.len().to_string().into_bytes(),
        });
    }

    // Validate the reconstructed absolute-form head with the strict parser.
    // The strict parser accepts only http absolute-form; validate the
    // reconstructed head structurally with an http probe even for https
    // sends (the wire request itself is origin-form inside TLS).
    let absolute = format!(
        "http://{}{}",
        authority_string(&host, port),
        request.origin_form
    );
    let validation_head = serialize_request_head(
        &request.method,
        &absolute,
        HttpVersion::Http11,
        &sent_headers,
        ConnectionMode::Close,
    );
    parse_request(&validation_head).map_err(|error| format!("invalid request: {error}"))?;

    let sent_head = serialize_request_head(
        &request.method,
        &request.origin_form,
        HttpVersion::Http11,
        &sent_headers,
        ConnectionMode::Close,
    );

    let make_request = |body: BodyRef| CapturedRequest {
        raw_head: sent_head.clone(),
        method: request.method.clone(),
        target: request.origin_form.clone(),
        version: HttpVersion::Http11,
        headers: sent_headers.clone(),
        body,
    };
    let failure_exchange = |scope: ScopeStatus, connect: Option<Duration>, error: String| {
        let mut exchange = build_exchange(
            RequestId::generate(),
            started_at,
            started,
            scope,
            &scheme,
            &host,
            port,
            make_request(empty_body()),
            None,
            connect,
            None,
            0,
            0,
            Some(error),
        );
        exchange.source = TrafficSource::Repeater;
        exchange
    };

    if let Err(block) = policy.check_host(&host, port) {
        let detail = match block {
            ScopeBlock::Excluded => "blocked by scope policy: host excluded",
            _ => "blocked by scope policy: host not listed",
        };
        return Ok(failure_exchange(
            ScopeStatus::OutOfScope,
            None,
            detail.to_owned(),
        ));
    }

    let (tcp, connect_elapsed) =
        match resolve_and_connect(&host, port, policy, settings.connect_timeout).await {
            Ok(result) => result,
            Err(failure) => {
                let (_status, detail, scope) = connect_failure_parts(&failure);
                return Ok(failure_exchange(scope, None, detail));
            }
        };

    if scheme == "https" {
        let config = match &settings.tls_client_config {
            Some(config) => Arc::clone(config),
            None => match rustsec_tls::upstream_client_config() {
                Ok(config) => config,
                Err(error) => {
                    return Ok(failure_exchange(
                        ScopeStatus::InScope,
                        Some(connect_elapsed),
                        format!("upstream TLS failed: {error}"),
                    ));
                }
            },
        };
        let Some(server_name) = rustsec_tls::InterceptionAuthority::server_name(&host) else {
            return Ok(failure_exchange(
                ScopeStatus::InScope,
                Some(connect_elapsed),
                "upstream TLS failed: invalid server name".into(),
            ));
        };
        let connector = tokio_rustls::TlsConnector::from(config);
        let connect = connector.connect(server_name, tcp);
        return match tokio::time::timeout(settings.connect_timeout, connect).await {
            Ok(Ok(stream)) => {
                let (read_half, write_half) = tokio::io::split(stream);
                Ok(exchange_over_stream(
                    request,
                    &scheme,
                    &host,
                    sent_head,
                    sent_headers,
                    settings,
                    BufReader::new(read_half),
                    write_half,
                    started_at,
                    started,
                    connect_elapsed,
                )
                .await)
            }
            Ok(Err(error)) => Ok(failure_exchange(
                ScopeStatus::InScope,
                Some(connect_elapsed),
                format!("upstream TLS failed: {error}"),
            )),
            Err(_) => Ok(failure_exchange(
                ScopeStatus::InScope,
                Some(connect_elapsed),
                "upstream TLS failed: timed out".into(),
            )),
        };
    }

    let (read_half, write_half) = tokio::io::split(tcp);
    Ok(exchange_over_stream(
        request,
        &scheme,
        &host,
        sent_head,
        sent_headers,
        settings,
        BufReader::new(read_half),
        write_half,
        started_at,
        started,
        connect_elapsed,
    )
    .await)
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn exchange_over_stream<UR, UW>(
    request: &DirectRequest,
    scheme: &str,
    host: &str,
    sent_head: Vec<u8>,
    sent_headers: Vec<HeaderField>,
    settings: &DirectSettings,
    mut up_r: BufReader<UR>,
    mut up_w: UW,
    started_at: DateTime<Utc>,
    started: Instant,
    connect_elapsed: Duration,
) -> CapturedExchange
where
    UR: tokio::io::AsyncRead + Unpin,
    UW: tokio::io::AsyncWrite + Unpin,
{
    let mut req_capture = BodyCapture::new(settings.capture_limit);
    let mut resp_capture = BodyCapture::new(settings.capture_limit);
    let mut bytes_sent = 0u64;
    let mut bytes_received = 0u64;

    let make_request = |body: BodyRef| CapturedRequest {
        raw_head: sent_head.clone(),
        method: request.method.clone(),
        target: request.origin_form.clone(),
        version: HttpVersion::Http11,
        headers: sent_headers.clone(),
        body,
    };
    macro_rules! finish_exchange {
        ($response:expr, $ttfb:expr, $error:expr $(,)?) => {{
            #[allow(unused_mut)]
            let mut exchange = build_exchange(
                RequestId::generate(),
                started_at,
                started,
                ScopeStatus::InScope,
                scheme,
                host,
                request.port,
                make_request(req_capture.finish()),
                $response,
                Some(connect_elapsed),
                $ttfb,
                bytes_sent,
                bytes_received,
                $error,
            );
            exchange.source = TrafficSource::Repeater;
            exchange
        }};
    }

    if tokio::time::timeout(settings.request_timeout, up_w.write_all(&sent_head))
        .await
        .is_err()
    {
        return finish_exchange!(None, None, Some("send failed: write timed out".into()));
    }
    if !request.body.is_empty() {
        let mut cursor = std::io::Cursor::new(request.body.as_slice());
        let framing = BodyFraming::ContentLength(request.body.len() as u64);
        match relay_body(
            &mut cursor,
            &mut up_w,
            &framing,
            &mut req_capture,
            Some(settings.request_timeout),
        )
        .await
        {
            Ok(n) => bytes_sent = n,
            Err(error) => {
                bytes_sent = req_capture.finish().observed_len;
                return finish_exchange!(None, None, Some(format!("request send failed: {error}")),);
            }
        }
    }

    let ttfb_start = Instant::now();
    let (resp_raw, parsed_resp) = loop {
        let read = tokio::time::timeout(
            settings.request_timeout,
            read_head(&mut up_r, MAX_HEAD_BYTES),
        )
        .await;
        let raw = match read {
            Ok(Ok(raw)) => raw,
            Ok(Err(HttpError::TooLarge(raw) | HttpError::Incomplete(raw))) => {
                let partial = CapturedResponse {
                    raw_head: raw,
                    status: None,
                    version: None,
                    headers: Vec::new(),
                    body: empty_body(),
                };
                return finish_exchange!(
                    Some(partial),
                    None,
                    Some("malformed upstream response".into()),
                );
            }
            Ok(Err(HttpError::Io(error))) => {
                return finish_exchange!(
                    None,
                    None,
                    Some(format!("response read failed: {error}")),
                );
            }
            Ok(Err(_)) => {
                return finish_exchange!(None, None, Some("malformed upstream response".into()));
            }
            Err(_) => {
                return finish_exchange!(None, None, Some("response head timed out".into()),);
            }
        };
        match parse_response(&raw, &request.method, false) {
            Ok(resp) if (100..200).contains(&resp.status) => {}
            Ok(resp) => break (raw, resp),
            Err(_) => {
                let partial = CapturedResponse {
                    raw_head: raw,
                    status: None,
                    version: None,
                    headers: Vec::new(),
                    body: empty_body(),
                };
                return finish_exchange!(
                    Some(partial),
                    None,
                    Some("malformed upstream response".into()),
                );
            }
        }
    };
    let ttfb = ttfb_start.elapsed();

    let mut sink = tokio::io::sink();
    let mut error: Option<String> = None;
    match relay_body(
        &mut up_r,
        &mut sink,
        &parsed_resp.framing,
        &mut resp_capture,
        Some(settings.request_timeout),
    )
    .await
    {
        Ok(n) => bytes_received = n,
        Err(relay_error) => {
            error = Some(format!("response body relay failed: {relay_error}"));
        }
    }

    let response = CapturedResponse {
        raw_head: resp_raw,
        status: Some(parsed_resp.status),
        version: Some(parsed_resp.version),
        headers: parsed_resp.headers,
        body: resp_capture.finish(),
    };
    finish_exchange!(Some(response), Some(ttfb), error)
}
