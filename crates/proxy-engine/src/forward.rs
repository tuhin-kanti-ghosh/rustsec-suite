use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, ScopeBlock,
    ScopePolicy, ScopeStatus, TrafficSource,
};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{TcpStream, lookup_host},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
};

use crate::{
    body::{BodyCapture, relay_body},
    http::{
        HttpError, MAX_HEAD_BYTES, ParsedRequest, extract_partial_request, parse_request,
        parse_response, read_head, serialize_request_head, serialize_response_head,
    },
    server::{ProxyCounters, ProxySettings, QueuedExchange},
};

pub(crate) struct Shared {
    pub(crate) settings: Arc<ProxySettings>,
    pub(crate) policy: Arc<RwLock<ScopePolicy>>,
    pub(crate) counters: Arc<ProxyCounters>,
    pub(crate) writer: mpsc::Sender<QueuedExchange>,
    pub(crate) capture_sem: Arc<Semaphore>,
}

const STOPPED_ERROR: &str = "proxy stopped";

enum RelayOutcome {
    Done(std::io::Result<u64>),
    Cancelled,
}

async fn wait_cancel(cancel: &mut watch::Receiver<bool>) {
    loop {
        if *cancel.borrow() {
            return;
        }
        if cancel.changed().await.is_err() {
            return;
        }
    }
}

fn empty_body() -> BodyRef {
    BodyCapture::new(0).finish()
}

fn policy_snapshot(policy: &Arc<RwLock<ScopePolicy>>) -> ScopePolicy {
    policy.read().map_or_else(
        |poisoned| poisoned.into_inner().clone(),
        |guard| guard.clone(),
    )
}

fn generated_response(status: u16, detail: &str) -> Vec<u8> {
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|code| code.canonical_reason())
        .unwrap_or("Error");
    let body = format!("{status} {reason}: {detail}\n");
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn build_exchange(
    id: rustsec_common::RequestId,
    started_at: DateTime<Utc>,
    started: Instant,
    scope: ScopeStatus,
    scheme: &str,
    host: &str,
    port: u16,
    request: CapturedRequest,
    response: Option<CapturedResponse>,
    connect: Option<Duration>,
    ttfb: Option<Duration>,
    bytes_sent: u64,
    bytes_received: u64,
    error: Option<String>,
) -> CapturedExchange {
    CapturedExchange {
        id,
        started_at,
        source: TrafficSource::Proxy,
        scope,
        scheme: scheme.to_owned(),
        host: host.to_owned(),
        port,
        request,
        response,
        timing: ExchangeTiming {
            duration: started.elapsed(),
            connect,
            ttfb,
        },
        bytes_sent,
        bytes_received,
        error,
    }
}

async fn enqueue(
    shared: &Shared,
    exchange: CapturedExchange,
    permit: Option<OwnedSemaphorePermit>,
) {
    shared.counters.completed_inc();
    let _ = shared
        .writer
        .send(QueuedExchange { exchange, permit })
        .await;
}

enum ConnectFailure {
    Private,
    Dns(String),
    Timeout,
    Connect(String),
}

async fn resolve_and_connect(
    host: &str,
    port: u16,
    policy: &ScopePolicy,
    connect_timeout: Duration,
) -> Result<(TcpStream, Duration), ConnectFailure> {
    let started = Instant::now();
    let deadline = started + connect_timeout;
    let lookup = lookup_host((host, port));
    let addrs: Vec<SocketAddr> = match tokio::time::timeout(connect_timeout, lookup).await {
        Ok(Ok(addrs)) => addrs.collect(),
        Ok(Err(error)) => return Err(ConnectFailure::Dns(error.to_string())),
        Err(_) => return Err(ConnectFailure::Timeout),
    };
    if addrs.is_empty() {
        return Err(ConnectFailure::Dns("no addresses".into()));
    }
    let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
    if let Err(ScopeBlock::PrivateAddress(_ip)) = policy.check_resolved(&ips) {
        return Err(ConnectFailure::Private);
    }
    let mut last_error = String::new();
    for addr in &addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ConnectFailure::Timeout);
        }
        match tokio::time::timeout(remaining, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok((stream, started.elapsed())),
            Ok(Err(error)) => last_error = error.to_string(),
            Err(_) => return Err(ConnectFailure::Timeout),
        }
    }
    Err(ConnectFailure::Connect(last_error))
}

fn scope_block_exchange(
    shared: &Shared,
    raw_head: Vec<u8>,
    parsed: &ParsedRequest,
    started_at: DateTime<Utc>,
    started: Instant,
    error: String,
) -> CapturedExchange {
    let _ = shared;
    build_exchange(
        rustsec_common::RequestId::generate(),
        started_at,
        started,
        ScopeStatus::OutOfScope,
        &parsed.scheme,
        &parsed.host,
        parsed.port,
        CapturedRequest {
            raw_head,
            method: parsed.method.clone(),
            target: parsed.origin_form.clone(),
            version: parsed.version,
            headers: parsed.headers.clone(),
            body: empty_body(),
        },
        None,
        None,
        None,
        0,
        0,
        Some(error),
    )
}

pub(crate) async fn handle_connection(
    stream: TcpStream,
    shared: Shared,
    mut cancel: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let started_at = Utc::now();
    let started = Instant::now();
    let (read_half, mut client_w) = tokio::io::split(stream);
    let mut client_r = BufReader::new(read_half);

    let Some((raw_head, parsed)) = read_and_parse_head(
        &shared,
        &mut cancel,
        &mut client_r,
        &mut client_w,
        started_at,
        started,
    )
    .await
    else {
        return;
    };

    if parsed.is_connect {
        handle_connect(
            &shared,
            &mut cancel,
            client_r,
            client_w,
            raw_head,
            &parsed,
            started_at,
            started,
        )
        .await;
        return;
    }

    exchange_after_head(
        &shared,
        &mut cancel,
        client_r,
        client_w,
        raw_head,
        &parsed,
        started_at,
        started,
    )
    .await;
}

#[allow(clippy::too_many_lines)]
async fn read_and_parse_head<R, W>(
    shared: &Shared,
    cancel: &mut watch::Receiver<bool>,
    client_r: &mut BufReader<R>,
    client_w: &mut W,
    started_at: DateTime<Utc>,
    started: Instant,
) -> Option<(Vec<u8>, ParsedRequest)>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let request_timeout = shared.settings.request_timeout;
    let raw_head = {
        let read = tokio::time::timeout(request_timeout, read_head(client_r, MAX_HEAD_BYTES));
        tokio::select! {
            biased;
            () = wait_cancel(cancel) => return None,
            result = read => match result {
                Ok(Ok(raw)) => raw,
                Ok(Err(HttpError::TooLarge(raw) | HttpError::Incomplete(raw))) => {
                    handle_malformed_head(shared, client_w, raw).await;
                    return None;
                }
                Ok(Err(HttpError::Io(_))) => return None,
                Ok(Err(_)) => {
                    shared.counters.rejected_inc();
                    let _ = client_w.write_all(&generated_response(400, "malformed request")).await;
                    return None;
                }
                Err(_) => {
                    shared.counters.error_inc();
                    tracing::warn!("client head read timed out");
                    return None;
                }
            },
        }
    };

    let parsed = match parse_request(&raw_head) {
        Ok(parsed) => parsed,
        Err(error) => {
            let (status, detail) = match &error {
                HttpError::UnsupportedScheme => (400u16, "unsupported scheme".to_owned()),
                HttpError::UnsupportedVersion => (505u16, "unsupported http version".to_owned()),
                _ => (400u16, "malformed request".to_owned()),
            };
            shared.counters.rejected_inc();
            if let Some((method, target, host, port, scheme)) = extract_partial_request(&raw_head) {
                let exchange = build_exchange(
                    rustsec_common::RequestId::generate(),
                    started_at,
                    started,
                    ScopeStatus::Unknown,
                    &scheme,
                    &host,
                    port,
                    CapturedRequest {
                        raw_head: raw_head.clone(),
                        method,
                        target,
                        version: rustsec_common::HttpVersion::Http11,
                        headers: Vec::new(),
                        body: empty_body(),
                    },
                    None,
                    None,
                    None,
                    0,
                    0,
                    Some(detail.clone()),
                );
                enqueue(shared, exchange, None).await;
            } else {
                tracing::warn!(reason = %error, "rejected malformed client head");
            }
            let _ = client_w
                .write_all(&generated_response(status, &detail))
                .await;
            return None;
        }
    };

    if parsed.upgrade && !parsed.is_connect {
        shared.counters.error_inc();
        let exchange = build_exchange(
            rustsec_common::RequestId::generate(),
            started_at,
            started,
            ScopeStatus::Unknown,
            &parsed.scheme,
            &parsed.host,
            parsed.port,
            CapturedRequest {
                raw_head: raw_head.clone(),
                method: parsed.method.clone(),
                target: parsed.origin_form.clone(),
                version: parsed.version,
                headers: parsed.headers.clone(),
                body: empty_body(),
            },
            None,
            None,
            None,
            0,
            0,
            Some("upgrade requests are not supported".into()),
        );
        enqueue(shared, exchange, None).await;
        let _ = client_w
            .write_all(&generated_response(
                501,
                "upgrades are not supported in this phase",
            ))
            .await;
        return None;
    }

    Some((raw_head, parsed))
}

async fn handle_malformed_head<W>(shared: &Shared, client_w: &mut W, raw: Vec<u8>)
where
    W: tokio::io::AsyncWrite + Unpin,
{
    shared.counters.rejected_inc();
    if let Some((method, target, host, port, scheme)) = extract_partial_request(&raw) {
        let exchange = build_exchange(
            rustsec_common::RequestId::generate(),
            Utc::now(),
            Instant::now(),
            ScopeStatus::Unknown,
            &scheme,
            &host,
            port,
            CapturedRequest {
                raw_head: raw,
                method,
                target,
                version: rustsec_common::HttpVersion::Http11,
                headers: Vec::new(),
                body: empty_body(),
            },
            None,
            None,
            None,
            0,
            0,
            Some("malformed request".into()),
        );
        enqueue(shared, exchange, None).await;
    } else {
        tracing::warn!("rejected oversized or incomplete client head without extractable target");
    }
    let _ = client_w
        .write_all(&generated_response(400, "malformed request"))
        .await;
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn handle_connect(
    shared: &Shared,
    cancel: &mut watch::Receiver<bool>,
    client_r: BufReader<tokio::io::ReadHalf<TcpStream>>,
    mut client_w: tokio::io::WriteHalf<TcpStream>,
    raw_head: Vec<u8>,
    parsed: &ParsedRequest,
    started_at: DateTime<Utc>,
    started: Instant,
) {
    let snapshot = policy_snapshot(&shared.policy);
    let request_capture = CapturedRequest {
        raw_head,
        method: parsed.method.clone(),
        target: parsed.origin_form.clone(),
        version: parsed.version,
        headers: parsed.headers.clone(),
        body: empty_body(),
    };

    if let Err(block) = snapshot.check_host(&parsed.host, parsed.port) {
        shared.counters.blocked_inc();
        let detail = match block {
            ScopeBlock::Excluded => "blocked by scope policy: host excluded",
            _ => "blocked by scope policy: host not listed",
        };
        let exchange = build_exchange(
            rustsec_common::RequestId::generate(),
            started_at,
            started,
            ScopeStatus::OutOfScope,
            &parsed.scheme,
            &parsed.host,
            parsed.port,
            request_capture,
            None,
            None,
            None,
            0,
            0,
            Some(detail.into()),
        );
        enqueue(shared, exchange, None).await;
        let _ = client_w
            .write_all(&generated_response(403, "out of scope"))
            .await;
        return;
    }

    let (upstream, connect_elapsed) = match resolve_and_connect(
        &parsed.host,
        parsed.port,
        &snapshot,
        shared.settings.connect_timeout,
    )
    .await
    {
        Ok(result) => result,
        Err(failure) => {
            let (status, detail, scope) = connect_failure_parts(&failure);
            if matches!(failure, ConnectFailure::Private) {
                shared.counters.blocked_inc();
            } else {
                shared.counters.error_inc();
            }
            let exchange = build_exchange(
                rustsec_common::RequestId::generate(),
                started_at,
                started,
                scope,
                &parsed.scheme,
                &parsed.host,
                parsed.port,
                request_capture,
                None,
                None,
                None,
                0,
                0,
                Some(detail.clone()),
            );
            enqueue(shared, exchange, None).await;
            let _ = client_w
                .write_all(&generated_response(status, &detail))
                .await;
            return;
        }
    };

    if client_w
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }

    // Bytes already buffered past the CONNECT head belong to the tunnel.
    let leftover = client_r.buffer().to_vec();
    let mut client_r_half = client_r.into_inner();
    let (mut up_r, mut up_w) = tokio::io::split(upstream);

    let mut bytes_up = 0u64;
    if !leftover.is_empty() && up_w.write_all(&leftover).await.is_ok() {
        bytes_up = leftover.len() as u64;
        shared.counters.add_bytes_up(bytes_up);
    }

    let up_fut = copy_dir(&mut client_r_half, &mut up_w);
    let down_fut = copy_dir(&mut up_r, &mut client_w);
    tokio::pin!(up_fut);
    tokio::pin!(down_fut);
    let (mut up_count, mut down_count) = (0u64, 0u64);
    let (mut up_done, mut down_done) = (false, false);
    let mut cancelled = false;
    while !(up_done && down_done) {
        tokio::select! {
            biased;
            () = wait_cancel(cancel) => {
                cancelled = true;
                break;
            }
            count = &mut up_fut, if !up_done => {
                up_count = count;
                up_done = true;
            }
            count = &mut down_fut, if !down_done => {
                down_count = count;
                down_done = true;
            }
        }
    }
    bytes_up += up_count;
    shared.counters.add_bytes_up(up_count);
    shared.counters.add_bytes_down(down_count);

    let error = cancelled.then(|| STOPPED_ERROR.to_owned());
    let exchange = build_exchange(
        rustsec_common::RequestId::generate(),
        started_at,
        started,
        ScopeStatus::InScope,
        &parsed.scheme,
        &parsed.host,
        parsed.port,
        request_capture,
        None,
        Some(connect_elapsed),
        None,
        bytes_up,
        down_count,
        error,
    );
    enqueue(shared, exchange, None).await;
}

async fn copy_dir<R, W>(reader: &mut R, writer: &mut W) -> u64
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut total = 0u64;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                total += n as u64;
            }
        }
    }
    let _ = writer.shutdown().await;
    total
}

fn connect_failure_parts(failure: &ConnectFailure) -> (u16, String, ScopeStatus) {
    match failure {
        ConnectFailure::Private => (
            403,
            "private target blocked by policy".into(),
            ScopeStatus::InScope,
        ),
        ConnectFailure::Dns(detail) => (
            502,
            format!("dns resolution failed: {detail}"),
            ScopeStatus::InScope,
        ),
        ConnectFailure::Timeout => (504, "connect timed out".into(), ScopeStatus::InScope),
        ConnectFailure::Connect(detail) => (
            502,
            format!("connect failed: {detail}"),
            ScopeStatus::InScope,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn exchange_after_head<CR, CW>(
    shared: &Shared,
    cancel: &mut watch::Receiver<bool>,
    mut client_r: BufReader<CR>,
    mut client_w: CW,
    raw_head: Vec<u8>,
    parsed: &ParsedRequest,
    started_at: DateTime<Utc>,
    started: Instant,
) where
    CR: tokio::io::AsyncRead + Unpin,
    CW: tokio::io::AsyncWrite + Unpin,
{
    let snapshot = policy_snapshot(&shared.policy);
    if let Err(block) = snapshot.check_host(&parsed.host, parsed.port) {
        shared.counters.blocked_inc();
        let detail = match block {
            ScopeBlock::Excluded => "blocked by scope policy: host excluded",
            _ => "blocked by scope policy: host not listed",
        };
        let exchange =
            scope_block_exchange(shared, raw_head, parsed, started_at, started, detail.into());
        enqueue(shared, exchange, None).await;
        let _ = client_w
            .write_all(&generated_response(403, "out of scope"))
            .await;
        return;
    }

    let (upstream, connect_elapsed) = match resolve_and_connect(
        &parsed.host,
        parsed.port,
        &snapshot,
        shared.settings.connect_timeout,
    )
    .await
    {
        Ok(result) => result,
        Err(failure) => {
            let (status, detail, scope) = connect_failure_parts(&failure);
            if matches!(failure, ConnectFailure::Private) {
                shared.counters.blocked_inc();
            } else {
                shared.counters.error_inc();
            }
            let exchange = build_exchange(
                rustsec_common::RequestId::generate(),
                started_at,
                started,
                scope,
                &parsed.scheme,
                &parsed.host,
                parsed.port,
                CapturedRequest {
                    raw_head,
                    method: parsed.method.clone(),
                    target: parsed.origin_form.clone(),
                    version: parsed.version,
                    headers: parsed.headers.clone(),
                    body: empty_body(),
                },
                None,
                None,
                None,
                0,
                0,
                Some(detail.clone()),
            );
            enqueue(shared, exchange, None).await;
            let _ = client_w
                .write_all(&generated_response(status, &detail))
                .await;
            return;
        }
    };

    let (up_read_half, mut up_w) = tokio::io::split(upstream);
    let mut up_r = BufReader::new(up_read_half);
    let request_timeout = shared.settings.request_timeout;
    let mut req_capture = BodyCapture::new(shared.settings.capture_limit);
    let mut resp_capture = BodyCapture::new(shared.settings.capture_limit);
    let mut bytes_sent = 0u64;
    let mut bytes_received = 0u64;
    let mut captured_request = CapturedRequest {
        raw_head: raw_head.clone(),
        method: parsed.method.clone(),
        target: parsed.origin_form.clone(),
        version: parsed.version,
        headers: parsed.headers.clone(),
        body: empty_body(),
    };

    macro_rules! finish {
        ($response:expr, $error:expr, $ttfb:expr) => {{
            captured_request.body = req_capture.finish();
            let exchange = build_exchange(
                rustsec_common::RequestId::generate(),
                started_at,
                started,
                ScopeStatus::InScope,
                &parsed.scheme,
                &parsed.host,
                parsed.port,
                captured_request.clone(),
                $response,
                Some(connect_elapsed),
                $ttfb,
                bytes_sent,
                bytes_received,
                $error,
            );
            exchange
        }};
    }

    if parsed.expect_continue {
        let _ = client_w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
    }

    // Capture slot bounds in-flight captured bytes; acquired before the request body.
    let permit = tokio::select! {
        biased;
        () = wait_cancel(cancel) => {
            let exchange = finish!(None, Some(STOPPED_ERROR.to_owned()), None);
            enqueue(shared, exchange, None).await;
            return;
        }
        acquired = shared.capture_sem.clone().acquire_owned() => {
            if let Ok(permit) = acquired {
                permit
            } else {
                let exchange = finish!(None, Some(STOPPED_ERROR.to_owned()), None);
                enqueue(shared, exchange, None).await;
                return;
            }
        }
    };

    let request_head = serialize_request_head(
        &parsed.method,
        &parsed.origin_form,
        parsed.version,
        &parsed.headers,
    );
    if up_w.write_all(&request_head).await.is_err() {
        shared.counters.error_inc();
        let exchange = finish!(
            None,
            Some("connect failed: upstream closed".to_owned()),
            None
        );
        enqueue(shared, exchange, Some(permit)).await;
        let _ = client_w
            .write_all(&generated_response(502, "connect failed: upstream closed"))
            .await;
        return;
    }

    // Relay the request body.
    let outcome = {
        let relay_req = relay_body(
            &mut client_r,
            &mut up_w,
            &parsed.framing,
            &mut req_capture,
            Some(request_timeout),
        );
        tokio::pin!(relay_req);
        tokio::select! {
            biased;
            () = wait_cancel(cancel) => RelayOutcome::Cancelled,
            result = &mut relay_req => RelayOutcome::Done(result),
        }
    };
    match outcome {
        RelayOutcome::Cancelled => {
            let exchange = finish!(None, Some(STOPPED_ERROR.to_owned()), None);
            enqueue(shared, exchange, Some(permit)).await;
            return;
        }
        RelayOutcome::Done(Ok(n)) => bytes_sent = n,
        RelayOutcome::Done(Err(error)) => {
            shared.counters.error_inc();
            let timed_out = error.kind() == std::io::ErrorKind::TimedOut;
            let exchange = finish!(None, Some(format!("request relay failed: {error}")), None);
            enqueue(shared, exchange, Some(permit)).await;
            if timed_out {
                let _ = client_w
                    .write_all(&generated_response(504, "request timed out"))
                    .await;
            }
            return;
        }
    }
    shared.counters.add_bytes_up(bytes_sent);

    // Read the response head, skipping interim 1xx.
    let ttfb_start = Instant::now();
    let (resp_raw, parsed_resp) = loop {
        let read = tokio::time::timeout(request_timeout, read_head(&mut up_r, MAX_HEAD_BYTES));
        let raw_result = tokio::select! {
            biased;
            () = wait_cancel(cancel) => {
                let exchange = finish!(None, Some(STOPPED_ERROR.to_owned()), None);
                enqueue(shared, exchange, Some(permit)).await;
                return;
            }
            result = read => result,
        };
        let raw = match raw_result {
            Ok(Ok(raw)) => raw,
            Ok(Err(HttpError::TooLarge(raw) | HttpError::Incomplete(raw))) => {
                shared.counters.error_inc();
                let partial = CapturedResponse {
                    raw_head: raw,
                    status: None,
                    version: None,
                    headers: Vec::new(),
                    body: empty_body(),
                };
                let exchange = finish!(
                    Some(partial),
                    Some("malformed upstream response".to_owned()),
                    None
                );
                enqueue(shared, exchange, Some(permit)).await;
                let _ = client_w
                    .write_all(&generated_response(502, "malformed upstream response"))
                    .await;
                return;
            }
            Ok(Err(_)) => {
                shared.counters.error_inc();
                let exchange =
                    finish!(None, Some("upstream response read failed".to_owned()), None);
                enqueue(shared, exchange, Some(permit)).await;
                let _ = client_w
                    .write_all(&generated_response(502, "upstream response read failed"))
                    .await;
                return;
            }
            Err(_) => {
                shared.counters.error_inc();
                let exchange = finish!(
                    None,
                    Some("upstream timeout waiting for response".to_owned()),
                    None
                );
                enqueue(shared, exchange, Some(permit)).await;
                let _ = client_w
                    .write_all(&generated_response(504, "upstream timeout"))
                    .await;
                return;
            }
        };
        match parse_response(&raw, &parsed.method) {
            Ok(resp) if (100..200).contains(&resp.status) => {}
            Ok(resp) => break (raw, resp),
            Err(_) => {
                shared.counters.error_inc();
                let partial = CapturedResponse {
                    raw_head: raw,
                    status: None,
                    version: None,
                    headers: Vec::new(),
                    body: empty_body(),
                };
                let exchange = finish!(
                    Some(partial),
                    Some("malformed upstream response".to_owned()),
                    None
                );
                enqueue(shared, exchange, Some(permit)).await;
                let _ = client_w
                    .write_all(&generated_response(502, "malformed upstream response"))
                    .await;
                return;
            }
        }
    };
    let ttfb = ttfb_start.elapsed();

    let response_head = serialize_response_head(
        parsed_resp.status,
        parsed_resp.version,
        &parsed_resp.headers,
    );
    if client_w.write_all(&response_head).await.is_err() {
        shared.counters.error_inc();
        let captured = CapturedResponse {
            raw_head: resp_raw,
            status: Some(parsed_resp.status),
            version: Some(parsed_resp.version),
            headers: parsed_resp.headers.clone(),
            body: empty_body(),
        };
        let exchange = finish!(
            Some(captured),
            Some("client disconnected".to_owned()),
            Some(ttfb)
        );
        enqueue(shared, exchange, Some(permit)).await;
        return;
    }

    let mut relay_error: Option<String> = None;
    {
        let relay_resp = relay_body(
            &mut up_r,
            &mut client_w,
            &parsed_resp.framing,
            &mut resp_capture,
            Some(request_timeout),
        );
        tokio::pin!(relay_resp);
        tokio::select! {
            biased;
            () = wait_cancel(cancel) => {
                relay_error = Some(STOPPED_ERROR.to_owned());
            }
            result = &mut relay_resp => match result {
                Ok(n) => bytes_received = n,
                Err(error) => {
                    shared.counters.error_inc();
                    relay_error = Some(format!("response relay failed: {error}"));
                }
            },
        }
    }
    shared.counters.add_bytes_down(bytes_received);
    let captured_response = CapturedResponse {
        raw_head: resp_raw,
        status: Some(parsed_resp.status),
        version: Some(parsed_resp.version),
        headers: parsed_resp.headers,
        body: resp_capture.finish(),
    };
    let exchange = finish!(Some(captured_response), relay_error, Some(ttfb));
    enqueue(shared, exchange, Some(permit)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_response_has_no_fingerprint() {
        let response = generated_response(403, "out of scope");
        assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
        assert!(response.windows(9).all(|w| w != b"Server: "));
    }
}
