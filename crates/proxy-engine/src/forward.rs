use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, HeaderField,
    HttpVersion, InterceptAction, InterceptConfig, InterceptDirection, InterceptPart,
    InterceptStage, PendingIntercept, ScopeBlock, ScopePolicy, ScopeStatus, TrafficSource,
};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncWriteExt, BufReader},
    net::{TcpStream, lookup_host},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
};

use crate::{
    body::{
        BodyCapture, ChunkedRead, read_chunked_bounded, read_fixed_body, relay_body,
        relay_chunked_overflow,
    },
    http::{
        BodyFraming, ConnectionMode, HttpError, MAX_HEAD_BYTES, ParsedRequest,
        connection_has_token, extract_partial_request, parse_request, parse_response, read_head,
        serialize_request_head, serialize_response_head, serialize_websocket_request_head,
        serialize_websocket_response_head,
    },
    intercept::{
        InterceptControl, apply_body_rules, apply_header_rules, normalize_request_edit,
        normalize_response_edit,
    },
    pool::UpstreamPool,
    server::{ProxyCounters, ProxySettings, QueuedExchange},
};

pub(crate) struct Shared {
    pub(crate) settings: Arc<ProxySettings>,
    pub(crate) policy: Arc<RwLock<ScopePolicy>>,
    pub(crate) tls: Arc<RwLock<Option<Arc<rustsec_tls::InterceptionAuthority>>>>,
    pub(crate) counters: Arc<ProxyCounters>,
    pub(crate) writer: mpsc::Sender<QueuedExchange>,
    pub(crate) capture_sem: Arc<Semaphore>,
    pub(crate) store: rustsec_storage::ProjectStore,
    pub(crate) events: rustsec_event_system::EventBus,
    pub(crate) intercept: Arc<InterceptControl>,
    pub(crate) upstream_pool: Arc<UpstreamPool>,
    pub(crate) project_id: rustsec_common::ProjectId,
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

enum BufferedBody {
    Complete(Vec<u8>),
    Overflow {
        decoded: Vec<u8>,
        pending_line: Vec<u8>,
    },
    TooLarge,
    Unsupported,
}

async fn read_interceptable_body<R>(
    reader: &mut R,
    framing: &BodyFraming,
    limit: u64,
    idle: Option<Duration>,
) -> std::io::Result<BufferedBody>
where
    R: AsyncRead + AsyncBufRead + Unpin,
{
    match framing {
        BodyFraming::None => Ok(BufferedBody::Complete(Vec::new())),
        BodyFraming::ContentLength(len) if *len <= limit => {
            let body = read_fixed_body(reader, *len, idle).await?;
            Ok(BufferedBody::Complete(body))
        }
        BodyFraming::ContentLength(_) => Ok(BufferedBody::TooLarge),
        BodyFraming::Chunked => match read_chunked_bounded(reader, limit, idle).await? {
            ChunkedRead::Complete(body) => Ok(BufferedBody::Complete(body)),
            ChunkedRead::Overflow {
                decoded,
                pending_line,
            } => Ok(BufferedBody::Overflow {
                decoded,
                pending_line,
            }),
        },
        BodyFraming::CloseDelimited => Ok(BufferedBody::Unsupported),
    }
}

fn warn_unbuffered(shared: &Shared, label: &str, intercept: bool, rules: bool, reason: &str) {
    if intercept {
        warn(shared, &format!("{label} not paused: {reason}"));
    }
    if rules {
        warn(shared, &format!("{label} body rewrite skipped: {reason}"));
    }
}

const OVERSIZED_BODY: &str = "its body is larger than the interception limit";
const CLOSE_DELIMITED_BODY: &str = "close-delimited framing cannot be intercepted";

fn set_content_length(mut headers: Vec<HeaderField>, body_len: usize) -> Vec<HeaderField> {
    headers.retain(|header| {
        !header.name.eq_ignore_ascii_case("content-length")
            && !header.name.eq_ignore_ascii_case("transfer-encoding")
    });
    if body_len > 0 {
        headers.push(HeaderField {
            name: "Content-Length".into(),
            value: body_len.to_string().into_bytes(),
        });
    }
    headers
}

fn body_rules_enabled(config: &InterceptConfig, direction: InterceptDirection) -> bool {
    config
        .enabled_rules(direction)
        .any(|rule| rule.part == InterceptPart::Body)
}

fn warn(shared: &Shared, message: &str) {
    shared
        .events
        .emit(rustsec_event_system::AppEvent::ProxyWarning {
            project_id: shared.project_id,
            message: message.to_owned(),
        });
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_exchange(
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

pub(crate) enum ConnectFailure {
    Private,
    Dns(String),
    Timeout,
    Connect(String),
}

pub(crate) async fn resolve_and_connect(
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

fn is_idempotent_method(method: &str) -> bool {
    matches!(
        method,
        "GET" | "HEAD" | "OPTIONS" | "TRACE" | "PUT" | "DELETE"
    )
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

    serve_plain_requests(
        &shared,
        &mut cancel,
        client_r,
        client_w,
        raw_head,
        parsed,
        started_at,
        started,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_plain_requests<CR, CW>(
    shared: &Shared,
    cancel: &mut watch::Receiver<bool>,
    mut client_r: BufReader<CR>,
    mut client_w: CW,
    mut raw_head: Vec<u8>,
    mut parsed: ParsedRequest,
    mut started_at: DateTime<Utc>,
    mut started: Instant,
) where
    CR: tokio::io::AsyncRead + Unpin,
    CW: tokio::io::AsyncWrite + Unpin,
{
    loop {
        let keep_alive = exchange_after_head(
            shared,
            cancel,
            &mut client_r,
            &mut client_w,
            raw_head,
            &parsed,
            started_at,
            started,
        )
        .await;
        if !keep_alive {
            return;
        }
        started_at = Utc::now();
        started = Instant::now();
        let Some((next_raw, next_parsed)) = read_and_parse_head(
            shared,
            cancel,
            &mut client_r,
            &mut client_w,
            started_at,
            started,
        )
        .await
        else {
            return;
        };
        if next_parsed.is_connect {
            shared.counters.rejected_inc();
            let _ = client_w
                .write_all(&generated_response(
                    400,
                    "CONNECT must start a new connection",
                ))
                .await;
            return;
        }
        raw_head = next_raw;
        parsed = next_parsed;
    }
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
                    tracing::debug!("client head read timed out");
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

    if parsed.upgrade && !parsed.is_connect && !parsed.websocket_upgrade {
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

    let tls_authority = shared
        .tls
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(authority) = tls_authority {
        intercept_connect(
            shared,
            cancel,
            client_r,
            client_w,
            authority,
            upstream,
            request_capture,
            parsed,
            started_at,
            started,
            connect_elapsed,
        )
        .await;
        return;
    }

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

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn intercept_connect(
    shared: &Shared,
    cancel: &mut watch::Receiver<bool>,
    client_r: BufReader<tokio::io::ReadHalf<TcpStream>>,
    mut client_w: tokio::io::WriteHalf<TcpStream>,
    authority: Arc<rustsec_tls::InterceptionAuthority>,
    upstream: TcpStream,
    request_capture: CapturedRequest,
    parsed: &ParsedRequest,
    started_at: DateTime<Utc>,
    started: Instant,
    connect_elapsed: Duration,
) {
    // Upstream TLS first: failures can still be answered with HTTP errors.
    let upstream_tls =
        if let Some(name) = rustsec_tls::InterceptionAuthority::server_name(&parsed.host) {
            let connector = tokio_rustls::TlsConnector::from(authority.client_config());
            match tokio::time::timeout(
                shared.settings.connect_timeout,
                connector.connect(name, upstream),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    shared.counters.error_inc();
                    let detail = format!("upstream TLS failed: {error}");
                    record_connect_failure(
                        shared,
                        request_capture,
                        parsed,
                        started_at,
                        started,
                        ScopeStatus::InScope,
                        Some(connect_elapsed),
                        detail.clone(),
                    )
                    .await;
                    let _ = client_w.write_all(&generated_response(502, &detail)).await;
                    return;
                }
                Err(_) => {
                    shared.counters.error_inc();
                    let detail = "upstream TLS failed: timed out".to_owned();
                    record_connect_failure(
                        shared,
                        request_capture,
                        parsed,
                        started_at,
                        started,
                        ScopeStatus::InScope,
                        Some(connect_elapsed),
                        detail.clone(),
                    )
                    .await;
                    let _ = client_w.write_all(&generated_response(504, &detail)).await;
                    return;
                }
            }
        } else {
            shared.counters.error_inc();
            let detail = "upstream TLS failed: invalid server name".to_owned();
            record_connect_failure(
                shared,
                request_capture,
                parsed,
                started_at,
                started,
                ScopeStatus::InScope,
                Some(connect_elapsed),
                detail.clone(),
            )
            .await;
            let _ = client_w.write_all(&generated_response(502, &detail)).await;
            return;
        };

    if client_w
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }

    // Bytes already buffered past the CONNECT head are the start of the
    // client's TLS handshake; hand them to the acceptor via PrefixStream.
    let leftover = client_r.buffer().to_vec();
    let client_r_half = client_r.into_inner();
    let prefix_stream = PrefixStream::new(leftover, client_r_half, client_w);
    let acceptor = tokio_rustls::TlsAcceptor::from(authority.server_config_for(&parsed.host));
    let client_tls = match tokio::time::timeout(
        shared.settings.request_timeout,
        acceptor.accept(prefix_stream),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            shared.counters.error_inc();
            record_connect_failure(
                shared,
                request_capture,
                parsed,
                started_at,
                started,
                ScopeStatus::InScope,
                Some(connect_elapsed),
                format!("client TLS handshake failed: {error}"),
            )
            .await;
            return;
        }
        Err(_) => {
            shared.counters.error_inc();
            record_connect_failure(
                shared,
                request_capture,
                parsed,
                started_at,
                started,
                ScopeStatus::InScope,
                Some(connect_elapsed),
                "client TLS handshake failed: timed out".to_owned(),
            )
            .await;
            return;
        }
    };

    let (client_read, mut client_write) = tokio::io::split(client_tls);
    let (up_read, up_write) = tokio::io::split(upstream_tls);
    let mut decrypted_r = BufReader::new(client_read);
    let mut up_r = BufReader::new(up_read);
    let mut up_write = up_write;

    let tunnel = async {
        let mut started_at = started_at;
        let mut started = started;
        let mut connect_timing = Some(connect_elapsed);
        let Some((mut raw2, mut parsed2)) = read_and_parse_head(
            shared,
            cancel,
            &mut decrypted_r,
            &mut client_write,
            started_at,
            started,
        )
        .await
        else {
            return;
        };

        if parsed2.is_connect || !inner_request_matches(parsed, &parsed2) {
            reject_inner_mismatch(
                shared,
                &mut client_write,
                raw2,
                &parsed2,
                started_at,
                started,
                connect_timing,
            )
            .await;
            return;
        }

        loop {
            let mut upstream_reusable = false;
            let mut retryable = false;
            let keep_alive = forward_connected(
                shared,
                cancel,
                &mut decrypted_r,
                &mut client_write,
                &mut up_r,
                &mut up_write,
                raw2,
                &parsed2,
                "https",
                started_at,
                started,
                connect_timing,
                true,
                &mut upstream_reusable,
                false,
                &mut retryable,
            )
            .await;
            if !keep_alive {
                return;
            }
            started_at = Utc::now();
            started = Instant::now();
            connect_timing = None;
            let Some((next_raw, next_parsed)) = read_and_parse_head(
                shared,
                cancel,
                &mut decrypted_r,
                &mut client_write,
                started_at,
                started,
            )
            .await
            else {
                return;
            };
            if next_parsed.is_connect || !inner_request_matches(parsed, &next_parsed) {
                reject_inner_mismatch(
                    shared,
                    &mut client_write,
                    next_raw,
                    &next_parsed,
                    started_at,
                    started,
                    connect_timing,
                )
                .await;
                return;
            }
            raw2 = next_raw;
            parsed2 = next_parsed;
        }
    };
    tunnel.await;
    let _ = client_write.shutdown().await;
}

/// Origin-form inner requests carry no authority port; the CONNECT port
/// governs. Absolute-form inner requests must match host and port.
fn inner_request_matches(connected: &ParsedRequest, inner: &ParsedRequest) -> bool {
    if inner.raw_target.starts_with('/') {
        inner.host == connected.host
    } else {
        inner.host == connected.host && inner.port == connected.port
    }
}

#[allow(clippy::too_many_arguments)]
async fn reject_inner_mismatch<W>(
    shared: &Shared,
    client_w: &mut W,
    raw_head: Vec<u8>,
    inner: &ParsedRequest,
    started_at: DateTime<Utc>,
    started: Instant,
    connect_elapsed: Option<Duration>,
) where
    W: tokio::io::AsyncWrite + Unpin,
{
    shared.counters.error_inc();
    let exchange = build_exchange(
        rustsec_common::RequestId::generate(),
        started_at,
        started,
        ScopeStatus::Unknown,
        &inner.scheme,
        &inner.host,
        inner.port,
        CapturedRequest {
            raw_head,
            method: inner.method.clone(),
            target: inner.origin_form.clone(),
            version: inner.version,
            headers: inner.headers.clone(),
            body: empty_body(),
        },
        None,
        connect_elapsed,
        None,
        0,
        0,
        Some("inner request does not match CONNECT authority".into()),
    );
    enqueue(shared, exchange, None).await;
    let _ = client_w
        .write_all(&generated_response(
            400,
            "inner request does not match CONNECT authority",
        ))
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn record_connect_failure(
    shared: &Shared,
    request_capture: CapturedRequest,
    parsed: &ParsedRequest,
    started_at: DateTime<Utc>,
    started: Instant,
    scope: ScopeStatus,
    connect_elapsed: Option<Duration>,
    error: String,
) {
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
        connect_elapsed,
        None,
        0,
        0,
        Some(error),
    );
    enqueue(shared, exchange, None).await;
}

/// An async stream whose reads first yield `prefix`, then delegate to `reader`;
/// writes delegate to `writer`. Used to hand bytes already buffered past the
/// CONNECT head to the TLS acceptor without losing them.
struct PrefixStream<R, W> {
    reader: tokio::io::Chain<std::io::Cursor<Vec<u8>>, R>,
    writer: W,
}

impl<R, W> PrefixStream<R, W>
where
    R: tokio::io::AsyncRead + Unpin,
{
    fn new(prefix: Vec<u8>, reader: R, writer: W) -> Self {
        use tokio::io::AsyncReadExt as _;
        Self {
            reader: std::io::Cursor::new(prefix).chain(reader),
            writer,
        }
    }
}

impl<R, W> tokio::io::AsyncRead for PrefixStream<R, W>
where
    R: tokio::io::AsyncRead + Unpin,
    W: Unpin,
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<R, W> tokio::io::AsyncWrite for PrefixStream<R, W>
where
    R: Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn forward_websocket<CR, CW, UR, UW>(
    shared: &Shared,
    cancel: &mut watch::Receiver<bool>,
    client_r: &mut BufReader<CR>,
    client_w: &mut CW,
    up_r: &mut BufReader<UR>,
    up_w: &mut UW,
    raw_head: Vec<u8>,
    parsed: &ParsedRequest,
    scheme: &str,
    started_at: DateTime<Utc>,
    started: Instant,
    connect_elapsed: Option<Duration>,
) where
    CR: tokio::io::AsyncRead + Unpin,
    CW: tokio::io::AsyncWrite + Unpin,
    UR: tokio::io::AsyncRead + Unpin,
    UW: tokio::io::AsyncWrite + Unpin,
{
    let exchange_id = rustsec_common::RequestId::generate();
    let captured_request = CapturedRequest {
        raw_head: raw_head.clone(),
        method: parsed.method.clone(),
        target: parsed.origin_form.clone(),
        version: parsed.version,
        headers: parsed.headers.clone(),
        body: empty_body(),
    };
    let request_timeout = shared.settings.request_timeout;

    // Handshake request with WS headers preserved.
    let request_head =
        serialize_websocket_request_head(&parsed.method, &parsed.origin_form, &parsed.headers);
    if tokio::time::timeout(request_timeout, up_w.write_all(&request_head))
        .await
        .is_err()
    {
        shared.counters.error_inc();
        let exchange = build_exchange(
            exchange_id,
            started_at,
            started,
            ScopeStatus::InScope,
            scheme,
            &parsed.host,
            parsed.port,
            captured_request,
            None,
            connect_elapsed,
            None,
            0,
            0,
            Some("send failed: write timed out".into()),
        );
        enqueue(shared, exchange, None).await;
        return;
    }

    // Response head: accept 101 for WS, skip other 1xx interim, anything
    // else is a regular HTTP response handled below.
    let ttfb_start = Instant::now();
    let (resp_raw, parsed_resp) = loop {
        let read =
            tokio::time::timeout(request_timeout, read_head(&mut *up_r, MAX_HEAD_BYTES)).await;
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
                shared.counters.error_inc();
                let exchange = build_exchange(
                    exchange_id,
                    started_at,
                    started,
                    ScopeStatus::InScope,
                    scheme,
                    &parsed.host,
                    parsed.port,
                    captured_request,
                    Some(partial),
                    connect_elapsed,
                    None,
                    0,
                    0,
                    Some("malformed upstream response".into()),
                );
                enqueue(shared, exchange, None).await;
                let _ = client_w
                    .write_all(&generated_response(502, "malformed upstream response"))
                    .await;
                return;
            }
            Ok(Err(_)) => {
                shared.counters.error_inc();
                let exchange = build_exchange(
                    exchange_id,
                    started_at,
                    started,
                    ScopeStatus::InScope,
                    scheme,
                    &parsed.host,
                    parsed.port,
                    captured_request,
                    None,
                    connect_elapsed,
                    None,
                    0,
                    0,
                    Some("response read failed".into()),
                );
                enqueue(shared, exchange, None).await;
                return;
            }
            Err(_) => {
                shared.counters.error_inc();
                let exchange = build_exchange(
                    exchange_id,
                    started_at,
                    started,
                    ScopeStatus::InScope,
                    scheme,
                    &parsed.host,
                    parsed.port,
                    captured_request,
                    None,
                    connect_elapsed,
                    None,
                    0,
                    0,
                    Some("response head timed out".into()),
                );
                enqueue(shared, exchange, None).await;
                let _ = client_w
                    .write_all(&generated_response(504, "upstream timeout"))
                    .await;
                return;
            }
        };
        match parse_response(&raw, &parsed.method, true) {
            Ok(resp) if resp.status == 101 => break (raw, resp),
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
                shared.counters.error_inc();
                let exchange = build_exchange(
                    exchange_id,
                    started_at,
                    started,
                    ScopeStatus::InScope,
                    scheme,
                    &parsed.host,
                    parsed.port,
                    captured_request,
                    Some(partial),
                    connect_elapsed,
                    None,
                    0,
                    0,
                    Some("malformed upstream response".into()),
                );
                enqueue(shared, exchange, None).await;
                let _ = client_w
                    .write_all(&generated_response(502, "malformed upstream response"))
                    .await;
                return;
            }
        }
    };
    let ttfb = ttfb_start.elapsed();

    if parsed_resp.status != 101 {
        // Origin declined the upgrade: relay as a regular HTTP response.
        let response_head = serialize_response_head(
            parsed_resp.status,
            parsed_resp.version,
            &parsed_resp.headers,
            ConnectionMode::Close,
        );
        if client_w.write_all(&response_head).await.is_err() {
            shared.counters.error_inc();
            return;
        }
        let mut resp_capture = BodyCapture::new(shared.settings.capture_limit);
        let mut error: Option<String> = None;
        match relay_body(
            &mut *up_r,
            &mut *client_w,
            &parsed_resp.framing,
            &mut resp_capture,
            Some(request_timeout),
        )
        .await
        {
            Ok(n) => shared.counters.add_bytes_down(n),
            Err(relay_error) => {
                shared.counters.error_inc();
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
        let exchange = build_exchange(
            exchange_id,
            started_at,
            started,
            ScopeStatus::InScope,
            scheme,
            &parsed.host,
            parsed.port,
            captured_request,
            Some(response),
            connect_elapsed,
            Some(ttfb),
            0,
            0,
            error,
        );
        enqueue(shared, exchange, None).await;
        return;
    }

    // 101: send the handshake response preserving WS headers, persist the
    // exchange row now so frame rows can reference it, then relay frames.
    let response_head =
        serialize_websocket_response_head(101, parsed_resp.version, &parsed_resp.headers);
    if client_w.write_all(&response_head).await.is_err() {
        shared.counters.error_inc();
        return;
    }
    let initial = build_exchange(
        exchange_id,
        started_at,
        started,
        ScopeStatus::InScope,
        scheme,
        &parsed.host,
        parsed.port,
        captured_request,
        Some(CapturedResponse {
            raw_head: resp_raw,
            status: Some(101),
            version: Some(parsed_resp.version),
            headers: parsed_resp.headers,
            body: empty_body(),
        }),
        connect_elapsed,
        Some(ttfb),
        0,
        0,
        None,
    );
    if let Err(error) = shared.store.insert_exchange(&initial).await {
        shared.counters.storage_error_inc();
        tracing::warn!(%error, "failed to store websocket handshake exchange");
        return;
    }

    let up_fut = relay_frames(
        client_r,
        up_w,
        rustsec_common::WsDirection::Client,
        &shared.store,
        exchange_id,
        &shared.counters,
    );
    let down_fut = relay_frames(
        up_r,
        client_w,
        rustsec_common::WsDirection::Server,
        &shared.store,
        exchange_id,
        &shared.counters,
    );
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
    shared.counters.add_bytes_up(up_count);
    shared.counters.add_bytes_down(down_count);
    let error = if cancelled { Some(STOPPED_ERROR) } else { None };
    if let Err(store_error) = shared
        .store
        .update_exchange_completion(exchange_id, started.elapsed(), up_count, down_count, error)
        .await
    {
        shared.counters.storage_error_inc();
        tracing::warn!(%store_error, "failed to finalize websocket exchange");
    }
    shared
        .events
        .emit(rustsec_event_system::AppEvent::ExchangeCaptured {
            project_id: shared.project_id,
            summary: initial.summary(),
        });
}

/// Relays WebSocket frames in one direction, recording metadata per frame
/// and streaming payloads verbatim. Returns payload bytes relayed.
async fn relay_frames<R, W>(
    reader: &mut R,
    writer: &mut W,
    direction: rustsec_common::WsDirection,
    store: &rustsec_storage::ProjectStore,
    exchange_id: rustsec_common::RequestId,
    counters: &Arc<ProxyCounters>,
) -> u64
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt as _;

    let mut total = 0u64;
    let mut header = [0u8; 2];
    loop {
        if reader.read_exact(&mut header).await.is_err() {
            break;
        }
        let fin = header[0] & 0x80 != 0;
        let opcode = header[0] & 0x0f;
        let masked = header[1] & 0x80 != 0;
        let len7 = u64::from(header[1] & 0x7f);
        let mut prefix = vec![header[0], header[1]];
        let payload_len = match len7 {
            126 => {
                let mut ext = [0u8; 2];
                if reader.read_exact(&mut ext).await.is_err() {
                    break;
                }
                prefix.extend_from_slice(&ext);
                u64::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                if reader.read_exact(&mut ext).await.is_err() {
                    break;
                }
                prefix.extend_from_slice(&ext);
                u64::from_be_bytes(ext)
            }
            len => len,
        };
        if masked {
            let mut mask = [0u8; 4];
            if reader.read_exact(&mut mask).await.is_err() {
                break;
            }
            prefix.extend_from_slice(&mask);
        }
        if writer.write_all(&prefix).await.is_err() {
            break;
        }
        let frame = rustsec_common::NewWsFrame {
            exchange_id,
            direction,
            opcode,
            payload_len,
            masked,
            fin,
        };
        if let Err(error) = store.insert_ws_frame(&frame).await {
            counters.storage_error_inc();
            tracing::warn!(%error, "failed to store websocket frame metadata");
        }
        let mut remaining = payload_len;
        let mut failed = false;
        while remaining > 0 {
            let want = usize::try_from(remaining.min(16 * 1024)).unwrap_or(16 * 1024);
            let mut chunk = vec![0u8; want];
            if reader.read_exact(&mut chunk).await.is_err()
                || writer.write_all(&chunk).await.is_err()
            {
                failed = true;
                break;
            }
            total += want as u64;
            remaining -= want as u64;
        }
        if failed {
            break;
        }
    }
    let _ = writer.shutdown().await;
    total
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

pub(crate) fn connect_failure_parts(failure: &ConnectFailure) -> (u16, String, ScopeStatus) {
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
    client_r: &mut BufReader<CR>,
    client_w: &mut CW,
    raw_head: Vec<u8>,
    parsed: &ParsedRequest,
    started_at: DateTime<Utc>,
    started: Instant,
) -> bool
where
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
        return false;
    }

    let request_intercept_enabled = shared.intercept.settings().requests;
    let mut retried = false;
    loop {
        let checked_out = if retried {
            None
        } else {
            shared
                .upstream_pool
                .checkout(&parsed.host, parsed.port, &snapshot)
        };
        let from_pool = checked_out.is_some();
        let (upstream, connect_elapsed) = if let Some(stream) = checked_out {
            (stream, None)
        } else {
            match resolve_and_connect(
                &parsed.host,
                parsed.port,
                &snapshot,
                shared.settings.connect_timeout,
            )
            .await
            {
                Ok((stream, elapsed)) => (stream, Some(elapsed)),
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
                        Some(detail.clone()),
                    );
                    enqueue(shared, exchange, None).await;
                    let _ = client_w
                        .write_all(&generated_response(status, &detail))
                        .await;
                    return false;
                }
            }
        };

        let (up_read_half, mut up_w) = tokio::io::split(upstream);
        let mut up_r = BufReader::new(up_read_half);
        let mut upstream_reusable = false;
        let mut retryable = false;
        let allow_retry = from_pool
            && !retried
            && parsed.framing == BodyFraming::None
            && is_idempotent_method(&parsed.method)
            && !parsed.expect_continue
            && !request_intercept_enabled
            && !*cancel.borrow();
        let client_keep_alive = forward_connected(
            shared,
            cancel,
            client_r,
            client_w,
            &mut up_r,
            &mut up_w,
            raw_head.clone(),
            parsed,
            &parsed.scheme,
            started_at,
            started,
            connect_elapsed,
            true,
            &mut upstream_reusable,
            allow_retry,
            &mut retryable,
        )
        .await;
        if retryable {
            retried = true;
            continue;
        }
        if upstream_reusable && up_r.buffer().is_empty() {
            let stream = up_r.into_inner().unsplit(up_w);
            shared
                .upstream_pool
                .release(&parsed.host, parsed.port, stream);
        }
        return client_keep_alive;
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn forward_connected<CR, CW, UR, UW>(
    shared: &Shared,
    cancel: &mut watch::Receiver<bool>,
    client_r: &mut BufReader<CR>,
    client_w: &mut CW,
    up_r: &mut BufReader<UR>,
    up_w: &mut UW,
    raw_head: Vec<u8>,
    parsed: &ParsedRequest,
    scheme: &str,
    started_at: DateTime<Utc>,
    started: Instant,
    connect_elapsed: Option<Duration>,
    upstream_keep_alive: bool,
    upstream_reusable: &mut bool,
    allow_retry: bool,
    retryable: &mut bool,
) -> bool
where
    CR: tokio::io::AsyncRead + Unpin,
    CW: tokio::io::AsyncWrite + Unpin,
    UR: tokio::io::AsyncRead + Unpin,
    UW: tokio::io::AsyncWrite + Unpin,
{
    if parsed.websocket_upgrade
        && parsed.method == "GET"
        && matches!(parsed.framing, BodyFraming::None)
    {
        forward_websocket(
            shared,
            cancel,
            client_r,
            client_w,
            up_r,
            up_w,
            raw_head,
            parsed,
            scheme,
            started_at,
            started,
            connect_elapsed,
        )
        .await;
        return false;
    }

    let exchange_id = rustsec_common::RequestId::generate();
    let config = shared.intercept.settings();
    let request_timeout = shared.settings.request_timeout;
    let client_request_keep_alive =
        parsed.version == HttpVersion::Http11 && !connection_has_token(&parsed.headers, "close");
    let upstream_connection = if upstream_keep_alive {
        ConnectionMode::KeepAlive
    } else {
        ConnectionMode::Close
    };
    let mut req_capture = BodyCapture::new(shared.settings.capture_limit);
    let mut resp_capture = BodyCapture::new(shared.settings.capture_limit);
    let mut bytes_sent = 0u64;
    let mut bytes_received = 0u64;

    let mut request_headers = parsed.headers.clone();
    apply_header_rules(&mut request_headers, InterceptDirection::Request, &config);
    let mut captured_request = CapturedRequest {
        raw_head: raw_head.clone(),
        method: parsed.method.clone(),
        target: parsed.origin_form.clone(),
        version: parsed.version,
        headers: request_headers.clone(),
        body: empty_body(),
    };

    macro_rules! finish {
        ($response:expr, $error:expr, $ttfb:expr) => {{
            captured_request.body = req_capture.finish();
            let exchange = build_exchange(
                exchange_id,
                started_at,
                started,
                ScopeStatus::InScope,
                scheme,
                &parsed.host,
                parsed.port,
                captured_request.clone(),
                $response,
                connect_elapsed,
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
            return false;
        }
        acquired = shared.capture_sem.clone().acquire_owned() => {
            if let Ok(permit) = acquired {
                permit
            } else {
                let exchange = finish!(None, Some(STOPPED_ERROR.to_owned()), None);
                enqueue(shared, exchange, None).await;
                return false;
            }
        }
    };

    let request_intercept = config.requests;
    let request_body_rules = body_rules_enabled(&config, InterceptDirection::Request);
    let mut request_body: Option<Vec<u8>> = None;
    let mut request_overflow: Option<(Vec<u8>, Vec<u8>)> = None;
    if request_intercept || request_body_rules {
        let read = read_interceptable_body(
            client_r,
            &parsed.framing,
            config.max_body_bytes,
            Some(request_timeout),
        );
        tokio::pin!(read);
        let buffered = tokio::select! {
            biased;
            () = wait_cancel(cancel) => {
                let exchange = finish!(None, Some(STOPPED_ERROR.to_owned()), None);
                enqueue(shared, exchange, Some(permit)).await;
                return false;
            }
            result = &mut read => match result {
                Ok(buffered) => buffered,
                Err(error) => {
                    shared.counters.error_inc();
                    let timed_out = error.kind() == std::io::ErrorKind::TimedOut;
                    let exchange = finish!(None, Some(format!("request relay failed: {error}")), None);
                    enqueue(shared, exchange, Some(permit)).await;
                    if timed_out {
                        let _ = client_w
                            .write_all(&generated_response(504, "request timed out"))
                            .await;
                    }
                    return false;
                }
            },
        };
        match buffered {
            BufferedBody::Complete(body) => request_body = Some(body),
            BufferedBody::Overflow {
                decoded,
                pending_line,
            } => {
                warn_unbuffered(
                    shared,
                    "request",
                    request_intercept,
                    request_body_rules,
                    OVERSIZED_BODY,
                );
                request_overflow = Some((decoded, pending_line));
            }
            BufferedBody::TooLarge | BufferedBody::Unsupported => {
                warn_unbuffered(
                    shared,
                    "request",
                    request_intercept,
                    request_body_rules,
                    OVERSIZED_BODY,
                );
            }
        }
    }

    if let Some(mut body) = request_body {
        if request_body_rules
            && apply_body_rules(&mut body, InterceptDirection::Request, &config).is_err()
        {
            warn(
                shared,
                "request body rewrite skipped: the rewritten body exceeds the interception limit",
            );
        }

        if request_intercept {
            let pending = PendingIntercept {
                id: exchange_id,
                stage: InterceptStage::Request,
                scheme: scheme.to_owned(),
                host: parsed.host.clone(),
                port: parsed.port,
                method: parsed.method.clone(),
                target: parsed.origin_form.clone(),
                status: None,
                headers: request_headers.clone(),
                body: body.clone(),
            };
            match shared.intercept.ask(pending, cancel.clone()).await {
                Some(InterceptAction::Forward(edit)) => {
                    match normalize_request_edit(&edit, config.max_body_bytes) {
                        Ok((method, target, headers, edited_body)) => {
                            captured_request.method = method;
                            captured_request.target = target;
                            request_headers = headers;
                            body = edited_body;
                        }
                        Err(error) => {
                            shared.counters.error_inc();
                            let exchange = finish!(
                                None,
                                Some(format!("invalid interception edit: {error}")),
                                None
                            );
                            enqueue(shared, exchange, Some(permit)).await;
                            let _ = client_w
                                .write_all(&generated_response(502, "invalid interception edit"))
                                .await;
                            return false;
                        }
                    }
                }
                Some(InterceptAction::Drop) => {
                    shared.counters.blocked_inc();
                    req_capture.push(&body);
                    let exchange = finish!(None, Some("dropped by operator".into()), None);
                    enqueue(shared, exchange, Some(permit)).await;
                    let _ = client_w
                        .write_all(&generated_response(403, "request dropped by operator"))
                        .await;
                    return false;
                }
                None => {
                    let exchange = finish!(None, Some(STOPPED_ERROR.to_owned()), None);
                    enqueue(shared, exchange, Some(permit)).await;
                    return false;
                }
            }
        }

        request_headers = set_content_length(request_headers, body.len());
        captured_request.headers = request_headers.clone();
        let head = serialize_request_head(
            &captured_request.method,
            &captured_request.target,
            parsed.version,
            &request_headers,
            upstream_connection,
        );
        captured_request.raw_head = head.clone();
        if up_w.write_all(&head).await.is_err() {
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
            return false;
        }
        if up_w.write_all(&body).await.is_err() {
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
            return false;
        }
        let _ = up_w.flush().await;
        req_capture.push(&body);
        bytes_sent = u64::try_from(body.len()).unwrap_or(u64::MAX);
        shared.counters.add_bytes_up(bytes_sent);
    } else {
        let request_head = serialize_request_head(
            &parsed.method,
            &parsed.origin_form,
            parsed.version,
            &request_headers,
            upstream_connection,
        );
        captured_request.headers = request_headers;
        if up_w.write_all(&request_head).await.is_err() {
            shared.counters.error_inc();
            let exchange = finish!(
                None,
                Some("connect failed: upstream closed".to_owned()),
                None
            );
            enqueue(shared, exchange, Some(permit)).await;
            if allow_retry {
                *retryable = true;
                return false;
            }
            let _ = client_w
                .write_all(&generated_response(502, "connect failed: upstream closed"))
                .await;
            return false;
        }

        // Relay the request body.
        let outcome = {
            let relay_req = async {
                match request_overflow.as_ref() {
                    Some((decoded, pending_line)) => {
                        relay_chunked_overflow(
                            client_r,
                            up_w,
                            decoded,
                            pending_line,
                            &mut req_capture,
                            Some(request_timeout),
                        )
                        .await
                    }
                    None => {
                        relay_body(
                            client_r,
                            up_w,
                            &parsed.framing,
                            &mut req_capture,
                            Some(request_timeout),
                        )
                        .await
                    }
                }
            };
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
                return false;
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
                return false;
            }
        }
        shared.counters.add_bytes_up(bytes_sent);
    }

    // Read the response head, skipping interim 1xx.
    let ttfb_start = Instant::now();
    let (resp_raw, parsed_resp) = loop {
        let read = tokio::time::timeout(request_timeout, read_head(up_r, MAX_HEAD_BYTES));
        let raw_result = tokio::select! {
            biased;
            () = wait_cancel(cancel) => {
                let exchange = finish!(None, Some(STOPPED_ERROR.to_owned()), None);
                enqueue(shared, exchange, Some(permit)).await;
                return false;
            }
            result = read => result,
        };
        let raw = match raw_result {
            Ok(Ok(raw)) => raw,
            Ok(Err(HttpError::Incomplete(raw))) => {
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
                if allow_retry {
                    *retryable = true;
                    return false;
                }
                let _ = client_w
                    .write_all(&generated_response(502, "malformed upstream response"))
                    .await;
                return false;
            }
            Ok(Err(HttpError::TooLarge(raw))) => {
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
                return false;
            }
            Ok(Err(_)) => {
                shared.counters.error_inc();
                let exchange =
                    finish!(None, Some("upstream response read failed".to_owned()), None);
                enqueue(shared, exchange, Some(permit)).await;
                if allow_retry {
                    *retryable = true;
                    return false;
                }
                let _ = client_w
                    .write_all(&generated_response(502, "upstream response read failed"))
                    .await;
                return false;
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
                return false;
            }
        };
        match parse_response(&raw, &parsed.method, parsed.websocket_upgrade) {
            Ok(resp) if resp.status == 101 => break (raw, resp),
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
                return false;
            }
        }
    };
    let ttfb = ttfb_start.elapsed();

    let upstream_response_reusable = parsed_resp.status != 101
        && parsed_resp.framing != BodyFraming::CloseDelimited
        && !connection_has_token(&parsed_resp.headers, "close")
        && (parsed_resp.version == HttpVersion::Http11
            || connection_has_token(&parsed_resp.headers, "keep-alive"));
    let can_keep_client = client_request_keep_alive
        && parsed_resp.status != 101
        && (!upstream_keep_alive || upstream_response_reusable);

    let mut response_headers = parsed_resp.headers.clone();
    apply_header_rules(&mut response_headers, InterceptDirection::Response, &config);
    let response_intercept = config.responses;
    let response_body_rules = body_rules_enabled(&config, InterceptDirection::Response);
    let mut response_body: Option<Vec<u8>> = None;
    let mut response_overflow: Option<(Vec<u8>, Vec<u8>)> = None;
    if response_intercept || response_body_rules {
        let read = read_interceptable_body(
            up_r,
            &parsed_resp.framing,
            config.max_body_bytes,
            Some(request_timeout),
        );
        tokio::pin!(read);
        let buffered = tokio::select! {
            biased;
            () = wait_cancel(cancel) => {
                let exchange = finish!(None, Some(STOPPED_ERROR.to_owned()), None);
                enqueue(shared, exchange, Some(permit)).await;
                return false;
            }
            result = &mut read => match result {
                Ok(buffered) => buffered,
                Err(error) => {
                    shared.counters.error_inc();
                    let exchange = finish!(
                        None,
                        Some(format!("response relay failed: {error}")),
                        Some(ttfb)
                    );
                    enqueue(shared, exchange, Some(permit)).await;
                    let _ = client_w
                        .write_all(&generated_response(502, "response relay failed"))
                        .await;
                    return false;
                }
            },
        };
        match buffered {
            BufferedBody::Complete(body) => response_body = Some(body),
            BufferedBody::Overflow {
                decoded,
                pending_line,
            } => {
                warn_unbuffered(
                    shared,
                    "response",
                    response_intercept,
                    response_body_rules,
                    OVERSIZED_BODY,
                );
                response_overflow = Some((decoded, pending_line));
            }
            BufferedBody::TooLarge => {
                warn_unbuffered(
                    shared,
                    "response",
                    response_intercept,
                    response_body_rules,
                    OVERSIZED_BODY,
                );
            }
            BufferedBody::Unsupported => {
                warn_unbuffered(
                    shared,
                    "response",
                    response_intercept,
                    response_body_rules,
                    CLOSE_DELIMITED_BODY,
                );
            }
        }
    }

    if let Some(mut body) = response_body {
        if response_body_rules
            && apply_body_rules(&mut body, InterceptDirection::Response, &config).is_err()
        {
            warn(
                shared,
                "response body rewrite skipped: the rewritten body exceeds the interception limit",
            );
        }

        let mut status = parsed_resp.status;
        if response_intercept {
            let pending = PendingIntercept {
                id: exchange_id,
                stage: InterceptStage::Response,
                scheme: scheme.to_owned(),
                host: parsed.host.clone(),
                port: parsed.port,
                method: parsed.method.clone(),
                target: parsed.origin_form.clone(),
                status: Some(status),
                headers: response_headers.clone(),
                body: body.clone(),
            };
            match shared.intercept.ask(pending, cancel.clone()).await {
                Some(InterceptAction::Forward(edit)) => {
                    match normalize_response_edit(&edit, &parsed.method, config.max_body_bytes) {
                        Ok((edited_status, headers, edited_body)) => {
                            status = edited_status;
                            response_headers = headers;
                            body = edited_body;
                        }
                        Err(error) => {
                            shared.counters.error_inc();
                            let exchange = finish!(
                                None,
                                Some(format!("invalid interception edit: {error}")),
                                Some(ttfb)
                            );
                            enqueue(shared, exchange, Some(permit)).await;
                            let _ = client_w
                                .write_all(&generated_response(502, "invalid interception edit"))
                                .await;
                            return false;
                        }
                    }
                }
                Some(InterceptAction::Drop) => {
                    resp_capture.push(&body);
                    let captured = CapturedResponse {
                        raw_head: resp_raw,
                        status: Some(status),
                        version: Some(parsed_resp.version),
                        headers: response_headers,
                        body: resp_capture.finish(),
                    };
                    let exchange = finish!(
                        Some(captured),
                        Some("response dropped by operator".into()),
                        Some(ttfb)
                    );
                    enqueue(shared, exchange, Some(permit)).await;
                    return false;
                }
                None => {
                    let exchange = finish!(None, Some(STOPPED_ERROR.to_owned()), Some(ttfb));
                    enqueue(shared, exchange, Some(permit)).await;
                    return false;
                }
            }
        }

        let keep_alive = can_keep_client;
        let response_connection = if keep_alive {
            ConnectionMode::KeepAlive
        } else {
            ConnectionMode::Close
        };
        response_headers = set_content_length(response_headers, body.len());
        let head = serialize_response_head(
            status,
            parsed_resp.version,
            &response_headers,
            response_connection,
        );
        if client_w.write_all(&head).await.is_err() {
            shared.counters.error_inc();
            let captured = CapturedResponse {
                raw_head: head,
                status: Some(status),
                version: Some(parsed_resp.version),
                headers: response_headers,
                body: empty_body(),
            };
            let exchange = finish!(
                Some(captured),
                Some("client disconnected".to_owned()),
                Some(ttfb)
            );
            enqueue(shared, exchange, Some(permit)).await;
            return false;
        }
        if client_w.write_all(&body).await.is_err() {
            shared.counters.error_inc();
            resp_capture.push(&body);
            let captured = CapturedResponse {
                raw_head: head,
                status: Some(status),
                version: Some(parsed_resp.version),
                headers: response_headers,
                body: resp_capture.finish(),
            };
            let exchange = finish!(
                Some(captured),
                Some("client disconnected".to_owned()),
                Some(ttfb)
            );
            enqueue(shared, exchange, Some(permit)).await;
            return false;
        }
        let _ = client_w.flush().await;
        resp_capture.push(&body);
        bytes_received = u64::try_from(body.len()).unwrap_or(u64::MAX);
        shared.counters.add_bytes_down(bytes_received);
        let captured_response = CapturedResponse {
            raw_head: head,
            status: Some(status),
            version: Some(parsed_resp.version),
            headers: response_headers,
            body: resp_capture.finish(),
        };
        let exchange = finish!(Some(captured_response), None, Some(ttfb));
        enqueue(shared, exchange, Some(permit)).await;
        *upstream_reusable = upstream_response_reusable;
        return keep_alive;
    }

    let keep_alive = can_keep_client && parsed_resp.framing != BodyFraming::CloseDelimited;
    let response_connection = if keep_alive {
        ConnectionMode::KeepAlive
    } else {
        ConnectionMode::Close
    };
    let response_head = serialize_response_head(
        parsed_resp.status,
        parsed_resp.version,
        &response_headers,
        response_connection,
    );
    if client_w.write_all(&response_head).await.is_err() {
        shared.counters.error_inc();
        let captured = CapturedResponse {
            raw_head: resp_raw,
            status: Some(parsed_resp.status),
            version: Some(parsed_resp.version),
            headers: response_headers,
            body: empty_body(),
        };
        let exchange = finish!(
            Some(captured),
            Some("client disconnected".to_owned()),
            Some(ttfb)
        );
        enqueue(shared, exchange, Some(permit)).await;
        return false;
    }

    let mut relay_error: Option<String> = None;
    {
        let relay_resp = async {
            match response_overflow.as_ref() {
                Some((decoded, pending_line)) => {
                    relay_chunked_overflow(
                        up_r,
                        &mut *client_w,
                        decoded,
                        pending_line,
                        &mut resp_capture,
                        Some(request_timeout),
                    )
                    .await
                }
                None => {
                    relay_body(
                        up_r,
                        &mut *client_w,
                        &parsed_resp.framing,
                        &mut resp_capture,
                        Some(request_timeout),
                    )
                    .await
                }
            }
        };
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
        raw_head: response_head,
        status: Some(parsed_resp.status),
        version: Some(parsed_resp.version),
        headers: response_headers,
        body: resp_capture.finish(),
    };
    let keep_alive = keep_alive && relay_error.is_none();
    *upstream_reusable = upstream_response_reusable && relay_error.is_none();
    let exchange = finish!(Some(captured_response), relay_error, Some(ttfb));
    enqueue(shared, exchange, Some(permit)).await;
    keep_alive
}
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prefix_stream_yields_leftover_bytes_first() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (held, mut peer) = tokio::io::duplex(1024);
        peer.write_all(b"CD").await.unwrap();
        let mut stream = super::PrefixStream::new(b"AB".to_vec(), held, tokio::io::sink());
        let mut out = [0u8; 4];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ABCD");
    }

    #[test]
    fn generated_response_has_no_fingerprint() {
        let response = generated_response(403, "out of scope");
        assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
        assert!(response.windows(9).all(|w| w != b"Server: "));
    }
}
