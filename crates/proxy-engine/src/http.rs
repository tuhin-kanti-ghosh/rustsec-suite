use std::collections::HashSet;

use rustsec_common::{HeaderField, HttpVersion, normalize_host};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

pub(crate) const MAX_HEAD_BYTES: usize = 64 * 1024;
pub(crate) const MAX_HEADERS: usize = 200;

#[derive(Debug, thiserror::Error)]
pub(crate) enum HttpError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("head exceeds size limit")]
    TooLarge(Vec<u8>),
    #[error("incomplete head")]
    Incomplete(Vec<u8>),
    #[error("malformed http: {0}")]
    Message(String),
    #[error("host header does not match authority")]
    HostMismatch,
    #[error("unsupported scheme")]
    UnsupportedScheme,
    #[error("unsupported http version")]
    UnsupportedVersion,
    #[error("upgrade response")]
    UpgradeResponse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BodyFraming {
    None,
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

// Independent protocol flags (connect/upgrade/expect/ws) are clearer as
// separate bools than a bitflags conversion at every call site.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedRequest {
    pub method: String,
    pub version: HttpVersion,
    pub headers: Vec<HeaderField>,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Origin-form forwarded upstream; the authority form for CONNECT.
    pub origin_form: String,
    /// Target exactly as received.
    pub raw_target: String,
    pub framing: BodyFraming,
    pub is_connect: bool,
    pub websocket_upgrade: bool,
    pub expect_continue: bool,
    pub upgrade: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedResponse {
    pub status: u16,
    pub version: HttpVersion,
    pub headers: Vec<HeaderField>,
    pub framing: BodyFraming,
}

pub(crate) async fn read_head<R>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, HttpError>
where
    R: AsyncBufRead + Unpin,
{
    let mut raw: Vec<u8> = Vec::new();
    let mut carry: Vec<u8> = Vec::new();
    loop {
        let buf = reader.fill_buf().await.map_err(HttpError::Io)?;
        if buf.is_empty() {
            return Err(HttpError::Incomplete(raw));
        }
        let mut combined = carry.clone();
        combined.extend_from_slice(buf);
        if let Some(pos) = find_head_end(&combined) {
            let end = pos + 4;
            let from_buf = end.saturating_sub(carry.len()).min(buf.len());
            raw.extend_from_slice(&combined[carry.len()..end]);
            reader.consume(from_buf);
            if raw.len() > max_bytes {
                return Err(HttpError::TooLarge(raw));
            }
            return Ok(raw);
        }
        raw.extend_from_slice(buf);
        let consumed = buf.len();
        carry = raw
            .get(raw.len().saturating_sub(3)..)
            .unwrap_or_default()
            .to_vec();
        reader.consume(consumed);
        if raw.len() > max_bytes {
            return Err(HttpError::TooLarge(raw));
        }
    }
}

fn find_head_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn to_version(version: u8) -> Result<HttpVersion, HttpError> {
    match version {
        0 => Ok(HttpVersion::Http10),
        1 => Ok(HttpVersion::Http11),
        _ => Err(HttpError::UnsupportedVersion),
    }
}

fn scan_head(raw: &[u8]) -> Result<(), HttpError> {
    // Obs-fold: a header continuation line starts with SP/TAB.
    let text = String::from_utf8_lossy(raw);
    for line in text.lines().skip(1) {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpError::Message("obs-fold header".into()));
        }
    }
    if raw
        .iter()
        .any(|&b| (b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t')) || b == 0x7f)
    {
        return Err(HttpError::Message("control character in head".into()));
    }
    Ok(())
}

fn convert_headers(headers: &[httparse::Header<'_>]) -> Vec<HeaderField> {
    headers
        .iter()
        .map(|header| HeaderField {
            name: header.name.to_owned(),
            value: header.value.to_vec(),
        })
        .collect()
}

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

fn connection_tokens(headers: &[HeaderField]) -> HashSet<String> {
    let mut tokens = HashSet::new();
    for value in header_values(headers, "connection") {
        for token in String::from_utf8_lossy(value).split(',') {
            let token = token.trim().to_ascii_lowercase();
            if !token.is_empty() {
                tokens.insert(token);
            }
        }
    }
    tokens
}

pub(crate) fn connection_has_token(headers: &[HeaderField], token: &str) -> bool {
    connection_tokens(headers).contains(&token.to_ascii_lowercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionMode {
    Close,
    KeepAlive,
}

impl ConnectionMode {
    fn header_line(self) -> &'static [u8] {
        match self {
            Self::Close => b"Connection: close\r\n",
            Self::KeepAlive => b"Connection: keep-alive\r\n",
        }
    }
}

fn parse_authority(value: &str, default_port: Option<u16>) -> Result<(String, u16), HttpError> {
    let value = value.trim();
    if value.is_empty() || value.contains('@') || value.chars().any(char::is_whitespace) {
        return Err(HttpError::Message("invalid authority".into()));
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(HttpError::Message("invalid authority".into()));
        };
        let host = &rest[..close];
        let suffix = &rest[close + 1..];
        let port = if suffix.is_empty() {
            default_port
        } else {
            let port = suffix
                .strip_prefix(':')
                .ok_or_else(|| HttpError::Message("invalid authority".into()))?;
            Some(parse_port(port)?)
        };
        (host.to_owned(), port)
    } else if value.matches(':').count() == 1 {
        let (host, port) = value.split_once(':').unwrap_or_default();
        (host.to_owned(), Some(parse_port(port)?))
    } else if value.contains(':') {
        return Err(HttpError::Message("unbracketed IPv6 authority".into()));
    } else {
        (value.to_owned(), default_port)
    };
    let port = port.ok_or_else(|| HttpError::Message("missing port".into()))?;
    let host = normalize_host(&host);
    if host.is_empty() {
        return Err(HttpError::Message("empty host".into()));
    }
    Ok((host, port))
}

fn parse_port(value: &str) -> Result<u16, HttpError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpError::Message("invalid port".into()));
    }
    match value.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(HttpError::Message("invalid port".into())),
    }
}

fn request_framing(headers: &[HeaderField]) -> Result<BodyFraming, HttpError> {
    let cls = header_values(headers, "content-length");
    let tes = header_values(headers, "transfer-encoding");
    if cls.len() > 1 {
        return Err(HttpError::Message("duplicate content-length".into()));
    }
    if tes.len() > 1 {
        return Err(HttpError::Message("duplicate transfer-encoding".into()));
    }
    if !cls.is_empty() && !tes.is_empty() {
        return Err(HttpError::Message(
            "content-length with transfer-encoding".into(),
        ));
    }
    if let Some(te) = tes.first() {
        let text = String::from_utf8_lossy(te).trim().to_owned();
        if !text.eq_ignore_ascii_case("chunked") {
            return Err(HttpError::Message("unsupported transfer-encoding".into()));
        }
        return Ok(BodyFraming::Chunked);
    }
    if let Some(cl) = cls.first() {
        let text = String::from_utf8_lossy(cl).trim().to_owned();
        let rest = text.strip_prefix('+').unwrap_or(&text);
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpError::Message("invalid content-length".into()));
        }
        let len: u64 = rest
            .parse()
            .map_err(|_| HttpError::Message("invalid content-length".into()))?;
        return Ok(BodyFraming::ContentLength(len));
    }
    Ok(BodyFraming::None)
}

pub(crate) fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_request(raw: &[u8]) -> Result<ParsedRequest, HttpError> {
    if raw.len() > MAX_HEAD_BYTES {
        return Err(HttpError::TooLarge(raw.to_vec()));
    }
    scan_head(raw)?;
    let mut header_buf = [httparse::Header {
        name: "",
        value: b"",
    }; MAX_HEADERS];
    let mut parsed = httparse::Request::new(&mut header_buf);
    let status = parsed
        .parse(raw)
        .map_err(|error| HttpError::Message(format!("bad request head: {error}")))?;
    let httparse::Status::Complete(_) = status else {
        return Err(HttpError::Incomplete(raw.to_vec()));
    };
    let req = parsed;
    let method = req
        .method
        .ok_or_else(|| HttpError::Message("missing method".into()))?;
    if !is_token(method) {
        return Err(HttpError::Message("invalid method".into()));
    }
    let version = to_version(req.version.unwrap_or(2))?;
    let raw_target = req.path.unwrap_or_default().to_owned();
    let headers = convert_headers(req.headers);

    let host_headers = header_values(&headers, "host");
    if host_headers.len() > 1 {
        return Err(HttpError::HostMismatch);
    }
    let host_header = host_headers
        .first()
        .map(|value| String::from_utf8_lossy(value).into_owned());

    let is_connect = method == "CONNECT";
    let (scheme, host, port, origin_form) = if is_connect {
        if raw_target.contains("://") || raw_target.contains('/') || raw_target.contains('?') {
            return Err(HttpError::Message("invalid CONNECT target".into()));
        }
        let (host, port) = parse_authority(&raw_target, None)?;
        if let Some(host_header) = &host_header {
            let (h_host, h_port) = parse_authority(host_header, None).unwrap_or((String::new(), 0));
            // CONNECT host header may use the default https port interpretation only
            // when it omits the port; compare hosts, and ports when both are explicit.
            if h_host != host && !h_host.is_empty() {
                return Err(HttpError::HostMismatch);
            }
            if h_port != 0 && h_port != port {
                return Err(HttpError::HostMismatch);
            }
        }
        ("https".to_owned(), host, port, raw_target.clone())
    } else if raw_target == "*" {
        return Err(HttpError::Message("asterisk-form target".into()));
    } else if let Some(scheme_end) = raw_target
        .find("://")
        .filter(|_| !raw_target.starts_with('/'))
    {
        if !raw_target[..scheme_end].eq_ignore_ascii_case("http") {
            return Err(HttpError::UnsupportedScheme);
        }
        let uri: http::Uri = raw_target
            .parse()
            .map_err(|_| HttpError::Message("invalid absolute target".into()))?;
        if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
            return Err(HttpError::Message("userinfo in authority".into()));
        }
        let host = uri
            .host()
            .ok_or_else(|| HttpError::Message("missing authority host".into()))?
            .to_owned();
        let port = uri.port_u16().unwrap_or(80);
        let origin_form = uri
            .path_and_query()
            .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
        ("http".to_owned(), normalize_host(&host), port, origin_form)
    } else if raw_target.starts_with('/') {
        let host_header = host_header
            .clone()
            .ok_or_else(|| HttpError::Message("missing host header".into()))?;
        let (host, port) = parse_authority(&host_header, Some(80))?;
        ("http".to_owned(), host, port, raw_target.clone())
    } else {
        return Err(HttpError::Message("invalid target form".into()));
    };

    if !is_connect && !raw_target.starts_with('/') {
        // Absolute-form: Host must match the authority.
        let host_header =
            host_header.ok_or_else(|| HttpError::Message("missing host header".into()))?;
        let (h_host, h_port) = parse_authority(&host_header, Some(80))?;
        if h_host != host || h_port != port {
            return Err(HttpError::HostMismatch);
        }
    }

    let framing = request_framing(&headers)?;
    let tokens = connection_tokens(&headers);
    let upgrade = tokens.contains("upgrade")
        || headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("upgrade"));
    let websocket_upgrade = tokens.contains("upgrade")
        && header_values(&headers, "upgrade").iter().any(|value| {
            String::from_utf8_lossy(value)
                .to_ascii_lowercase()
                .contains("websocket")
        })
        && !header_values(&headers, "sec-websocket-key").is_empty();
    let expect_continue = header_values(&headers, "expect").iter().any(|value| {
        String::from_utf8_lossy(value)
            .trim()
            .eq_ignore_ascii_case("100-continue")
    });

    Ok(ParsedRequest {
        method: method.to_owned(),
        version,
        headers,
        scheme,
        host,
        port,
        origin_form,
        raw_target,
        framing,
        is_connect,
        websocket_upgrade,
        expect_continue,
        upgrade,
    })
}

pub(crate) fn parse_response(
    raw: &[u8],
    request_method: &str,
    allow_upgrade: bool,
) -> Result<ParsedResponse, HttpError> {
    if raw.len() > MAX_HEAD_BYTES {
        return Err(HttpError::TooLarge(raw.to_vec()));
    }
    scan_head(raw)?;
    let mut header_buf = [httparse::Header {
        name: "",
        value: b"",
    }; MAX_HEADERS];
    let mut parsed = httparse::Response::new(&mut header_buf);
    let status = parsed
        .parse(raw)
        .map_err(|error| HttpError::Message(format!("bad response head: {error}")))?;
    let httparse::Status::Complete(_) = status else {
        return Err(HttpError::Incomplete(raw.to_vec()));
    };
    let version = to_version(parsed.version.unwrap_or(2))?;
    let status_code = parsed
        .code
        .ok_or_else(|| HttpError::Message("missing status code".into()))?;
    if status_code == 101 && !allow_upgrade {
        return Err(HttpError::UpgradeResponse);
    }
    let headers = convert_headers(parsed.headers);
    let framing = if request_method == "HEAD"
        || matches!(status_code, 204 | 304)
        || (100..200).contains(&status_code)
    {
        BodyFraming::None
    } else {
        match request_framing(&headers)? {
            BodyFraming::None => BodyFraming::CloseDelimited,
            other => other,
        }
    };
    Ok(ParsedResponse {
        status: status_code,
        version,
        headers,
        framing,
    })
}

fn hop_by_hop(headers: &[HeaderField]) -> HashSet<String> {
    let mut set: HashSet<String> = [
        "connection",
        "proxy-connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "expect",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    set.extend(connection_tokens(headers));
    set
}

fn write_header_line(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

pub(crate) fn serialize_request_head(
    method: &str,
    origin_form: &str,
    _version: HttpVersion,
    headers: &[HeaderField],
    connection: ConnectionMode,
) -> Vec<u8> {
    let skip = hop_by_hop(headers);
    let mut out = format!("{method} {origin_form} HTTP/1.1\r\n").into_bytes();
    for header in headers {
        if skip.contains(&header.name.to_ascii_lowercase()) {
            continue;
        }
        write_header_line(&mut out, &header.name, &header.value);
    }
    out.extend_from_slice(connection.header_line());
    out.extend_from_slice(b"\r\n");
    out
}

pub(crate) fn serialize_response_head(
    status: u16,
    version: HttpVersion,
    headers: &[HeaderField],
    connection: ConnectionMode,
) -> Vec<u8> {
    let skip = hop_by_hop(headers);
    let version_text = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|code| code.canonical_reason());
    let mut out = match reason {
        Some(reason) => format!("{version_text} {status} {reason}\r\n").into_bytes(),
        None => format!("{version_text} {status}\r\n").into_bytes(),
    };
    for header in headers {
        if skip.contains(&header.name.to_ascii_lowercase()) {
            continue;
        }
        write_header_line(&mut out, &header.name, &header.value);
    }
    out.extend_from_slice(connection.header_line());
    out.extend_from_slice(b"\r\n");
    out
}

fn websocket_skip_set(headers: &[HeaderField]) -> HashSet<String> {
    let mut skip = hop_by_hop(headers);
    skip.remove("upgrade");
    skip.remove("connection");
    skip
}

/// Serializes a WebSocket upgrade request head, preserving the handshake
/// headers (`Upgrade`, `Connection`, `Sec-WebSocket-*`) and adding nothing.
pub(crate) fn serialize_websocket_request_head(
    method: &str,
    origin_form: &str,
    headers: &[HeaderField],
) -> Vec<u8> {
    let skip = websocket_skip_set(headers);
    let mut out = format!("{method} {origin_form} HTTP/1.1\r\n").into_bytes();
    for header in headers {
        if skip.contains(&header.name.to_ascii_lowercase()) {
            continue;
        }
        write_header_line(&mut out, &header.name, &header.value);
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Serializes a 101 WebSocket handshake response, preserving `Upgrade`,
/// `Connection`, and `Sec-WebSocket-Accept`.
pub(crate) fn serialize_websocket_response_head(
    status: u16,
    version: HttpVersion,
    headers: &[HeaderField],
) -> Vec<u8> {
    let skip = websocket_skip_set(headers);
    let version_text = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|code| code.canonical_reason());
    let mut out = match reason {
        Some(reason) => format!("{version_text} {status} {reason}\r\n").into_bytes(),
        None => format!("{version_text} {status}\r\n").into_bytes(),
    };
    for header in headers {
        if skip.contains(&header.name.to_ascii_lowercase()) {
            continue;
        }
        write_header_line(&mut out, &header.name, &header.value);
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Best-effort extraction from a malformed client head for evidence recording.
/// Returns (method, raw target, host, port, scheme) when all are present.
pub(crate) fn extract_partial_request(raw: &[u8]) -> Option<(String, String, String, u16, String)> {
    let text = String::from_utf8_lossy(raw);
    let first = text.lines().next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    if !is_token(method) || target.is_empty() {
        return None;
    }
    let host_header = text.lines().skip(1).find_map(|line| {
        line.split_once(':')
            .filter(|(name, _)| name.trim().eq_ignore_ascii_case("host"))
            .map(|(_, value)| value.trim().to_owned())
    });
    if let Some(rest) = target
        .find("://")
        .and_then(|idx| target.get(idx + 3..))
        .filter(|_| !target.starts_with('/'))
    {
        let authority = rest.split('/').next().unwrap_or_default();
        if authority.contains('@') {
            return None;
        }
        let scheme = &target[..target.len() - rest.len() - 3];
        let (host, port) = parse_authority(authority, Some(80)).ok()?;
        return Some((
            method.to_owned(),
            target.to_owned(),
            host,
            port,
            scheme.to_ascii_lowercase(),
        ));
    }
    if method == "CONNECT" {
        let (host, port) = parse_authority(target, None).ok()?;
        return Some((
            method.to_owned(),
            target.to_owned(),
            host,
            port,
            "https".into(),
        ));
    }
    let host_header = host_header?;
    let (host, port) = parse_authority(&host_header, Some(80)).ok()?;
    Some((
        method.to_owned(),
        target.to_owned(),
        host,
        port,
        "http".into(),
    ))
}

#[cfg(test)]
mod tests {
    use rustsec_common::{HeaderField, HttpVersion};

    use super::*;

    #[tokio::test]
    async fn reads_one_head_and_leaves_the_rest() {
        let mut input: &[u8] = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nBODY";
        let raw = read_head(&mut input, MAX_HEAD_BYTES).await.unwrap();
        assert_eq!(raw, b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(input, b"BODY");
    }

    #[tokio::test]
    async fn reads_head_split_across_tiny_fills() {
        use tokio::io::{AsyncReadExt, BufReader};
        let data: &[u8] = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nBODYTAIL";
        let mut reader = BufReader::with_capacity(3, data);
        let raw = read_head(&mut reader, MAX_HEAD_BYTES).await.unwrap();
        assert_eq!(raw, b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"BODYTAIL");
    }

    #[tokio::test]
    async fn oversized_head_is_rejected_with_bytes() {
        let mut head = b"GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ".to_vec();
        head.extend(std::iter::repeat_n(b'a', MAX_HEAD_BYTES));
        head.extend_from_slice(b"\r\n\r\n");
        let mut input: &[u8] = &head;
        let error = read_head(&mut input, MAX_HEAD_BYTES).await.unwrap_err();
        assert!(matches!(error, HttpError::TooLarge(_)));
    }

    #[test]
    fn parses_absolute_form_and_rejects_host_mismatch() {
        let raw = b"GET http://Example.com:80/a?b=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let req = parse_request(raw).unwrap();
        assert_eq!((req.host.as_str(), req.port), ("example.com", 80));
        assert_eq!(req.origin_form, "/a?b=1");

        let bad = b"GET http://example.com/ HTTP/1.1\r\nHost: evil.test\r\n\r\n";
        assert!(parse_request(bad).is_err());
    }

    #[test]
    fn parses_origin_form_and_connect_authority() {
        let req = parse_request(b"GET /x HTTP/1.1\r\nHost: example.com:8443\r\n\r\n").unwrap();
        assert_eq!((req.host.as_str(), req.port), ("example.com", 8443));

        let connect =
            parse_request(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                .unwrap();
        assert!(connect.is_connect);
        assert_eq!((connect.host.as_str(), connect.port), ("example.com", 443));
    }

    #[test]
    fn rejects_ambiguous_framing() {
        assert!(parse_request(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
        assert!(
            parse_request(
                b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"
            )
            .is_err()
        );
        assert!(
            parse_request(b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n")
                .is_err()
        );
        assert!(
            parse_request(
                b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_obs_fold_oversized_and_duplicate_host() {
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: x\r\nX: a\r\n b\r\n\r\n").is_err());
        let mut oversized = b"GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ".to_vec();
        oversized.extend(std::iter::repeat_n(b'a', MAX_HEAD_BYTES));
        oversized.extend_from_slice(b"\r\n\r\n");
        assert!(parse_request(&oversized).is_err());
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: x\r\nHost: x\r\n\r\n").is_err());
    }

    #[test]
    fn unsupported_scheme_and_version_are_distinct() {
        let error =
            parse_request(b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .unwrap_err();
        assert!(matches!(error, HttpError::UnsupportedScheme));
        assert!(parse_request(b"GET / HTTP/2.0\r\nHost: x\r\n\r\n").is_err());
    }

    #[test]
    fn response_framing_rules() {
        let head = parse_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
            "HEAD",
            false,
        )
        .unwrap();
        assert_eq!(head.framing, BodyFraming::None);
        let head = parse_response(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
            "GET",
            false,
        )
        .unwrap();
        assert_eq!(head.framing, BodyFraming::None);
        let head = parse_response(b"HTTP/1.0 200 OK\r\n\r\n", "GET", false).unwrap();
        assert_eq!(head.framing, BodyFraming::CloseDelimited);
        assert!(matches!(
            parse_response(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", "GET", false),
            Err(HttpError::UpgradeResponse)
        ));
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nBroken-Header\r\n\r\n", "GET", false).is_err());
    }

    #[test]
    fn serializes_origin_form_with_connection_close() {
        let headers = vec![
            HeaderField {
                name: "Host".into(),
                value: b"example.com".to_vec(),
            },
            HeaderField {
                name: "Proxy-Connection".into(),
                value: b"keep-alive".to_vec(),
            },
            HeaderField {
                name: "Connection".into(),
                value: b"X-Hop".to_vec(),
            },
            HeaderField {
                name: "X-Hop".into(),
                value: b"secret".to_vec(),
            },
        ];
        let head = serialize_request_head(
            "GET",
            "/a",
            HttpVersion::Http11,
            &headers,
            ConnectionMode::Close,
        );
        assert!(head.starts_with(b"GET /a HTTP/1.1\r\n"));
        assert!(head.ends_with(b"Connection: close\r\n\r\n"));
        let text = String::from_utf8_lossy(&head);
        assert!(!text.contains("X-Hop"));
        assert!(!text.contains("secret"));
    }

    #[test]
    fn serializes_keep_alive_connections_and_strips_hop_by_hop() {
        let headers = vec![
            HeaderField {
                name: "Host".into(),
                value: b"example.com".to_vec(),
            },
            HeaderField {
                name: "Connection".into(),
                value: b"close, X-Hop".to_vec(),
            },
            HeaderField {
                name: "X-Hop".into(),
                value: b"secret".to_vec(),
            },
            HeaderField {
                name: "X-Keep".into(),
                value: b"yes".to_vec(),
            },
        ];
        let head = serialize_request_head(
            "GET",
            "/a",
            HttpVersion::Http11,
            &headers,
            ConnectionMode::KeepAlive,
        );
        assert!(head.ends_with(b"Connection: keep-alive\r\n\r\n"));
        let text = String::from_utf8_lossy(&head);
        assert!(text.contains("X-Keep: yes"));
        assert!(!text.contains("X-Hop"));
        assert!(!text.contains("Connection: close"));

        let response = serialize_response_head(
            200,
            HttpVersion::Http11,
            &headers,
            ConnectionMode::KeepAlive,
        );
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.ends_with("Connection: keep-alive\r\n\r\n"));
        assert!(text.contains("X-Keep: yes"));
        assert!(!text.contains("X-Hop"));
    }

    #[test]
    fn detects_connection_tokens_case_insensitively() {
        let headers = vec![HeaderField {
            name: "Connection".into(),
            value: b"keep-alive, Close".to_vec(),
        }];
        assert!(connection_has_token(&headers, "close"));
        assert!(connection_has_token(&headers, "keep-alive"));
        assert!(!connection_has_token(&headers, "upgrade"));
    }

    #[test]
    fn websocket_upgrade_detection_matrix() {
        let ws = parse_request(
            b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .unwrap();
        assert!(ws.websocket_upgrade);
        assert!(ws.upgrade);

        let no_key = parse_request(
            b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .unwrap();
        assert!(!no_key.websocket_upgrade);

        let other = parse_request(
            b"GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Key: x\r\n\r\n",
        )
        .unwrap();
        assert!(!other.websocket_upgrade);
        assert!(other.upgrade);
    }

    #[test]
    fn response_101_requires_allow_flag() {
        let raw = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        assert!(matches!(
            parse_response(raw, "GET", false),
            Err(HttpError::UpgradeResponse)
        ));
        let parsed = parse_response(raw, "GET", true).unwrap();
        assert_eq!(parsed.status, 101);
        assert_eq!(parsed.framing, BodyFraming::None);
    }

    #[test]
    fn websocket_serializers_preserve_handshake_headers() {
        let headers = vec![
            HeaderField {
                name: "Host".into(),
                value: b"example.com".to_vec(),
            },
            HeaderField {
                name: "Upgrade".into(),
                value: b"websocket".to_vec(),
            },
            HeaderField {
                name: "Connection".into(),
                value: b"Upgrade".to_vec(),
            },
            HeaderField {
                name: "Sec-WebSocket-Key".into(),
                value: b"abc".to_vec(),
            },
            HeaderField {
                name: "Sec-WebSocket-Version".into(),
                value: b"13".to_vec(),
            },
        ];
        let head = serialize_websocket_request_head("GET", "/chat", &headers);
        let text = String::from_utf8_lossy(&head);
        assert!(text.starts_with("GET /chat HTTP/1.1\r\n"), "{text}");
        assert!(text.contains("Upgrade: websocket"), "{text}");
        assert!(text.contains("Sec-WebSocket-Key: abc"), "{text}");
        assert!(!text.contains("Connection: close"), "{text}");
        assert!(head.ends_with(b"\r\n\r\n"));

        let resp_headers = vec![
            HeaderField {
                name: "Upgrade".into(),
                value: b"websocket".to_vec(),
            },
            HeaderField {
                name: "Connection".into(),
                value: b"Upgrade".to_vec(),
            },
            HeaderField {
                name: "Sec-WebSocket-Accept".into(),
                value: b"xyz".to_vec(),
            },
        ];
        let head = serialize_websocket_response_head(101, HttpVersion::Http11, &resp_headers);
        let text = String::from_utf8_lossy(&head);
        assert!(text.starts_with("HTTP/1.1 101"), "{text}");
        assert!(text.contains("Sec-WebSocket-Accept: xyz"), "{text}");
        assert!(!text.contains("Connection: close"), "{text}");
    }
}
