# Phase 4 — Repeater Design

Status: draft for approval · Date: 2026-12-14 · Builds on Phase 3 (merged `8df2464`)
Authority: `docs/architecture/overview.md` §4 (manual edit creates a new request record)

## 1. Goal

Let the operator take any captured request (or a blank template), edit it, and
send it directly from the suite — without a client/browser in the loop — with
the response captured as a new exchange row (`source = repeater`) in history.

Success: from the Exchange detail screen, "Send to Repeater" loads the request;
pressing Send delivers it to the (scope-checked) origin over plaintext HTTP or
validated TLS, shows the response, and records the exchange in history.

## 2. Non-goals

- Intruder (payload fuzzing), Scanner, rules/diffing comparisons.
- Breakpoints/interception of live proxy traffic (hold-and-edit in flight).
- Request templates/macros, cookie-jar/session handling, auth flows.
- Following redirects (one send = one exchange; redirects are separate sends).
- HTTP/2, QUIC, WebSocket. Repeater speaks HTTP/1.1 only.
- Binary body *editing*: binary captured bodies can be resent verbatim
  ("send as captured") but not edited as text in this phase.

## 3. Decisions

1. **Send engine lives in `rustsec-proxy`** (`client` module) so the strict
   parser, framing, body relay, and scope resolution are reused, not
   duplicated in core. Core calls it on the worker runtime; sends are bounded
   by the configured timeouts (no separate thread in this phase — the worker
   is serialized anyway, and the UI shows the pending state).
2. **`TrafficSource::Repeater`** is added in `rustsec-common`. Storage starts
   persisting the real source text (`proxy`/`repeater`) instead of hardcoding
   `proxy`; unknown stored values are corrupt data. No migration (the
   `source` column has no CHECK constraint).
3. **Structured editing fields, raw evidence.** The UI edits method, scheme,
   host, port, path, header lines, and body text. At send time the engine
   reconstructs the wire head (`serialize_request_head`), validates it by
   parsing the reconstructed absolute-form head with the existing strict
   parser, and stores the exact sent head bytes as `request_head`.
   `Content-Length`/`Transfer-Encoding` supplied by the user are stripped and
   replaced: `Content-Length` is appended when the body is non-empty.
   Hop-by-hop headers are removed by the shared serializer.
4. **Scope enforcement is identical to the proxy path**, evaluated at send
   time from the stored policy: `check_host` first (out-of-scope →
   recorded `OutOfScope` row, nothing sent), then DNS resolved once,
   `check_resolved` on *all* addresses (private block → `InScope` row with
   target-policy error), connect only to checked addresses under
   `connection_timeout_secs`. The proxy need not be running.
5. **HTTPS sends use validated TLS**, via a new
   `rustsec_tls::upstream_client_config()` (native roots, ALPN `http/1.1`) —
   the same builder `InterceptionAuthority::new` uses with no extra roots.
   `send_direct` settings accept an optional client-config override used
   **only by tests** (production always builds the native-roots config);
   handshake failure records `upstream TLS failed: …`.
6. **Every attempted send is recorded** (success, scope block, connect/DNS/TLS
   failure, malformed response with partial head) as a `CapturedExchange`
   with `source = Repeater`, inserted by core through the active project
   store, and announced with `ExchangeCaptured` so history marks dirty.
   Only *validation* failures (bad method token, unparseable port, path not
   starting with `/`, malformed header line) return an error without a row.
7. **Response handling mirrors the proxy**: 1xx skipped, `HEAD`/`204`/`304`
   bodyless, chunked decoded for capture with raw framing on the wire (here:
   read only), close-delimited to EOF, capture capped at
   `storage.max_body_bytes`, per-I/O idle timeout = `request_timeout_secs`,
   head reads under the same total deadline. Malformed origin heads keep
   their partial raw bytes with `status: None`.
8. **UI:**
   - New **Repeater** screen, reached from the Project screen ("Repeater"
     button) and from Exchange detail ("Send to Repeater", which loads that
     exchange: method/path/headers/body, scheme/host/port).
   - Fields: scheme selector (http/https), host, port, method, path,
     headers (one `Name: value` per line), body (multiline text). Inline
     errors for bad port/header lines/path. Binary captured bodies load as
     "send as captured" (bytes kept, body field disabled with a note);
     editing the body text switches back to text bytes.
   - Send button submits the structured request; the response panel shows
     status, masked headers (existing reveal toggle applies), body preview
     (text or hex), timings, and any error. Scope-blocked sends show the
     recorded error prominently.
   - No cancel button in this phase (timeouts bound every wait); no
     redirect following; no cookie handling.

## 4. Architecture and data flow

```text
egui Repeater screen
  | OpRequest::SendRepeater { project_id, request: DirectRequest }
  v
core worker (SuiteCore::send_repeater)
  |-- active store: load ScopePolicy, DirectSettings from config
  |-- rustsec_proxy::client::send_direct(request, policy, settings)
  |     parse/validate -> scope -> resolve+checked connect
  |     -> TLS if https -> send head+body -> read/parse response -> capture
  |-- insert exchange (source=Repeater) via active ProjectStore
  |-- emit ExchangeCaptured -> OpOutcome::RepeaterSent { exchange }
```

## 5. Interfaces

### 5.1 Common

```rust
pub enum TrafficSource { Proxy, Repeater }

pub struct DirectRequest {
    pub scheme: String,          // "http" | "https"
    pub host: String,
    pub port: u16,
    pub method: String,
    pub origin_form: String,     // path + query, starts with '/'
    pub headers: Vec<HeaderField>,
    pub body: Vec<u8>,
}
```

### 5.2 `rustsec-tls`

```rust
pub fn upstream_client_config() -> Result<Arc<ClientConfig>, TlsError>;
```

### 5.3 `rustsec-proxy` client

```rust
pub struct DirectSettings {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub capture_limit: u64,
    pub tls_client_config: Option<Arc<ClientConfig>>, // tests only; None = native roots
}

/// Err(String) = validation failure, nothing recorded.
/// Ok(exchange) = attempted send, always recorded by the caller.
pub async fn send_direct(
    request: &DirectRequest,
    policy: &ScopePolicy,
    settings: &DirectSettings,
) -> Result<CapturedExchange, String>;
```

### 5.4 Core ops

```rust
OpRequest::SendRepeater { project_id: ProjectId, request: DirectRequest }
OpOutcome::RepeaterSent { project_id: ProjectId, exchange: Box<CapturedExchange> }
```

`CoreError::InvalidRequest(String)` for validation failures.
`SuiteCore::send_repeater(project_id, request) -> Result<CapturedExchange, CoreError>`
validates the active project, loads policy/settings, calls `send_direct`,
inserts the row, emits `ExchangeCaptured`, returns the exchange.

## 6. Testing strategy

- **`rustsec-storage`:** repeater-source exchange round-trips its source.
- **Proxy integration (`tests/repeater.rs`, raw origin + test TLS origin):**
  plain GET round trip captured; POST body sent verbatim; out-of-scope →
  `OutOfScope` row, origin sees nothing; private target without opt-in →
  `InScope` + private error; connect-refused row; malformed origin head
  retained; HTTPS round trip via test client-config override; user-supplied
  stale `Content-Length` is replaced (origin receives correct framing).
- **Core ops:** send against a local std-TCP origin through `CoreOps`;
  row visible via `ListExchanges`; validation failure (bad path) returns
  `Failed` and writes no row; send without open project fails.
- **UI state:** loading an exchange into Repeater fills fields; binary body
  sets send-as-captured bytes; `RepeaterSent` outcome stores the result.
- **Manual acceptance:** harness binary calls `send_direct` against a local
  Python origin (plain) and `https://example.com` (TLS, native roots);
  rows inspected in SQLite. GUI steps documented for the user.

## 7. Risks

- **Worker blocking:** a send occupies the core worker up to the configured
  timeouts; other ops queue behind it. Mitigated by bounded timeouts and
  documented; a background send runtime is a later hardening step if it bites.
- **Header text parsing edge cases:** lines without `:`, obs-fold, duplicate
  Host — validated by the strict parser at send time; UI inline errors for
  the purely syntactic cases.
- **Scope TOCTOU:** DNS is resolved once and only checked addresses are
  connected to (same guarantee as the proxy path).

## 8. Task outline (for the implementation plan)

1. Common: `TrafficSource::Repeater`, `DirectRequest`; storage source round-trip.
2. `rustsec-tls`: expose `upstream_client_config()`.
3. Proxy `client::send_direct` (+ integration tests incl. TLS override).
4. Core `SendRepeater` op, persistence, event (+ ops test).
5. UI: Repeater screen, load-from-exchange, detail/project navigation (+ state test).
6. Docs + live acceptance harness + full gate.

## 9. Explicitly deferred

Intruder, Scanner, breakpoints, redirect following, send cancellation,
background send execution, cookie/session handling, binary body editing,
and per-send proxy-routing (Repeater always connects directly, subject to scope).
