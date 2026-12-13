# Phase 2 — Plaintext HTTP Proxy and History: Design

Status: proposed, awaiting approval.
Date: 2026-12-13.
Builds on: `feat: phase 1 foundation` (`f1aaa87`).

## 1. Intent

Phase 1 shipped the shell: projects, configuration, storage, events, logging, and a
worker bridge. Phase 2 makes the suite useful for its core job: an operator points a
client at the local proxy, browses an authorized plaintext HTTP target, and sees the
exchanges in a history view with evidence. Scope rules decide what the proxy is willing
to forward. HTTPS is tunneled opaquely through `CONNECT`; decryption is Phase 3.

The user approved this scope explicitly: HTTP/1.1 forward proxy, capture, history UI,
scope enforcement, opaque CONNECT tunnels. TLS interception is **not** in Phase 2.

## 2. Goals

1. Start and stop a local forward proxy from the UI, bound to the configured address
   (loopback by default), with truthful state and live counters.
2. Parse HTTP/1.1 (and 1.0) requests and responses with strict framing validation, forward
   them, and preserve the raw head bytes as evidence alongside a typed view.
3. Capture request and response bodies up to a configured cap, marking truncation; never
   buffer an unbounded body in memory.
4. Enforce per-project scope on every request and every `CONNECT`: include/exclude rules,
   host/port wildcards, CIDR, and an explicit opt-in for private/loopback targets.
   Out-of-scope traffic receives `403` and is recorded.
5. Persist exchanges per project in SQLite; list them with host/method/status filters and
   pagination; open one exchange to inspect heads and body previews.
6. Capture `CONNECT` tunnels as metadata rows (target, duration, bytes each way) without
   reading tunnel contents.
7. Stop the proxy on project close/switch and on window close; no task or database work
   outlives the window. Keep the Phase 1 gate green.

## 3. Non-goals (Phase 2)

- TLS interception, CA generation/installation, certificate pinning handling (Phase 3).
- Request/response editing, Repeater, interception breakpoints.
- WebSocket/HTTP Upgrade forwarding (`101`); such requests get `501` with a clear reason.
- HTTP/2 or HTTP/3 capture; h2 inside `CONNECT` is opaque tunnel bytes.
- Scanner, intruder, auth profiles, plugins, reporting.
- Body spill-to-file; bodies are inline BLOBs capped by `storage.max_body_bytes`.
- Proxy authentication, client keep-alive connection reuse, upstream connection pooling.
- Full-text search, export, secret-redaction pipelines beyond UI header masking.

## 4. Anti-goals

- Never report `Running` when the listener is not bound or has failed.
- Never forward a message whose framing is ambiguous (`Content-Length` and
  `Transfer-Encoding`, duplicate/conflicting lengths, non-final `chunked`).
- Never silently drop a captured exchange or a storage error; surface it in the UI/log.
- Never disable upstream certificate verification (nothing upstream is TLS in Phase 2).
- Never log full headers or bodies at info level; never send telemetry.
- Never let the UI thread open SQLite or perform network I/O.
- Never add a control that does nothing.

## 5. Constraints

- Rust 1.95+, edition 2024, stable, no `unsafe`, `clippy -D warnings`, existing lints.
- Dependencies pinned in the workspace manifest; registry-only; no git dependencies.
- One-way dependencies: `app -> app-ui -> core -> proxy -> {storage-engine, event-system} -> common`;
  `core` also depends on storage and events directly. The proxy never depends on `core` or
  `app-ui`.
- Configuration stays TOML and validated. No new configuration keys are required.
- Private data on disk stays 0700/0600; bodies may contain secrets, so no new logging.
- Loopback bind by default; the existing `allow_remote_bind` gate is unchanged and still
  not exposed in the UI.
- UI remains a pure view over `CoreOps` outcomes plus events.

## 6. Decisions made by the user

- Phase 2 is the documented split: plaintext HTTP proxy, capture, history, scope, opaque
  CONNECT. TLS interception remains Phase 3.

## 7. Calls made in this design (challenge these)

These are mine, not the user's. Each is marked because a different answer changes the plan.

1. **One new crate** `crates/proxy-engine` (package `rustsec-proxy`) containing the HTTP
   engine, scope evaluator, listener/lifecycle, and persistence writer. The capture/scope
   domain types live in `rustsec-common` so `storage-engine`, `core`, `proxy-engine`, and
   the UI share them without layering violations. No `http-engine` crate yet; Phase 3 can
   split it if TLS reuses enough.
2. **Hand-rolled HTTP/1.1 engine** on `httparse` (head tokenization) plus strict framing we
   own. Reason: the raw-bytes evidence model and later editing need control that hyper's
   re-serialization hides. We accept the parser risk and pay for tests/fuzzing.
3. **One plaintext exchange per client connection.** We send `Connection: close` to both
   client and origin. This removes keep-alive state bugs for Phase 2. Client `CONNECT`
   tunnels stay open and are bidirectional. A `shortcut:` comment records the limit; keep
   alive is added when it matters.
4. **Forwarded heads are normalized, captured heads are raw.** The request line is
   rewritten to origin-form, hop-by-hop headers are removed, `Connection: close` is set.
   The exact bytes received are stored in `request_head`/`response_head`; bodies are
   relayed without transformation (chunk framing preserved on the wire, decoded for
   capture).
5. **Proxy runs on its own OS thread and current-thread Tokio runtime**, owns its
   `ProjectStore` pool for the active project, and writes through a bounded MPSC writer
   task. Core keeps the control handle and counters. This avoids changing the Phase 1
   core worker runtime and isolates proxy failures. This requires `rustsec-proxy` to
   depend on `rustsec-storage` and `rustsec-event-system`; both are infrastructure crates
   below `core` in the graph.
6. **Scope model:** structured include/exclude rules with exact host, `*.` wildcard,
   optional port, and CIDR (no port with CIDR). Empty include list denies everything.
   Exclude always wins. Private/loopback/link-local/broadcast/multicast/unspecified and
   unique-local resolved IPs are blocked unless the project's `allow_private_targets` is
   on. DNS is resolved once per request; every resolved address is checked before
   connecting; mixed public/private answers are blocked.
7. **Bodies are inline BLOBs**, captured decoded, capped at `storage.max_body_bytes`
   (default 16 MiB) per direction; capture beyond the cap is dropped and marked
   `truncated`. Forwarding is never truncated. No file spill in Phase 2.
8. **Retention is enforced on project open** (`storage.retention_days`), plus a manual
   "Clear history" action. No background purge task.
9. **Sensitive header values are masked in the detail view** (`Authorization`, `Cookie`,
   `Set-Cookie`, `Proxy-Authorization`, `X-Api-Key`, case-insensitive) until a session-wide
   "Reveal secrets" toggle is on. Bodies are shown as captured; masking bodies is not
   reliable and is documented as not attempted.
10. **History defaults:** newest first, 50 per page, filters are host contains, method
    exact (case-insensitive), status exact. No total count; "Next" enables when a page has
    `limit + 1` rows.
11. **Capture memory is bounded by permits, not just the queue.** At most 16 non-CONNECT
    exchanges hold a capture slot from before the request body is read until the writer
    commits; the slot permit travels with the queued message. The writer channel is
    bounded at 64. Worst-case captured bytes are therefore about 16 × 2 × 16 MiB =
    512 MiB plus transient head buffers, regardless of `max_connections`. When no slot is
    free, the connection waits before reading a body (backpressure); it never drops
    evidence quietly.
12. **Storage failure is visible and local.** A failed insert increments a storage-error
    counter, emits `ProxyWarning`, and drops only that exchange. It never stops the
    listener or silently loses rows. A full writer queue applies backpressure rather than
    dropping.
13. **One shutdown contract.** Stop closes the listener, cancels in-flight work, lets
    tasks finalize partial exchanges with error `proxy stopped`, waits up to 2 s, aborts
    stragglers with a warning, then drains the writer for up to 2 s and returns.
    `ProxyStopped` is emitted only afterward. No `Draining` state is exposed; the UI waits
    for the outcome. Window close follows the same path through `ProxyHandle::drop`.
14. **Evidence provenance is explicit.** Locally generated responses (400/403/501/502/504,
    CONNECT 200) leave `response_head` NULL and are labeled generated in the UI; the
    column only ever holds origin bytes. Malformed upstream heads keep the raw bytes read
    before the error. Malformed client requests are recorded only when method, target, and
    host are extractable; otherwise they count as rejected and log a warning.
    `ScopeStatus::Unknown` is used when scope was never evaluated (unparseable request,
    unsupported scheme); a private-address block keeps `InScope` and records the
    target-policy error.

## 8. Architecture and data flow

```text
egui (app-ui)
  |  OpRequest (bounded sync_channel)          ^ OpOutcome (std mpsc)
  v                                           |
core worker thread (SuiteCore)
  |-- storage: ProjectStore (active project) -- history/scope queries
  |-- proxy: ProxyHandle ----------------------+
  |        | start/stop (join)                |
  |        v                                  |
  proxy thread: current-thread Tokio runtime   |
    listener -> per-connection tasks (JoinSet) |
    bounded mpsc (64) -> writer task -> own ProjectStore (same DB file)
    counters (Arc<Atomics>) -> sampled by core/UI
    EventBus -> AppEvent::{ExchangeCaptured, ProxyStateChanged, ProxyWarning} -> UI
```

- The UI never holds a DB handle, listener, or socket.
- `CoreOps` gains ops for proxy control/stats, scope CRUD, and history.
- History queries use the core's active `ProjectStore`; the proxy writer uses a second
  pool on the same SQLite file. WAL plus a 5 s busy timeout already exist.
- Proxy events carry summaries and state only; bodies never travel through the event bus.

### 8.1 Core state changes

`SuiteCore` keeps:

```rust
active: StdMutex<Option<ActiveProject>>,   // summary + open ProjectStore
proxy: StdMutex<Option<RunningProxy>>,     // project id, handle, counters, policy
```

- `open_project` opens and verifies the store, keeps it, and purges expired history.
  Opening another project first stops the proxy and closes the previous store.
- `close_project` stops the proxy if it belongs to that project, closes the store, and
  clears `active`.
- `ProjectStore` becomes `Clone` (pool clone); async methods clone it out of the mutex and
  never hold the guard across `.await`.
- Start proxy requires the project to be active, loads scope + `allow_private_targets`,
  starts the proxy thread, and stores the handle on success.
- Errors are returned as `OpOutcome::Failed`; the proxy state only changes on success or
  on a runtime failure event.
- `ProxyHandle` owns a stop-and-join `Drop`. Dropping `SuiteCore` at worker exit
  (including window close) therefore stops the proxy and closes both stores within the
  drain bounds.

### 8.2 CoreOps additions

```rust
enum OpRequest {
    // existing...
    StartProxy { project_id: ProjectId },
    StopProxy,
    ProxyStatus,
    ListScope { project_id: ProjectId },
    AddScopeRule { project_id: ProjectId, pattern: String, kind: ScopeKind },
    DeleteScopeRule { project_id: ProjectId, rule_id: ScopeRuleId },
    SetAllowPrivateTargets { project_id: ProjectId, allow: bool },
    ListExchanges { project_id: ProjectId, offset: u32, filter: HistoryFilter },
    GetExchange { project_id: ProjectId, request_id: RequestId },
    ClearHistory { project_id: ProjectId },
}

enum OpOutcome {
    // existing...
    ProxyStarted { project_id: ProjectId, addr: SocketAddr },
    ProxyStopped { project_id: ProjectId },
    ProxyStatus { state: ProxyState, counters: ProxyMetrics },
    Scope { project_id: ProjectId, rules: Vec<ScopeRule>, allow_private_targets: bool },
    ScopeRuleAdded { project_id: ProjectId, rules: Vec<ScopeRule> },
    ScopeRuleDeleted { project_id: ProjectId, rules: Vec<ScopeRule> },
    PrivateTargetsChanged { project_id: ProjectId, allow: bool },
    Exchanges { project_id: ProjectId, rows: Vec<ExchangeSummary>, offset: u32, has_more: bool },
    Exchange { project_id: ProjectId, detail: ExchangeDetail },
    HistoryCleared { project_id: ProjectId, removed: u64 },
}
```

Every op validates that the active project matches the requested id; otherwise
`Failed("project is not open")`.

### 8.3 Events

```rust
AppEvent::ProxyStateChanged { project_id, state: ProxyState }
AppEvent::ExchangeCaptured { project_id, summary: ExchangeSummary }
AppEvent::ProxyWarning { project_id, message: String }
```

`ProxyState` is `Stopped | Running { addr } | Failed { message }`. Events are advisory; the
UI also receives explicit outcomes for user actions, so a missed event never leaves a
stale enabled/disabled control without a refresh path.

## 9. HTTP engine

### 9.1 Parsing rules

- Read the head incrementally into a bounded buffer: max 64 KiB, max 200 headers.
  On a parse error the raw buffer is returned to the caller so partial bytes can be
  kept as evidence.
- Reject obs-fold (any header line starting with SP/TAB), control characters in names,
  and CR/LF injection. Header values may contain obs-text (`0x80..=0xFF`).
- Request line: method token (reject empty/oversized), target, `HTTP/1.0` or `HTTP/1.1`
  (else `505`). Reject `HTTP/2` preface and other versions.
- Non-CONNECT target must be absolute-form `http://authority/path?query` or origin-form
  `/path?query`. Other schemes (`https` without CONNECT, `ftp`, ...) get `400`.
  Userinfo in the authority is rejected.
- `Host` is required for HTTP/1.1 and must match the absolute-form authority (host
  case-insensitive, effective port equal). Multiple `Host` values are rejected.
- Framing (request and response):
  - Reject when `Content-Length` and `Transfer-Encoding` both appear.
  - `Content-Length`: exactly one header field, all digits, fits `u64`.
  - `Transfer-Encoding`: exactly one field whose only coding is `chunked`
    (case-insensitive, no parameters). Anything else gets `400`/`502`.
  - Chunked: size line with optional extensions, bounded line length, bounded trailers.
  - HTTP/1.0 responses with no framing are close-delimited; so are HTTP/1.1 responses
    only when the server also closes. We never invent a body.
  - `HEAD`, `204`, and `304` never read a body. A `101` response is refused with `502`.
  - Interim `1xx` responses other than `101` are skipped until the final response.
- `Expect: 100-continue` is answered locally with `100 Continue`, then the header is
  removed before forwarding; we read and relay the body ourselves.
- `Connection` tokens are parsed; every header named by a token, plus `Proxy-Connection`,
  `Keep-Alive`, `TE`, `Trailer`, and `Upgrade`, is removed before forwarding.
  `Transfer-Encoding` is retained when it framed a body; `Content-Length` is retained only
  when it framed a body. `Connection: close` is added in both directions.
- An `Upgrade` request or `Connection: upgrade` gets `501` ("upgrades are not supported in
  this phase").

### 9.2 Forwarding

- Resolve the target host with the OS resolver (Tokio `lookup_host`). Apply the scope
  host rule first, then the resolved-IP policy. Connect to the checked addresses only,
  with `proxy.connection_timeout_secs`.
- Request head sent upstream: `METHOD origin-form HTTP/1.1`, headers in original order and
  casing minus hop-by-hop fields, `Connection: close` appended, `Host` preserved.
- Body relay:
  - `Content-Length`: copy exactly N bytes, streaming; do not buffer.
  - `chunked`: relay chunk bytes as received while parsing boundaries and trailers.
  - No framing: no body for requests (others get `400`).
- Response head: parse and validate fully before writing anything to the client, so a
  malformed upstream response can be replaced by `502`. Forward the status line and
  headers minus hop-by-hop fields, with `Connection: close`.
- Response body: relay by framing, capturing decoded payload bytes. `Content-Length`
  larger than the capture cap is streamed past the cap and marked truncated; forwarding
  continues. Close-delimited bodies end at upstream EOF.
- After the response (or error), close both sockets. One exchange per client connection.
- `CONNECT host:port`: validate and resolve, reply `200 Connection Established`, then
  `copy_bidirectional` with the global cancellation token. Record method `CONNECT`, target
  authority, status `200`, duration, and bytes in each direction. Never inspect bytes.

### 9.3 Evidence captured per exchange

- Raw request head exactly as received (including request line and terminator).
- Raw response head exactly as received, when one arrived, including a partial head that
  failed parsing.
- Decoded request/response body bytes up to the cap, observed decoded length, truncation
  flag, SHA-256 of the captured bytes.
- Method, scheme, host, port, origin-form target, HTTP versions, status, scope decision,
  timings (connect, TTFB, total), bytes forwarded/received, error text.
- `TrafficSource::Proxy`. The enum exists for Repeater/Intruder later.

### 9.4 Error responses

| Condition | Response | Recorded |
| --- | --- | --- |
| malformed head / framing / host mismatch | `400` text/plain | yes, when method, target, and host are extractable; partial raw head retained |
| host not in scope / empty scope | `403` | yes; `scope_status = OutOfScope` |
| resolved private address without opt-in | `403` | yes; `scope_status = InScope`, error names the target policy |
| unsupported scheme / upgrade | `400` / `501` | yes; `scope_status = Unknown` when rejected before the scope check |
| DNS or connect failure | `502` | yes; `scope_status = InScope`, error text |
| upstream timeout (connect or head) | `504` | yes |
| malformed upstream response | `502` | yes, with the raw response bytes read before the parse error |
| client disconnect mid-body | connection closed | partial exchange with error |
| proxy stopped mid-exchange | connection closed | partial exchange with error `proxy stopped` |

Generated error responses use `Connection: close`, `Content-Type: text/plain;
charset=utf-8`, a short reason, and no server fingerprint. Errors are logged at `warn`
with host and status only, never header values or body content.

Locally generated responses set `response_head = NULL`; that column only holds bytes
actually received from the origin. The detail screen labels generated responses and
CONNECT tunnels instead of showing an empty head. If neither the method nor a usable
target/host can be extracted, no row is written; the rejection increments a counter and
logs one warning with the reason only.

### 9.5 Limits, timeouts, and shutdown

- `max_connections` is a hard semaphore acquired before `accept`; excess clients wait in
  the OS backlog. `max_connections` is not a per-request thread pool.
- 16 capture slots are acquired before reading a request body and released only when the
  writer commits or drops the exchange. Waiting for a slot is backpressure. CONNECT
  tunnels need no capture slot because they store metadata only.
- `proxy.connection_timeout_secs` bounds DNS resolution plus the whole upstream connect
  phase across all candidate addresses.
- `proxy.request_timeout_secs` is a total deadline for each head read (client request
  head, upstream response head) and a per-read/per-write idle timeout for body relay. It
  is not a total exchange deadline, so a large download is not cut off while bytes flow.
- CONNECT tunnels are exempt from both timeouts; only Stop, client close, or upstream
  close ends them.
- Stop closes the listener, cancels in-flight work, waits up to 2 s for tasks to finalize
  partial exchanges, aborts stragglers with a warning, closes the writer channel, waits
  up to 2 s for the writer to drain, then closes the store. The stop call returns only
  after the proxy thread has joined and `ProxyStopped` has been emitted.

## 10. Scope model

Rules are stored per project as structured rows plus the original pattern for display:

```rust
pub struct ScopeSpec {
    pub pattern: String,        // as entered, trimmed
    pub kind: ScopeKind,        // Include | Exclude
    pub host: String,           // lowercase; IP, CIDR network, or DNS name without "*."
    pub port: Option<u16>,
    pub wildcard: bool,         // "*.example.com" form
    pub cidr_prefix: Option<u8>,
}

pub struct ScopeRule {
    pub id: ScopeRuleId,
    pub spec: ScopeSpec,
    pub created_at: DateTime<Utc>,
}
```

Parsing (`ScopeSpec::parse(pattern, kind)`) accepts:

- `example.com`, `example.com:8080`
- `*.example.com`, `*.example.com:8443` (subdomains only, not the apex)
- `10.0.0.0/8`, `2001:db8::/32` (no port with CIDR)
- `127.0.0.1`, `[::1]:8080`

and rejects bare IPv6 with a port, userinfo, empty labels, and other wildcards.

Matching:

1. Normalize the requested host (lowercase, no trailing dot) and effective port.
2. An include matches when host equals the rule host (or is a subdomain for wildcard)
   and the rule port is `None` or equal.
3. An exclude match blocks immediately; otherwise at least one include must match.
   No includes means deny.
4. Before connecting, classify every resolved `IpAddr`. Block loopback, private,
   link-local (includes `169.254.169.254`), broadcast, multicast, unspecified, unique-local,
   and IPv4-mapped equivalents unless `allow_private_targets` is true. One blocked address
   blocks the request.
5. Connect only to the exact addresses checked. Never re-resolve after the check.
6. CIDR rules match only IP-literal targets; a DNS name is matched by name, not by the
   addresses it resolves to.
7. Redirects are separate proxy requests and are re-evaluated independently.

`scope_status` mapping: `OutOfScope` for `NotListed` and `Excluded`; `InScope` when the
host rules pass, even if a later target-policy, DNS, or connect step blocks the request;
`Unknown` when no scope decision was reached. A private-address block is `InScope` plus
an error, because the host itself was authorized.

`allow_private_targets` lives on `project_metadata` (default `0`), toggled in the Scope
screen and persisted immediately. The Scope screen explains that local labs need it.

## 11. Storage schema (project DB, migrations `0002_proxy.sql` + `0003_history.sql`)

```sql
-- 0002_proxy.sql: metadata flag and scope rules
ALTER TABLE project_metadata
  ADD COLUMN allow_private_targets INTEGER NOT NULL DEFAULT 0
  CHECK (allow_private_targets IN (0,1));

CREATE TABLE scope_rules (
  id TEXT PRIMARY KEY NOT NULL,
  pattern TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('include','exclude')),
  host TEXT NOT NULL,
  port INTEGER CHECK (port BETWEEN 1 AND 65535),
  wildcard INTEGER NOT NULL DEFAULT 0 CHECK (wildcard IN (0,1)),
  cidr_prefix INTEGER CHECK (cidr_prefix BETWEEN 0 AND 128),
  created_at TEXT NOT NULL,
  UNIQUE (kind, host, port, wildcard, cidr_prefix)
);
CREATE INDEX idx_scope_rules_kind ON scope_rules(kind);

-- 0003_history.sql: exchanges and bodies
CREATE TABLE http_exchanges (
  id TEXT PRIMARY KEY NOT NULL,
  started_at TEXT NOT NULL,
  source TEXT NOT NULL,
  scope_status TEXT NOT NULL CHECK (scope_status IN ('in_scope','out_of_scope','unknown')),
  scheme TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  method TEXT NOT NULL,
  target TEXT NOT NULL,
  http_version TEXT NOT NULL,
  status_code INTEGER,
  response_version TEXT,
  request_head BLOB NOT NULL,
  response_head BLOB,
  duration_ms INTEGER NOT NULL,
  connect_ms INTEGER,
  ttfb_ms INTEGER,
  bytes_sent INTEGER NOT NULL DEFAULT 0,
  bytes_received INTEGER NOT NULL DEFAULT 0,
  error TEXT
);
CREATE INDEX idx_http_exchanges_started ON http_exchanges(started_at DESC);
CREATE INDEX idx_http_exchanges_host ON http_exchanges(host, started_at DESC);
CREATE INDEX idx_http_exchanges_status ON http_exchanges(status_code, started_at DESC);

CREATE TABLE http_bodies (
  exchange_id TEXT NOT NULL REFERENCES http_exchanges(id) ON DELETE CASCADE,
  direction TEXT NOT NULL CHECK (direction IN ('request','response')),
  captured BLOB NOT NULL,
  observed_len INTEGER NOT NULL,
  truncated INTEGER NOT NULL CHECK (truncated IN (0,1)),
  sha256 BLOB NOT NULL,
  PRIMARY KEY (exchange_id, direction)
);
```

- Insert exchange + bodies in one transaction; `project.db` already enables foreign keys
  and WAL.
- `response_head` is NULL for generated responses and CONNECT; it stores origin bytes
  only, including the partial head read before a malformed-response `502`.
- Retention: `DELETE FROM http_exchanges WHERE started_at < cutoff` (bodies cascade) on
  project open. Clear history uses the same delete without a cutoff and returns the count.
- Pagination: `ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?`; fetch `limit + 1` to
  compute `has_more`. Page size 50.
- Detail loads exchange plus both body rows. The UI preview caps each body at 256 KiB and
  flags the preview as truncated; the DB keeps up to the configured capture cap.

## 12. UI

New screens in `app-ui`:

- **Project** (extended): proxy card with state dot, bind address, counters (active,
  accepted, requests, blocked, rejected malformed, storage errors, errors, bytes up/down),
  Start/Stop, and buttons for "HTTP history" and "Scope". The Phase 1 "no target traffic"
  copy is replaced.
- **History**: filter bar (host contains, method, status), Apply/Reset, Refresh, paging,
  and a table: time, method, host, path, status, duration, body sizes, scope flag, error.
  Rows open the detail screen. A "new captures" hint appears when events arrive; the first
  page refreshes at most once per second while the screen is visible. Two-click "Clear
  history" confirmation inline.
- **Exchange detail**: method/host/target/status/timing; request and response head text
  with a monospace block; Copy buttons for each head; bodies with text preview when valid
  UTF-8 without NUL, otherwise a short hex preview; truncation/size notices; sensitive
  header values masked unless "Reveal secrets" is on. Generated responses and CONNECT
  show a "generated by proxy" / "tunnel established" note instead of an empty head.
  Unknown scope renders as "—".
- **Scope**: include/exclude rule input with live parse errors, rule table with Remove,
  Allow-private-targets checkbox, and an explanation that an empty include list blocks all
  traffic. Changes persist immediately through core ops.
- Proxy failures appear in the status bar and on the proxy card; a failed start leaves the
  button at Start and shows the reason.
- All controls map to implemented ops. No edit/repeater/scan buttons exist.

Stats polling: while the proxy is running, the project screen requests `ProxyStatus` once
per second and repaints; no busy loop otherwise.

## 13. Testing strategy

- **common**: `RequestId` roundtrip; scope parsing/matching (exact, wildcard apex vs sub,
  ports, CIDR v4/v6, excludes, empty include, private classification, malformed input).
- **proxy-engine unit**: request/response head parsing, absolute vs origin form, host
  mismatch, both-framing rejection, duplicate CL, TE codings, obs-fold, head/header size
  limits, chunked decoding/trailers, 1xx skipping, HEAD/204/304 bodies, upgrade rejection,
  error response formatting, request serialization.
- **proxy-engine integration**: real TCP with a raw origin and raw client:
  - plain GET/POST capture and DB rows;
  - chunked request and response, body decoded for capture;
  - body larger than cap: forwarding complete, captured truncated, observed length exact;
  - scope allow/deny (403 recorded), private-target opt-in, CIDR and wildcard;
  - generated 403/502 rows have `response_head = NULL`; malformed upstream rows keep the
    partial origin bytes;
  - a private-address block is `InScope` with a target-policy error; unsupported scheme is
    `Unknown`;
  - `CONNECT` echo tunnel metadata (no content captured);
  - upstream connect failure (502), timeout (504), malformed upstream (502);
  - capture slots release when an insert fails, and the proxy keeps serving;
  - stop while a request is in flight persists a partial row with `proxy stopped`, then
    leaves no tasks.
- **storage-engine**: migration applies to an existing Phase 1 DB; scope CRUD; exchange
  insert/list/filter/paginate/get; body cascade on clear; retention purge; permissions.
- **core**: start/stop, failed bind, stats snapshot, scope ops update the live policy,
  history ops require the active project, opening another project stops the proxy, close
  stops it.
- **app-ui**: new outcome handling and screen transitions; no egui rendering assertions.
- **gate**: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D
  warnings`, `cargo test --workspace`, `--headless-check` still green.

Manual acceptance after automated tests: run the app, create a project, add a scope rule
for a local test origin, start the proxy, `curl -x http://127.0.0.1:8080
http://<origin>/`, confirm the exchange appears with correct request/response and body;
out-of-scope host gets 403; `curl -x ... https://<in-scope-host>` tunnels successfully;
stop proxy; close project; exit cleanly with no `ERROR` log lines.

## 14. Acceptance criteria

1. App launches; existing Phase 1 flows still work.
2. Proxy starts on the configured address and reports failure truthfully when it cannot
   bind.
3. In-scope plaintext HTTP request/response round-trips and appears in history with heads
   and bodies; out-of-scope is blocked with 403 and recorded. Blocked/CONNECT rows show a
   generated-response note rather than an empty origin head; malformed origin heads keep
   their partial bytes.
4. Scope changes take effect without restarting the proxy; private targets are blocked
   unless explicitly allowed.
5. `CONNECT` tunnels work and are recorded as metadata.
6. Filters and pagination work; clear history removes rows and bodies.
7. Closing the project or the window stops the proxy and leaves no tasks; logs contain no
   errors during the acceptance run.
8. Gate is green; docs updated (architecture status, README, SECURITY, CHANGELOG,
   dependency list).

## 15. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Parser differential / smuggling | Strict framing, reject ambiguity, raw evidence, table tests, add fuzz target in a later hardening pass |
| Hand-rolled parser bugs | `httparse` for tokenization; small typed layer; integration tests with raw sockets; no body buffering |
| One-request connections degrade browsing | Documented `shortcut:`; CONNECT traffic unaffected; keep-alive is a later focused change |
| 16 MiB BLOBs bloat WAL/SQLite | Capture cap + truncation, retention on open, clear history; spill-to-file deferred |
| Aggregate capture memory under 512 connections | 16 capture-slot permits carried until commit, bounded writer queue, backpressure before body read |
| Storage failure loses evidence | Visible `ProxyWarning`, storage-error counter, proxy stays up; other captures unaffected |
| Slowloris / stalled bodies | Total deadline per head read, per-I/O idle timeout for bodies, hard connection semaphore |
| Shutdown loses or hangs on evidence | Bounded task grace, partial rows for canceled exchanges, bounded writer drain, join before `ProxyStopped` |
| Scope bypass via DNS | Resolve once, check every address, connect only checked addresses, private opt-in default off |
| Proxy thread failure | Start handshake returns bind/setup errors synchronously; runtime failures emit `ProxyStateChanged::Failed` and stop the listener |
| SQLite write contention (two pools) | WAL, busy timeout, small batched inserts, indexed reads, page size 50 |
| Secret exposure in UI/logs | Header masking with reveal; never log headers/bodies; local-only storage documented |
| Stale history UI | Events mark dirty; refresh path plus manual Refresh; stats polled only while running |

## 16. Documentation updates

- `docs/architecture/overview.md`: Phase 2 implemented status, finalized HTTP rules,
  connection-per-exchange note, schema additions, proxy runtime model, scope algorithm.
- `README.md`: Phase 2 features/limits, proxy usage, scope behavior, data locations.
- `SECURITY.md`: listener now exists; loopback default; scope enforcement; plaintext
  storage; CONNECT opacity; known limits.
- `CHANGELOG.md`: 0.2.0 entry.
- `docs/development/dependencies.md`: `httparse`, `http`, `sha2`, Tokio feature changes.
- `CONTRIBUTING.md`: proxy tests, fuzz direction, migration rule.

## 17. Left to the builder (no user input needed)

- Module names, exact signatures, and error enum layout inside the new crate.
- Counter field set and snapshot struct layout.
- Exact history filter UI spacing, empty states, and column widths.
- Test-origin helper structure and free-port strategy.
- Whether to split `http.rs` internally by request/response; only the public seams above
  are fixed.
