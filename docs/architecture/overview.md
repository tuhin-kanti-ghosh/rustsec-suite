# RustSec Suite — Architecture Overview

Status: Phases 1-17 implemented (proxy, scope, history, CONNECT, TLS interception, Repeater, Intruder, Scanner, Reporting, WebSocket, Plugins, live interception, auth profiles, upstream pooling, report templates, large-body spill, Intruder attack modes, saved Repeater requests and Intruder attack presets). This document describes
the target architecture and the decisions Phases 1-2 fix. Features described for later
phases are explicitly marked as designed, not implemented.

Phase 2 implementation notes:

- `rustsec-proxy` may depend on `rustsec-storage` and `rustsec-event-system`
  (infrastructure below `core`); the graph remains one-way:
  `app -> app-ui -> core -> proxy -> {storage, events} -> common`.
- The proxy runs on its own thread/current-thread runtime with its own project pool and
  a bounded writer (64 messages). Capture memory is bounded by 16 slot permits carried
  with queued exchanges (worst case about 16 x 2 x capture cap). A full queue or slot
  set applies backpressure; a failed insert increments `storage_errors`, emits
  `ProxyWarning`, and drops only that exchange.
- Shutdown contract: stop accepting, cancel tasks to finalize partial rows with
  `proxy stopped`, 2 s grace, abort stragglers with a warning, 2 s writer drain, then
  `ProxyStopped`. `ProxyHandle::drop` provides the same path on window close.
- Timeouts: `connection_timeout_secs` bounds DNS plus connect across all candidate
  addresses; `request_timeout_secs` is a total head-read deadline and a per-I/O idle
  timeout for body relay; CONNECT tunnels are exempt.
- Evidence provenance: generated responses and CONNECT leave `response_head` NULL
  (a cleanly finished CONNECT records status 200); malformed origin heads retain their
  partial raw bytes. `scope_status` is `in_scope`/`out_of_scope`/`unknown`; private
  blocks are `in_scope` with a target-policy error, and `unknown` means no scope
  decision was reached.
- Schema: migrations `0002_proxy.sql` (metadata flag, `scope_rules`) and
  `0003_history.sql` (`http_exchanges`, `http_bodies`) extend the Phase 1 project DB.

## 1. Product boundary

RustSec Suite is an offline-first, local web application security workbench. The operator
authorizes a target and configures a client to use the local proxy. The suite only tests
systems listed in the project's scope.

Hard boundaries:

- The proxy binds to loopback by default. Binding elsewhere requires an explicit security
  acknowledgement in configuration.
- Active testing is blocked for out-of-scope destinations.
- No stealth, evasion, credential theft, persistence, or destructive automation.
- No telemetry, no background uploads, no cloud dependency.
- Captured secrets are masked in the UI and redacted on export by default.
- Nothing that is not implemented is exposed in the UI as a working control.

## 2. Known risks and hard problems

These are the risks that shape the design; they are not solved by Phase 1.

| Risk | Why it matters | Mitigation direction |
| --- | --- | --- |
| HTTP parser differentials | Proxy and origin disagreeing on message boundaries enables request smuggling | Preserve raw bytes; validate `Content-Length`/`Transfer-Encoding` before forwarding; reject ambiguous framing; fuzz the parser |
| TLS interception is not universal | Certificate pinning, mTLS, QUIC/HTTP3, and non-proxy-aware clients break it | Document limits; never disable upstream verification; clear per-connection errors; no interception claim in UI |
| CA private key compromise | A stolen CA key allows issuing trusted certificates | Generate on explicit action; 0600 file or OS secret store; never expose to plugins; rotation and removal flow |
| Scope bypass | DNS rebinding, redirects, alternate IP encodings, and redirects can escape scope | Re-resolve and re-check scope per connection and per redirect; block link-local, loopback, cloud metadata, and private ranges unless explicitly authorized |
| Memory exhaustion | Large or streaming bodies can exhaust RAM | Bounded buffers; spill to disk above threshold; per-project and global limits; backpressure |
| SQLite write contention | History and findings write concurrently with UI reads | WAL mode, small write batches, separate reader pool, pagination, indexes |
| UI stalls | Network or scan work on the UI thread freezes the window | UI only submits commands to a bounded worker; results stream back through typed events |
| Plugin escape | Plugins execute untrusted code | Wasmtime sandbox, no host filesystem/network by default, fuel/time/memory limits, explicit approval |
| False positives | Weak evidence erodes trust | Every finding requires evidence and reproduction steps; confidence levels are separate from severity |
| Report overclaiming | A report that says "secure" misleads clients | Reports state what was tested and what was not; no blanket "secure" language |

## 3. Workspace

The target workspace is the crate list in the master specification. Phase 1 creates only
crates that contain working code, so no placeholder crate exists:

```text
rustsec-suite/
├── crates/
│   ├── common/           domain identifiers, project names, private-file helpers
│   ├── event-system/     typed bounded event bus
│   ├── configuration/    TOML config, paths, validation, atomic writes
│   ├── storage-engine/   SQLite pools, migrations, global registry, project stores
│   ├── core/             orchestration, project lifecycle, async worker bridge
│   ├── app-ui/           egui screens and theme; no networking
│   └── app/              binary, logging, composition root, headless check
├── docs/
│   ├── architecture/
│   └── development/
└── .github/workflows/
```

Dependency direction is one-way:

```text
app -> app-ui -> core -> storage -> common
             \-> event-system
app -> configuration -> common
core -> configuration, storage, event-system, common
```

`common` has no workspace dependencies. `storage` never depends on `core`. The UI never
depends on storage or SQLite; it talks to `core` through the worker bridge.

Crates for the proxy, TLS, HTTP, WebSocket, scanner, intruder, plugins, and reporting are
created in the phase that implements them, never as empty shells.

## 4. Core HTTP request and response model (Phase 2 design)

Canonical rule: the raw message bytes are the source of truth. Pretty views are derived and
never written back silently. A manual edit creates a new request record; the original is
retained for comparison.

```rust
pub struct CapturedExchange {
    pub request_id: RequestId,
    pub started_at: DateTime<Utc>,
    pub source: TrafficSource,          // Proxy, Repeater, Intruder, Scanner, Api
    pub scope: ScopeStatus,             // InScope, OutOfScope, Unknown
    pub request: CapturedRequest,
    pub response: Option<CapturedResponse>,
}

pub struct CapturedRequest {
    pub method: Method,                 // validated ASCII token
    pub target: RequestTarget,          // origin-form or absolute-form, raw preserved
    pub version: HttpVersion,
    pub headers: HeaderList,            // ordered; duplicate names; original casing
    pub body: BodyRef,
    pub tls: Option<TlsInfo>,           // SNI, version, ALPN, peer certificate summary
}

pub struct CapturedResponse {
    pub status: StatusCode,
    pub reason: Option<String>,
    pub version: HttpVersion,
    pub headers: HeaderList,
    pub body: BodyRef,
    pub timing: ExchangeTiming,         // connect, ttfb, total, all monotonic -> duration
}

pub struct BodyRef {
    pub storage: BodyStorage,           // Inline(Arc<[u8]>), File { path, offset, len }, Unavailable
    pub observed_len: u64,
    pub truncated: bool,
    pub sha256: [u8; 32],
}
```

Rules:

- `Content-Length` and `Transfer-Encoding` are both inspected; conflicting framing is
  rejected before forwarding.
- Untouched requests are forwarded from the original byte buffer where possible.
- Editing a body recalculates `Content-Length` and invalidates the cached hash.
- Capture buffers request and response bodies in memory only up to
  `storage.max_body_bytes`; bytes beyond the cap are truncated. At persistence,
  captured bodies larger than 1 MiB spill to private per-exchange files under
  `<project>/bodies/` referenced from `http_bodies`, not stored inline.
- Binary content is detected rather than decoded as text.
- Sensitive values are tagged for masking, not removed from evidence.

## 5. Proxy lifecycle (Phase 2 design)

```text
Stopped -> Starting -> Running -> Draining -> Stopped
                \-> Failed
```

- `Starting`: bind the listener, build the rustls configuration (if interception is on),
  create the bounded accept loop.
- `Running`: accept tasks are tracked in a `JoinSet` and gated by a semaphore; per-connection
  timeouts and a global cancellation token apply.
- `Draining`: stop accepting, cancel in-flight work, wait up to a bounded grace period, then
  abort remaining tasks. Publish a final counter snapshot.
- `Failed`: bind/TLS setup errors are surfaced with the address and reason; the UI shows
  `Stopped`, never a false `Running` state.

Counters (connections, active requests, bytes, errors) are atomics sampled by the UI, not
sent through the event bus. Lifecycle transitions are events.

Phase 4 notes: the Repeater (`rustsec_proxy::client::send_direct`) reuses the
proxy parser/framing/resolve path, canonicalizes Host and framing headers at
send time, and records every attempt with `source = repeater` (no schema change;
the stored source text is now faithful for both sources). Sends run on the core
worker bounded by configured timeouts; TLS sends use the native-roots client
config from `rustsec-tls`.

Phase 5 notes: Intruder runs on its own engine thread in `rustsec-proxy`
(bounded at 10 concurrent `send_direct` calls, policy snapshot at start),
persisting `intruder_runs`/`intruder_results` (migration `0004`) alongside the
`source = intruder` exchanges. Cancellation aborts in-flight sends and
finalizes the run row; dropping the handle (project switch/close/window
close) follows the same path.

Phase 6 notes: the site map is derived from exchanges on demand (no stored
table); passive checks are pure functions over detail-loaded exchanges;
active probes run on a scanner engine thread through `send_direct`
(`source = scanner`), capped at 50 GET templates. Findings dedupe on
check+target among open/acknowledged rows (migration `0005`).

Phase 7 notes: notes are single-parent rows (migration `0006`) shown in
exchange/finding detail; reports are rendered by core as escaped,
self-contained HTML (evidence snippets only, no bodies) and written via the
private atomic writer into `<project>/reports/`. Report templates were deferred
to Phase 14.

Phase 8 notes: WebSocket upgrades are detected in the strict parser and
relayed frame-by-frame after the 101 handshake; only frame metadata is
stored (migration `0007`). Frame payloads stream through unbuffered and
uninspected, preserving peer masking verbatim.

Phase 9 notes: plugins are WASI command modules executed by
`rustsec-plugins` on a dedicated OS thread (the sync preview1 linker cannot
run inside a Tokio runtime), with fuel metering, a 64 MiB store limit, and a
1 MiB stdout cap, and no preopens/env/args. The only hook is
`transform_request_headers`, applied in the Repeater send path; plugin
errors abort the send. Plugin files live under `<project>/plugins/`
(migration `0008`).

Phase 10 notes: live interception pauses requests and/or responses with a
hold timeout and unmodified auto-forward, bounded body buffering (fixed-length
and chunked within the limit), fixed destination authority, recomputed framing
headers, and ordered match-and-replace rules on headers or bodies.

Phase 11 notes: HTTP/1.1 client keep-alive reuses connections for sequential
and pipelined plaintext requests and across intercepted HTTPS tunnel requests;
intercepted tunnels reuse one upstream TLS connection. `Connection` headers are
normalized per hop; HTTP/1.0, `Connection: close`, close-delimited responses,
and origin-close responses end the client connection. Plain HTTP opened a fresh
upstream connection per exchange until Phase 13.

Phase 12 notes: auth profiles are per-project named header sets stored as JSON
in `auth_profiles` (migration `0009`), validated on create (token header names,
no control characters or CR/LF, unique names and header names, bounded count
and size), and applied in core at send time. Repeater applies the selected
profile after header plugins; Intruder applies it to the template before
fan-out. Profile headers replace same-named request headers
case-insensitively and are appended in profile order. Values are masked in the
UI until revealed and never logged.

Phase 13 notes: plain HTTP reuses idle upstream connections from a shared pool
keyed by host and port (32 idle connections total, 30 s idle timeout, evicting
the oldest when full). Checkout prunes expired entries, discards sockets that
are readable (EOF or unsolicited bytes), and rechecks the peer address against
the current scope policy so a tightened policy cannot be bypassed. A connection
returns to the pool only when the request asked for keep-alive, the response
was fully read and framed as reusable, and no relay error occurred. If a pooled
connection fails before any response bytes for an idempotent bodyless request,
the exchange is retried once on a fresh connection; requests with bodies and
non-idempotent requests are never retried, and request interception disables
retry.

Phase 14 notes: report templates are per-project named HTML bodies stored in
`report_templates` (migration `0010`, up to 32 per project, 64 KiB per body).
Bodies are validated on create (non-empty, known placeholders only, must
include `{{findings}}`). The renderer substitutes `project_name`,
`generated_at`, `disclaimer`, `scope`, `findings`, and `scan_runs` in one pass
with escaped values, so placeholder text inside evidence is never expanded and
custom templates control layout. The built-in layout remains the default; false
positives stay excluded unless requested, then appear within `{{findings}}`.

Phase 15 notes: captured request and response bodies larger than 1 MiB are
written atomically to private files (`<project>/bodies/<exchange-id>-<direction>.bin`,
directory `0700`, file `0600`) during `insert_exchange`; `http_bodies` stores an
empty inline blob with `spilled = 1` (migration `0011`). Spill happens at
persistence time, not during streaming capture, so RAM remains bounded by
`storage.max_body_bytes` and oversized captures are still truncated. Read-back
verifies the stored SHA-256 and length consistency, returning corrupt-data
errors when a file is missing or tampered. Clearing history and retention
purges delete spill files; a failed insert removes newly written files and
leaves an existing exchange's file untouched.

Phase 16 notes: Intruder supports four attack modes over `{{payload}}` markers:
Sniper (exactly one marker, one payload set, one attempt per payload),
Battering ram (one payload set; every marker gets each payload), Pitchfork (one
payload set per marker, advanced in lockstep and stopped at the shortest set),
and Cluster bomb (one set per marker, every combination, capped at 5,000 total
attempts). Markers are counted and substituted in field order: scheme, host,
method, target, header names and values in order, then body, with at most 16
markers and 5,000 payloads per set. Runs store `mode` in `intruder_runs` and
the per-attempt payload tuple as JSON in `intruder_results.payloads` (migration
`0012`); legacy rows without that column read back as one payload. Concurrency
and cancellation behavior is unchanged.

Phase 17 notes: Repeater requests and Intruder attack presets are saved per
project in `saved_requests` and `intruder_attacks` (migration `0013`). Each row
stores a named `DirectRequest` (scheme, host, port, method, origin-form, JSON
headers, and the raw body) and, for presets, the mode plus JSON payload sets.
An optional `auth_profile_id` references `auth_profiles` with
`ON DELETE SET NULL`, so deleting a profile clears the reference without
rewriting the saved request or template. Names are unique per table, each list
is capped at 64, and saved headers, bodies, and payload sets are size-bounded.
Intruder presets are validated against the same marker/mode/payload rules as a
run before insertion. The Repeater and Intruder screens load the lists when the
project opens and on screen entry; Repeater bodies are stored verbatim,
including binary bytes.

## 6. TLS interception workflow (Phase 3 implemented)

Phase 3 notes: `rustsec-tls` owns CA generation (`<data>/ca/`, key `0600`, never
exposed past the crate), leaf minting (in-memory cache, 7-day leaves, 10-year CA),
and rustls configs (ring provider). Enablement is `security.tls_interception_enabled`
(default off, requires a CA) and applies live to the running proxy through the same
`Arc<RwLock<...>>` sharing as scope policy. Upstream TLS completes **before** the
`200` reply so verification failures map to generated 502/504 CONNECT rows; client
handshake failures (wrong trust, h2-only ALPN, SNI mismatch with the CONNECT
authority) are recorded rows. Decrypted streams reuse the plaintext exchange flow
with scheme `https`; no schema change was needed. HTTP/2, QUIC, upstream mTLS, and
pinning remain non-goals with recorded errors.

1. User explicitly generates the local CA. No silent install.
2. CA private key is written with 0600 permissions in the data directory (OS keyring is the
   preferred upgrade) and never leaves the TLS engine.
3. Client sends `CONNECT host:443`.
4. Proxy validates the destination against scope and policy, then replies `200`.
5. Proxy terminates the client TLS using a cached leaf certificate for `host`, signed by the
   local CA, with SAN/CN set to the requested hostname. Leafs are cached by host and rotated
   before expiry.
6. Proxy opens a validated upstream TLS connection (SNI, ALPN `h2`/`http/1.1`). Upstream
   certificate errors are never disabled.
7. Decrypted HTTP flows through the HTTP engine and back.
8. Pinning, mTLS, QUIC, and unsupported clients produce a clear error; they are documented
   as non-interceptable rather than retried in a loop.

## 7. Event system

Phase 1 uses a typed `AppEvent` enum over a bounded `tokio::sync::broadcast` channel
(capacity 256). Properties:

- Asynchronous dispatch, multiple subscribers, ordered per subscriber.
- Slow subscribers receive `Lagged(n)` instead of blocking publishers; the UI reports missed
  events. No unbounded queue exists.
- The proxy hot path will use a bounded mpsc for persistence and emit lifecycle/capture
  events; request bodies never travel through the event bus.
- IDs are strongly typed (`ProjectId`, later `RequestId`, `FindingId`).

## 8. Storage schema

Phase 1 implements two databases:

Global registry `app.db`:

```sql
CREATE TABLE projects (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, last_opened_at TEXT,
  archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0,1))
);
CREATE INDEX idx_projects_last_opened ON projects(last_opened_at DESC);
```

Project database `project.db`:

```sql
CREATE TABLE project_metadata (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
```

The full project schema (implemented across later phases) adds `scope_rules`, `http_exchanges`,
`http_headers`, `http_bodies`, `site_map_entries`, `findings`, `scan_runs`,
`saved_requests`, `intruder_attacks`, `auth_profiles`, `plugins`, `notes`, and
`report_templates`. Large history tables are paginated; bodies above a threshold live in
files referenced by `http_bodies`, not in row blobs.

Timestamps are RFC 3339 UTC text. Project data directories are created with 0700 mode on
Unix; database files are set to 0600 after creation. WAL mode is enabled with a busy
timeout.

## 9. Security boundaries

- Configuration rejects a non-loopback listen address unless `security.allow_remote_bind`
  is true; the UI does not expose that toggle in Phase 1.
- Project directories are unique (`<slug>-<uuid8>`) and private; project names cannot
  escape the projects root.
- Errors include context; secrets are never logged by Phase 1-2 code. The proxy logs
  at most host/status/reason category - never header values or body content. Captured
  data itself is stored complete and plaintext in the project database.
- Plugins and the CA do not exist yet, so there is no host escape surface to sandbox today.
- The app is offline; the only file access is configuration, logs, and project storage.

## 10. Testing strategy

- Unit tests per crate for identifiers, names, config validation, migrations, and row
  mapping.
- Integration tests for the project lifecycle and the worker bridge, using temporary
  directories and real SQLite files.
- Security tests: non-loopback config rejection, corrupt database file handling, path
  traversal names, permission checks on Unix.
- Later phases: local vulnerable lab containers, wiremock upstreams, fuzz targets for HTTP
  and TLS boundary parsers, criterion benchmarks for proxy throughput and history search,
  and fault injection for database recovery.
- CI runs formatting, Clippy with warnings denied, workspace tests, dependency advisories,
  and license checks.

## 11. Phase 1 acceptance mapping

| Requirement | Implementation |
| --- | --- |
| Cargo workspace | 7 working crates, pinned workspace dependencies |
| Application bootstrap | `rustsec-app` binary, logging, config load, clean shutdown |
| Basic GUI | egui project launcher, project overview, settings, status bar |
| Logging | Private append-only file with level from config |
| Configuration | TOML load/create/save, validation, atomic private writes |
| SQLite storage | bundled SQLite, WAL, embedded migrations, global + project DBs |
| Event system | typed bounded broadcast bus with tests |
| Project management | create, list, open, rename, close; registry + per-project DB |
| No fake controls | only implemented actions are rendered |
| Tests | unit + integration + worker tests; fmt/clippy/test in CI |
