# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic
versioning.

## [0.10.0] - 2026-12-19

### Added

- Saved Repeater requests and Intruder attack presets: named per-project
  configurations stored by migration `0013` (`saved_requests`,
  `intruder_attacks`), capped at 64 of each per project. A saved request keeps
  the structured request (including raw header bytes and binary bodies); a
  preset keeps the template, mode, payload sets, and optional auth profile.
  The Repeater and Intruder screens save, load, and delete entries, and an
  auth-profile reference is cleared when that profile is deleted.
- Intruder attack modes: Sniper (one `{{payload}}` marker, one payload set),
  Battering ram (one payload set replacing every marker), Pitchfork (one payload
  set per marker, advanced in lockstep and stopped at the shortest set), and
  Cluster bomb (one set per marker, every combination, capped at 5,000 total
  attempts). Templates support up to 16 markers and payload sets hold up to
  5,000 payloads each. Migration `0012` stores the run mode and each attempt's
  per-marker payload tuple; legacy result rows read back as a single payload.
  The Intruder screen selects the mode, edits one payload set per marker, and
  shows every payload in an attempt's result row.
- Large-body file spill: captured request and response bodies larger than 1 MiB
  are written atomically to private (`0600`) files under `<project>/bodies/` and
  referenced from `http_bodies` (migration `0011`) instead of stored inline.
  Read-back verifies the stored SHA-256 and length, reporting missing or
  tampered files as corrupt data. Clearing history and retention purges delete
  spill files, and a failed insert removes newly written files without touching
  an existing exchange. In-memory capture remains bounded by
  `storage.max_body_bytes`; oversized captures stay truncated.
- Report templates: per-project named HTML templates (migration `0010`) with
  fixed placeholders (`project_name`, `generated_at`, `disclaimer`, `scope`,
  `findings`, `scan_runs`). `{{findings}}` is required; bodies are validated on
  create (size, known placeholders), values are HTML-escaped and substituted in
  one pass so placeholder text inside evidence is not expanded. The built-in
  layout remains the default; templates can be added, selected for export, and
  deleted on the Findings screen (up to 32 per project).
- Auth profiles: named reusable header sets stored per project (migration
  `0009`) and selectable in Repeater and Intruder. Profile headers are applied
  at send time after Repeater header plugins, replace same-named request headers
  case-insensitively, and are validated on create (token header names, no
  control characters or CR/LF, unique header names, size and count caps).
  Values stay masked in the Auth profiles screen until revealed.
- Interception hold timeout (`proxy.intercept.hold_timeout_secs`, default 120 s,
  range 5-3600): a paused message left untouched is forwarded unchanged, with an
  `InterceptExpired` event before `InterceptResolved`.
- Intercept screen: **Forward all** and **Drop all** buttons resolve every pending
  message in one action, and a hold timeout control edits the live setting.
- Chunked request and response body interception within the configured body
  limit: chunked bodies are decoded for editing and body rules, then forwarded
  with recomputed `Content-Length` (trailers dropped). Oversized chunked streams
  fall back to streaming with a warning instead of pausing.
- HTTP/1.1 keep-alive: client connections are reused across sequential (and
  pipelined) plaintext requests and across intercepted HTTPS tunnel requests.
  `Connection` headers are normalized per hop, response framing boundaries are
  respected, and HTTP/1.0, `Connection: close`, close-delimited responses, and
  origin-close responses terminate the client connection. Intercepted HTTPS
  tunnels reuse the upstream TLS connection and send TLS `close_notify` on
  shutdown.
- Upstream keep-alive pooling for plain HTTP: idle upstream connections are
  reused across client connections for the same host and port, bounded to 32
  idle connections with a 30 s idle timeout. Checkout discards closed sockets
  and rechecks the peer address against the current scope policy; connections
  return to the pool only after a fully framed, reusable response. Idempotent
  bodyless requests are retried once on a fresh connection if a pooled
  connection fails before any response bytes; other failures surface as before.

### Fixed

- Chunked relay now reads directly from the buffered reader instead of wrapping
  it, removing read-ahead buffering that would corrupt subsequent exchanges on a
  persistent connection.
- Close-delimited responses skipped by interception or a body rule now emit a
  warning instead of falling through silently.

## [0.9.2] - 2026-12-14

### Added

- Live interception (Intercept screen): pause requests and/or responses at the
  proxy, edit method, path, status, headers, and body, then forward or drop.
  The destination authority stays fixed while a message is paused and framing
  headers are recomputed after every edit. Chunked bodies and bodies above the
  configured limit pass through unpaused.
- Match-and-replace rules: literal search-and-replace on header values or
  bodies, per direction, applied in rule order. Framing headers are never
  rewritten.

## [0.9.1] - 2026-12-14

### Changed

- Upgraded Wasmtime and wasmtime-wasi from 24.0.13 to 51.0.1, clearing the
  RustSec advisories that affect the 24.x line. Minimum Rust is now 1.97.
- Workspace path dependencies now carry explicit versions, and `cargo-deny`
  allows the Boost, SIL Open Font, and Ubuntu font licenses.
- CI now relies on `cargo-deny` for advisories instead of running a second,
  duplicate `cargo-audit` job. This also stops unmaintained-dependency notices
  from failing every push.

### Fixed

- Clippy 1.100 `assert_is_empty` warnings in tests (asserts now carry
  failure messages).

## [0.9.0] - 2026-12-14

### Added

- Plugin system (`rustsec-plugins`): per-project WASM command modules run
  under Wasmtime (preview1, fuel + memory limits, no host access) that
  transform Repeater request headers via a JSON stdin/stdout contract.
  Import validates wasm magic and size (16 MiB), copies the file into the
  project, and enables immediately; failures abort the send visibly.
- Linux release tarball (`scripts/package-release.sh`) with a user-level
  installer, icon, and desktop entry.

## [0.8.0] - 2026-12-14

### Added

- WebSocket support in the proxy: scope-checked upgrade handshakes (101)
  over plaintext or intercepted TLS, verbatim frame relay, and per-frame
  metadata rows (`ws_frames`, migration 0007) browsable in exchange detail.
  Non-WebSocket upgrades still receive 501.

## [0.7.0] - 2026-12-14

### Added

- Notes attached to captured exchanges and findings (one parent, cascade
  with exchange deletion), editable from both detail screens.
- HTML report export: scope rules, findings grouped by severity (false
  positives excluded unless opted in), and recent scan runs, rendered with
  full escaping and written atomically to `<project>/reports/`.

## [0.6.0] - 2026-12-14

### Added

- Site map derived from captured history (hosts/paths with counts and last
  status), shown on the Target screen.
- Scanner: eight passive checks over captured responses (CSP/HSTS/XCTO/frame
  protection, cookie flags, CORS wildcard, Server banner, Referrer-Policy)
  plus three active probes (query reflection, CORS origin reflection, TRACE)
  run by a cancellable background engine. Findings persist with dedupe and
  triage statuses; scan runs are recorded.

## [0.5.0] - 2026-12-14

### Added

- Intruder (Sniper): substitute `{{payload}}` in a request template with each
  line of a payload list and send concurrently (bounded at 10 in flight,
  5000 payloads max). Runs execute on a dedicated engine thread; progress and
  completion stream as events and can be cancelled from the UI.
- Storage: `intruder_runs`/`intruder_results` (migration 0004); every attempt
  is also a full `source = intruder` exchange in history, with validation
  failures recorded as error-only results.

## [0.4.0] - 2026-12-14

### Added

- Repeater: load any captured request into structured editing fields (scheme, host,
  port, method, path, headers, body), send it directly with identical scope
  enforcement, and view the response in place. Binary captured bodies can be resent
  verbatim until edited.
- Direct send engine in `rustsec-proxy` reusing the strict parser/framing and
  resolve-and-connect scope path; every attempt is recorded as a
  `source = repeater` exchange (including blocked, connect/TLS failures, and
  malformed responses with partial heads retained).

### Security

- Stale user-supplied `Content-Length`/`Transfer-Encoding` and duplicate `Host`
  headers are normalized away at send time; HTTPS sends always verify against
  native roots.

## [0.3.0] - 2026-12-14

### Added

- Optional TLS interception (`rustsec-tls`): explicit local CA generation under
  `<data>/ca/` (0600 key, fingerprint in Settings), per-host leaf minting with
  in-memory caching, and `CONNECT` termination that opens a validated upstream TLS
  connection (native roots, ALPN `http/1.1`) before replying `200`.
- Intercepted exchanges are captured through the Phase 2 engine as scheme `https`
  rows with decrypted heads/bodies; handshake and upstream-verification failures are
  recorded rows with clear errors, never bypassed.
- Settings TLS card (status, copy certificate, generate/replace with confirmation,
  immediate enable toggle), proxy-card interception indicator, and an intercepted
  note in exchange detail.

### Security

- Interception off by default; enabling requires a generated CA, and starting the
  proxy with interception on but no usable CA fails visibly instead of downgrading.
- No storage schema change; opaque CONNECT behavior is unchanged when interception
  is off.

## [0.2.0] - 2026-12-14

### Added

- Scope-enforced HTTP/1.1 forward proxy (`rustsec-proxy`): strict head parsing and
  framing validation, streamed body relay with capped capture, generated error
  responses, and opaque `CONNECT` tunnels recorded as metadata.
- Per-project scope rules (exact host, `*.` wildcard, optional port, CIDR) with
  resolved-address private-target policy; empty includes deny all and excludes win.
- Per-project captured history: raw heads, decoded bodies, timings, scope decisions,
  evidence provenance (generated responses have no origin head; malformed origin
  heads retain their partial bytes), retention purge on project open, and manual
  clearing.
- Proxy card on the project screen (state, counters, start/stop), HTTP history and
  exchange detail screens with sensitive-header masking, and a scope screen whose
  changes apply immediately, including to a running proxy.
- Bounded capture memory (16 slots, 64-message writer queue), storage failures that
  surface as warnings instead of stopping the listener, and a bounded shutdown drain
  used by stop, project switch/close, and window close.

### Security

- Proxy binds loopback by default; resolved private/loopback/link-local targets are
  blocked unless the project opts in; all DNS answers are checked before connecting.
- `CONNECT` payload is never inspected or stored; no TLS interception or certificate
  verification bypass exists in this phase.

## [0.1.0] - 2026-12-13

### Added

- Seven-crate Rust workspace with edition 2024, shared lints, and pinned dependencies.
- Native egui desktop shell with dark and light themes, project launcher, project
  overview, settings, dialogs, and status bar.
- Project lifecycle: create, list, open, rename, close; per-project directory and SQLite
  database plus a global registry.
- Embedded SQLite migrations, WAL mode, private file permissions, and atomic configuration
  writes.
- Validated TOML configuration with environment path overrides and forward-compatible
  proxy settings.
- Bounded typed event bus and a dedicated core worker with non-blocking UI outcomes.
- Structured file logging with configurable level.
- `--headless-check` startup verification and clean worker shutdown.

### Security

- Non-loopback proxy bind addresses are rejected unless explicitly allowed in
  configuration; the UI does not expose the toggle in Phase 1.
- Project names are normalized and slugged so they cannot escape the projects root.
- Corrupt databases fail closed and are not overwritten.

### Not included

- Proxy listener, HTTP history, TLS interception, scanner, intruder, plugins, and reports.
