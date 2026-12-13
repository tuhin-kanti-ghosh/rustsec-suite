# Phase 4 Repeater Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the operator edit a captured or blank request and send it directly (scope-checked, plaintext or validated TLS), recording every attempt as a `source = repeater` exchange in history.

**Architecture:** New `client` module in `rustsec-proxy` (`send_direct`) reuses the strict parser, framing, resolve-and-connect, and body relay from the proxy path. Core-exposed `SendRepeater` op loads policy/settings, calls the engine on the worker runtime, persists the exchange, and emits `ExchangeCaptured`. UI adds a Repeater screen with structured fields plus load-from-exchange.

**Tech Stack:** Rust 2024, existing Tokio/rustls/egui stack; no new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-14-phase-4-repeater-design.md`

## Global Constraints

- Scope enforcement identical to proxy: `check_host`, then resolve once, `check_resolved` on all addresses, connect only to checked addresses. Repeater never connects out of scope.
- Upstream TLS verification uses native roots and is never disabled; test-only client-config override never reaches production paths.
- Every attempted send records an exchange; only validation failures produce no row. Raw sent head is the evidence (`request_head` = exact bytes sent).
- No storage schema change; `TrafficSource::Repeater` persists through the existing `source` column.
- No `unsafe`; UI does no networking/parsing of record (validation errors are inline UX checks only, the engine re-validates); gate per task: fmt, clippy `-D warnings`, targeted tests, workspace suite before the final task.

## Review Focus

- Out-of-scope or private-without-opt-in target → recorded blocked row, origin receives nothing, UI shows the error (not a silent failure or a sent request).
- User supplies stale `Content-Length`/`Transfer-Encoding` or duplicate `Host` → engine strips framing headers, canonicalizes Host, origin receives correctly framed bytes.
- HTTPS origin with untrusted certificate → recorded `upstream TLS failed` row; never a fallback to plaintext or unverified TLS.
- Malformed origin response → partial raw head retained with `status: None` (same evidence rule as the proxy).
- Slow/hanging origin → bounded by configured timeouts; exchange recorded with a timeout error, core worker unblocks afterward.

---

### Task 1: `TrafficSource::Repeater`, `DirectRequest`, storage source round-trip

**Files:**
- Modify: `crates/common/src/capture.rs` (`TrafficSource::Repeater`, `DirectRequest`), `crates/common/src/lib.rs`
- Modify: `crates/storage-engine/src/history.rs` (persist/parse real source)
- Test: `crates/storage-engine/tests/history.rs` (add repeater-source case)

**Interfaces:**
- Produces: `TrafficSource::{Proxy, Repeater}`; `DirectRequest { scheme, host, port, method, origin_form, headers: Vec<HeaderField>, body: Vec<u8> }` in `rustsec-common`.
- Storage: `insert_exchange` binds `source` text from `exchange.source` (`"proxy"`/`"repeater"`); `exchange()` parses it back, unknown text → `CorruptData`.

- [ ] **Step 1: Write failing test** — a repeater-source fixture exchange round-trips with `loaded.source == TrafficSource::Repeater`.
- [ ] **Step 2: Run it** — `cargo test -p rustsec-storage --test history` → FAIL (source lost / variant missing).
- [ ] **Step 3: Implement** the enum variant, `DirectRequest`, source text mapping both ways.
- [ ] **Step 4: Run tests** — `cargo test -p rustsec-storage -p rustsec-common` PASS.
- [ ] **Step 5: Commit** — `feat: add repeater traffic source and direct request type`.

---

### Task 2: `rustsec_tls::upstream_client_config()`

**Files:**
- Modify: `crates/tls-engine/src/authority.rs` (expose builder), `crates/tls-engine/src/lib.rs`
- Test: inline in `authority.rs`

**Interfaces:**
- Produces: `pub fn upstream_client_config() -> Result<Arc<ClientConfig>, TlsError>` — native roots only, ALPN `http/1.1`; refactor `build_client_config(&[])` into it so `InterceptionAuthority::new` shares the path.

- [ ] **Step 1: Write failing test** — config builds, `alpn_protocols == [b"http/1.1"]`, and a handshake to a foreign-CA origin leaf **fails** verification (proves roots are real, not empty-accepting).
- [ ] **Step 2: Run it** — `cargo test -p rustsec-tls` → FAIL (function missing).
- [ ] **Step 3: Implement** by delegating to the existing builder.
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** — `feat: expose native-roots upstream client config`.

---

### Task 3: Proxy `client::send_direct` engine

**Files:**
- Create: `crates/proxy-engine/src/client.rs`
- Modify: `crates/proxy-engine/src/lib.rs` (pub use), `crates/proxy-engine/src/forward.rs` (make `resolve_and_connect` + `ConnectFailure` `pub(crate)` if not already)
- Test: `crates/proxy-engine/tests/repeater.rs` (new; reuse `tests/support` origin helpers)

**Interfaces:**
- Consumes: Task 1 `DirectRequest`, `ScopePolicy::{check_host, check_resolved}`, strict parser/serializer/body relay from the proxy crate, Task 2 `upstream_client_config`.
- Produces:
  ```rust
  pub struct DirectSettings {
      pub connect_timeout: Duration,
      pub request_timeout: Duration,
      pub capture_limit: u64,
      pub tls_client_config: Option<Arc<rustls::ClientConfig>>, // tests only
  }
  pub async fn send_direct(
      request: &DirectRequest,
      policy: &ScopePolicy,
      settings: &DirectSettings,
  ) -> Result<CapturedExchange, String>
  ```
  `Err(String)` = validation only (bad scheme/method/host/port/path/headers), nothing recorded by caller. `Ok(exchange)` = every attempt outcome, with `source = Repeater`, scope decision, timings, `raw_head` = exact sent head.
  Engine steps: validate (scheme http/https, method token, host nonempty, port != 0, origin_form starts `/`) → strip `Content-Length`/`Transfer-Encoding`, canonicalize `Host` to `host[:port]` → build absolute-form head, parse-validate with `parse_request` → append `Content-Length` when body non-empty → `serialize_request_head` → scope `check_host` (blocked: `OutOfScope` row) → `resolve_and_connect` (private: `InScope` row; DNS/connect: `InScope` row with error) → TLS handshake if https (timeout `connect_timeout`; failure row `upstream TLS failed: …`) → write head (with `Expect` stripped by serializer; no 100-continue dance — body follows immediately) → relay body with capture → read response head skipping 1xx under total `request_timeout` deadline (malformed → partial `CapturedResponse`, error row) → body relay with per-I/O idle timeout and capture cap → exchange.

- [ ] **Step 1: Write failing tests** (in `tests/repeater.rs`):
  - `plain_get_round_trips_and_captures` — raw origin via `spawn_origin`-style helper accepts, asserts the wire head contains origin-form + `Connection: close`, client exchange has status/body.
  - `post_body_and_stale_framing_are_normalized` — request carries wrong `Content-Length: 999` and `Transfer-Encoding: chunked`; origin receives `Content-Length: 4` for body `ping` and no TE.
  - `out_of_scope_records_and_sends_nothing` — policy excludes host; origin listener sees no connection (assert via timeout accept), row `OutOfScope`.
  - `private_block_is_in_scope_without_opt_in`.
  - `connect_refused_is_recorded` (127.0.0.1:1 with opt-in on) — error contains `connect`.
  - `malformed_origin_head_is_retained`.
  - `https_round_trip_with_test_config` — TLS origin (test CA leaf for 127.0.0.1, pattern from `tls_interception.rs`), `DirectSettings.tls_client_config` trusts that CA; scheme `https` row captured.
  - `validation_errors_record_nothing` — bad path (no leading `/`) → `Err`.
  - `https_untrusted_origin_is_recorded` — same TLS origin but `tls_client_config: None` (native roots reject the test CA) → Ok(exchange) with error containing `upstream TLS`.
  - `silent_origin_times_out_and_is_recorded` — accept-and-hold origin, `request_timeout: 300ms` → exchange error contains `timed out`, returns promptly.
- [ ] **Step 2: Run** — `cargo test -p rustsec-proxy --test repeater` → FAIL (module missing).
- [ ] **Step 3: Implement `client.rs`** reusing `http::{parse_request, parse_response, serialize_request_head, read_head}`, `body::{BodyCapture, relay_body}`, `forward::resolve_and_connect`. Response 1xx-skip loop mirrors `forward_connected` without cancellation.
- [ ] **Step 4: Run tests** — `cargo test -p rustsec-proxy` PASS (new + existing suites).
- [ ] **Step 5: Commit** — `feat: add direct request sending engine`.

---

### Task 4: Core `SendRepeater` op

**Files:**
- Modify: `crates/core/src/error.rs` (`InvalidRequest(String)`), `crates/core/src/core.rs` (`send_repeater`), `crates/core/src/ops.rs` (variants + arms)
- Test: `crates/core/tests/repeater_ops.rs` (new; local std-TCP origin thread)

**Interfaces:**
- Produces: `OpRequest::SendRepeater { project_id, request: DirectRequest }`, `OpOutcome::RepeaterSent { project_id, exchange: Box<CapturedExchange> }`, `SuiteCore::send_repeater(project_id, request) -> Result<CapturedExchange, CoreError>`.
- `send_repeater` flow: `active_store` check → load rules + metadata flag → `DirectSettings` from config (`tls_client_config: None`) → `send_direct` (`Err(msg)` → `CoreError::InvalidRequest`) → `store.insert_exchange` → emit `ExchangeCaptured` → return exchange.

- [ ] **Step 1: Write failing tests** — send GET to a std-TCP origin through `CoreOps` → `RepeaterSent`, row listed by `ListExchanges` with source repeater; bad path → `Failed`, no new rows; no open project → `Failed` mentions not open.
- [ ] **Step 2: Run** — `cargo test -p rustsec-core --test repeater_ops` → FAIL (variants missing).
- [ ] **Step 3: Implement** op + core method + error variant.
- [ ] **Step 4: Run tests** — `cargo test -p rustsec-core` PASS.
- [ ] **Step 5: Commit** — `feat: expose repeater sends through core ops`.

---

### Task 5: UI Repeater screen

**Files:**
- Create: `crates/app-ui/src/screens/repeater.rs`
- Modify: `crates/app-ui/src/screens/mod.rs`, `crates/app-ui/src/app.rs` (Screen::Repeater, `RepeaterState`, outcome arm, navigation), `crates/app-ui/src/screens/project.rs` (Repeater button), `crates/app-ui/src/screens/exchange.rs` ("Send to Repeater" button)
- Test: inline in `app.rs`

**Interfaces:**
- Consumes: Task 4 op/outcome, `DirectRequest`, detail-view helpers (`mask_header_value`, `body_preview` are in `exchange.rs` — reuse via `pub(crate)` visibility or duplicate the 5-line calls for headers text; prefer lifting `headers_text`/`body_preview` to `pub(crate)` in exchange.rs and importing).
- Produces: `RepeaterState { scheme_https: bool, host: String, port_text: String, method: String, path: String, headers_text: String, body_text: String, captured_body: Option<Vec<u8>>, result: Option<Box<CapturedExchange>>, error: Option<String> }` on `SuiteApp`; `load_repeater_from_exchange(&Detail)` filling fields (headers from typed fields, `Host` line from exchange host:port; body text when UTF-8-clean else `captured_body = Some(bytes)` + note).

- [ ] **Step 1: Write failing state test** — load fixture detail → fields match (method/host/port/path/headers); binary body → `captured_body.is_some()`; `RepeaterSent` outcome stores `result`.
- [ ] **Step 2: Run** — `cargo test -p rustsec-ui --lib` → FAIL (state/screen missing).
- [ ] **Step 3: Implement screen** — fields with inline validation (port parse, header lines `Name: value`, path starts `/`, method nonempty); Send builds `DirectRequest` (body = captured bytes when `captured_body` present and body_text unchanged, else `body_text.into_bytes()`; track text edits by comparing against pre-edit snapshot and clearing `captured_body`); result panel like exchange detail (status, masked headers, body preview, error banner). Navigation: Project card button "Repeater"; detail-screen button loads + switches.
- [ ] **Step 4: Run tests + clippy** — `cargo test -p rustsec-ui && cargo clippy -p rustsec-ui --all-targets -- -D warnings` PASS.
- [ ] **Step 5: Commit** — `feat: add repeater screen`.

---

### Task 6: Docs, live acceptance, full gate

**Files:**
- Modify: `README.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/architecture/overview.md`, `CONTRIBUTING.md`
- Temporary harness (deleted before commit): `crates/proxy-engine/examples/acceptance_repeater.rs`

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Live acceptance** — harness: local Python origin + `send_direct` plain POST (assert origin log shows normalized framing) and `https://example.com` GET with native roots (assert 200 exchange printed); out-of-scope send returns recorded blocked exchange. Delete harness after.
- [ ] **Step 2: Update docs** — Phase 4 status, Repeater usage (load from detail, edit, send; recorded in history as repeater), security notes (scope checks at send time, worker-blocking timeouts, binary-body send-as-captured limit), changelog `0.4.0`.
- [ ] **Step 3: Full gate**

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTSEC_CONFIG_DIR=/tmp/rustsec-p4/config RUSTSEC_DATA_DIR=/tmp/rustsec-p4/data cargo run -p rustsec-app -- --headless-check
```

Expected: all pass, headless prints `ok`.

- [ ] **Step 4: Commit** — `docs: record phase 4 repeater`.
