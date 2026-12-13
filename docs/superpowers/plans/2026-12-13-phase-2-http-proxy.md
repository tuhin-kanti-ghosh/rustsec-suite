# Phase 2 — Plaintext HTTP Proxy and History Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a scope-enforced local HTTP/1.1 forward proxy to RustSec Suite that captures plaintext request/response exchanges into the project database and exposes them through history, detail, scope, and proxy-control UI.

**Architecture:** A new `rustsec-proxy` crate owns strict HTTP parsing, body framing, scope evaluation, a per-project SQLite writer, and its own thread/runtime. Shared capture and scope types live in `rustsec-common`. `rustsec-core` gains an active-project store and proxy handle, exposes new `CoreOps` commands, and relays summaries via the event bus. `rustsec-ui` adds proxy, history, detail, and scope screens over those outcomes.

**Tech Stack:** Rust 1.95+ (edition 2024), Tokio (current-thread runtime, net, io-util), `httparse`, `http`, `sha2`, SQLx/SQLite, eframe/egui 0.38.

**Spec:** `docs/superpowers/specs/2026-12-13-phase-2-http-proxy-design.md`

## Global Constraints

- Stable Rust 1.95+, edition 2024, no `unsafe`; `cargo clippy --workspace --all-targets -- -D warnings`.
- Phase 1 gate stays green: `cargo fmt --all --check`, clippy, `cargo test --workspace`, `--headless-check`.
- Dependency direction stays one-way: `app -> app-ui -> core -> proxy -> {storage-engine, event-system} -> common`; `core` also uses storage/events directly. The UI never opens SQLite or a socket.
- Proxy binds `127.0.0.1:8080` by default; non-loopback still requires `security.allow_remote_bind`; no UI toggle.
- No telemetry, cloud calls, TLS interception, request editing, WebSocket forwarding, scanner, or dead controls.
- Strict HTTP framing: reject ambiguous `Content-Length`/`Transfer-Encoding` combinations; never forward malformed messages.
- Bodies are streamed; capture is capped by `storage.max_body_bytes` (default 16 MiB) and marked truncated.
- Scope is always enforced; empty include list denies all; private/loopback/link-local targets need the project opt-in.
- Project dirs 0700 and files 0600 on Unix; never log header values or bodies at info level.
- Config keys do not change in Phase 2.

## Review Focus

- **Ambiguous framing:** any request/response with both `Content-Length` and `Transfer-Encoding`, duplicate lengths, or a non-final `chunked` coding must be rejected, never forwarded. Owning tasks: 5, 8.
- **Large/streaming bodies:** a body larger than the capture cap must be forwarded completely, captured only up to the cap, and reported with the full observed length. Owning tasks: 6, 8.
- **Scope edge cases:** empty includes, wildcard apex vs subdomain, excluded hosts, private/link-local/metadata IPs, and mixed public/private DNS answers must all block with 403 and be recorded. Owning tasks: 2, 9.
- **Proxy stop during traffic:** stopping or switching projects while a request is in flight must close listeners, let tasks persist partial rows with `proxy stopped`, abort after the grace period, drain the writer, and leave a truthful `Stopped` state. Owning tasks: 7, 10.
- **Evidence provenance and memory bounds:** generated responses must have NULL `response_head`, malformed upstream bytes are retained, private blocks stay `InScope` with a target-policy error, and capture slots release even when an insert fails. Owning tasks: 4, 7, 8, 9.
- **Secret display:** sensitive header values must render masked by default, with masking bypassed only by the explicit reveal toggle. Owning task: 13.

---

### Task 1: Shared IDs and capture model

**Files:**
- Modify: `crates/common/src/ids.rs`
- Create: `crates/common/src/capture.rs`
- Create: `crates/common/src/proxy.rs`
- Modify: `crates/common/src/lib.rs`
- Test: inline `#[cfg(test)]` modules in `ids.rs`, `capture.rs`, `proxy.rs`

**Interfaces:**
- Consumes: existing `ProjectId` pattern, `chrono`, `uuid`, `thiserror`.
- Produces:
  - `RequestId(Uuid)`, `ScopeRuleId(Uuid)` with `generate()`, `Display`, `FromStr` (error `IdParseError`).
  - `HttpVersion { Http10, Http11 }`, `TrafficSource { Proxy }`, `ScopeStatus { InScope, OutOfScope, Unknown }`.
  - `HeaderField { name: String, value: Vec<u8> }`.
  - `BodyRef { captured: Vec<u8>, observed_len: u64, truncated: bool, sha256: [u8; 32] }`.
  - `CapturedRequest`, `CapturedResponse`, `ExchangeTiming`, `CapturedExchange`, `ExchangeSummary`, `ExchangeDetail`, `HistoryFilter`.
  - `CapturedExchange::summary(&self) -> ExchangeSummary`.
  - `ProxyState { Stopped, Running { addr: SocketAddr }, Failed { message: String } }`.
  - `ProxyMetrics { active_connections, accepted_connections, completed_exchanges, blocked_requests, rejected_malformed, storage_errors, errors, bytes_up, bytes_down: u64 }`.

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn request_and_scope_ids_roundtrip() {
    let request = RequestId::generate();
    assert_eq!(request.to_string().parse::<RequestId>().unwrap(), request);
    let rule = ScopeRuleId::generate();
    assert_eq!(rule.to_string().parse::<ScopeRuleId>().unwrap(), rule);
}

#[test]
fn exchange_summary_preserves_decision_and_metrics() {
    let exchange = exchange_fixture(); // helper with method GET, host example.com, status 200
    let summary = exchange.summary();
    assert_eq!(summary.method, "GET");
    assert_eq!(summary.status, Some(200));
    assert_eq!(summary.scope, ScopeStatus::InScope);
    assert_eq!(summary.bytes_received, exchange.bytes_received);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-common ids capture`
Expected: FAIL with unresolved `RequestId` / missing module.

- [ ] **Step 3: Implement the model**

Add `pub mod capture; pub mod proxy;` and re-exports in `common/src/lib.rs`. Change `IdParseError` text to `invalid id: {0}` and reuse it for both new IDs. `CapturedRequest` carries the raw head plus typed method/target/version/headers/body. `CapturedResponse` carries `raw_head`, optional `status`/`version` (absent when an origin head arrived but was malformed), headers, and a body (empty for a malformed head); a locally generated response is `response: None`. `ExchangeSummary` carries `id, started_at, method, scheme, host, port, target, status: Option<u16>, duration: Duration, bytes_sent, bytes_received, scope, truncated, error: Option<String>`. `ExchangeDetail` is `{ exchange: CapturedExchange, request_preview_truncated: bool, response_preview_truncated: bool }`. `HistoryFilter` is `{ host: Option<String>, method: Option<String>, status: Option<u16> }` and derives `Default`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-common`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/common
git commit -m "feat: add request ids and capture model"
```

---

### Task 2: Scope parsing, matching, and private-target policy

**Files:**
- Create: `crates/common/src/scope.rs`
- Modify: `crates/common/src/lib.rs`
- Test: inline `#[cfg(test)]` module in `scope.rs`

**Interfaces:**
- Consumes: `ScopeRuleId`, `chrono`, `std::net::IpAddr`.
- Produces:
  - `ScopeKind { Include, Exclude }` with `as_str()` / `from_str`.
  - `ScopeSpec { pattern, kind, host, port, wildcard, cidr_prefix }` with `ScopeSpec::parse(pattern: &str, kind: ScopeKind) -> Result<Self, ScopeError>`.
  - `ScopeRule { id, spec, created_at }` and `ScopeRule::matches(&self, host: &str, port: u16) -> bool`.
  - `ScopePolicy { rules: Vec<ScopeRule>, allow_private_targets: bool }` with `check_host(&self, host, port) -> Result<(), ScopeBlock>` and `check_resolved(&self, addrs: &[IpAddr]) -> Result<(), ScopeBlock>`.
  - `ScopeBlock { NotListed, Excluded, PrivateAddress(IpAddr) }`.
  - `normalize_host(&str) -> String`, `is_restricted_address(IpAddr) -> bool`.

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn parses_supported_patterns() {
    let spec = ScopeSpec::parse("*.example.com:8443", ScopeKind::Include).unwrap();
    assert_eq!(spec.host, "example.com");
    assert!(spec.wildcard);
    assert_eq!(spec.port, Some(8443));

    assert!(ScopeSpec::parse("10.0.0.0/8", ScopeKind::Include).unwrap().cidr_prefix == Some(8));
    assert!(ScopeSpec::parse("[::1]:8080", ScopeKind::Include).is_ok());
    assert!(ScopeSpec::parse("10.0.0.0/8:80", ScopeKind::Include).is_err());
    assert!(ScopeSpec::parse("**.example.com", ScopeKind::Include).is_err());
}

#[test]
fn wildcard_matches_subdomains_not_apex() {
    let rule = rule("*.example.com", ScopeKind::Include);
    assert!(rule.matches("a.example.com", 80));
    assert!(!rule.matches("example.com", 80));
}

#[test]
fn excludes_win_and_empty_includes_deny() {
    let policy = ScopePolicy { allow_private_targets: false, rules: vec![
        rule("example.com", ScopeKind::Include),
        rule("secret.example.com", ScopeKind::Exclude),
    ]};
    assert_eq!(policy.check_host("example.com", 80), Ok(()));
    assert_eq!(policy.check_host("secret.example.com", 80), Err(ScopeBlock::Excluded));
    let empty = ScopePolicy { allow_private_targets: false, rules: vec![] };
    assert_eq!(empty.check_host("example.com", 80), Err(ScopeBlock::NotListed));
}

#[test]
fn private_targets_need_opt_in_and_mixed_answers_block() {
    let policy = ScopePolicy { allow_private_targets: false, rules: vec![rule("example.com", ScopeKind::Include)] };
    let private: IpAddr = "192.168.1.10".parse().unwrap();
    assert_eq!(policy.check_resolved(&[private]), Err(ScopeBlock::PrivateAddress(private)));
    let mixed = ScopePolicy { allow_private_targets: false, rules: vec![] };
    assert!(mixed.check_resolved(&["93.184.216.34".parse().unwrap(), private]).is_err());
    let allowed = ScopePolicy { allow_private_targets: true, rules: vec![] };
    assert_eq!(allowed.check_resolved(&[private]), Ok(()));
}

#[test]
fn restricted_ranges_include_loopback_link_local_and_metadata() {
    for ip in ["127.0.0.1", "10.1.2.3", "169.254.169.254", "fe80::1", "::1", "0.0.0.0", "255.255.255.255", "::ffff:127.0.0.1"] {
        assert!(is_restricted_address(ip.parse().unwrap()), "{ip}");
    }
    assert!(!is_restricted_address("93.184.216.34".parse().unwrap()));
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-common scope`
Expected: FAIL with missing `ScopeSpec`.

- [ ] **Step 3: Implement parsing and policy**

Parse order: bracketed IPv6 with optional port, CIDR (no port), bare IP, then host with optional `:port`. Lowercase hosts, strip one trailing dot, reject `*` anywhere except a leading `*.`. CIDR stores the masked network address in `spec.host`; IPv4 uses `/32` comparison and IPv6 `/128` comparison. Classify restricted addresses: loopback, private (10/8, 172.16/12, 192.168/16, fc00::/7), link-local (169.254/16, fe80::/10), multicast, unspecified, and IPv4-mapped IPv6 forms.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-common`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/common
git commit -m "feat: add scope parsing and private target policy"
```

---

### Task 3: Project migration, metadata flag, and scope storage

**Files:**
- Create: `crates/storage-engine/migrations/project/0002_proxy.sql`
- Modify: `crates/storage-engine/src/project.rs`
- Modify: `crates/storage-engine/src/error.rs`
- Modify: `crates/core/src/core.rs` (metadata fixture)
- Modify: `crates/core/tests/lifecycle.rs` (metadata fixture)
- Modify: `crates/storage-engine/tests/project_store.rs`
- Test: `crates/storage-engine/tests/project_store.rs`

**Interfaces:**
- Consumes: `ScopeSpec`, `ScopeRule`, `ScopeRuleId`, `ScopeKind`, `scope_rules` design.
- Produces:
  - `ProjectStore: Clone` (pool clone).
  - `ProjectMetadata.allow_private_targets: bool`.
  - `ProjectStore::{list_scope_rules, add_scope_rule(spec), delete_scope_rule(id), set_allow_private_targets(allow)}`.
  - `StorageError::Duplicate { context: &'static str }`.

- [ ] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn scope_rules_persist_and_reject_duplicates() {
    let (_dir, store, _meta) = open_store().await;
    let spec = ScopeSpec::parse("*.example.com:443", ScopeKind::Include).unwrap();
    let rule = store.add_scope_rule(spec.clone()).await.unwrap();
    assert_eq!(store.list_scope_rules().await.unwrap(), vec![rule.clone()]);
    assert!(matches!(
        store.add_scope_rule(spec).await,
        Err(StorageError::Duplicate { .. })
    ));
    assert!(store.delete_scope_rule(rule.id).await.unwrap());
    assert!(store.list_scope_rules().await.unwrap().is_empty());
}

#[tokio::test]
async fn private_target_flag_roundtrips() {
    let (_dir, store, _meta) = open_store().await;
    assert!(!store.metadata().await.unwrap().allow_private_targets);
    store.set_allow_private_targets(true).await.unwrap();
    assert!(store.metadata().await.unwrap().allow_private_targets);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-storage --test project_store scope_rules_persist private_target`
Expected: FAIL with missing method/field.

- [ ] **Step 3: Implement migration and APIs**

Migration `0002_proxy.sql` adds `allow_private_targets` and creates `scope_rules` exactly as the spec section 11. `add_scope_rule` checks for an existing row with the same `kind`, `host`, `COALESCE(port, 0)`, `wildcard`, and `COALESCE(cidr_prefix, -1)` before inserting; on conflict return `StorageError::Duplicate { context: "scope rule" }`. Update every `ProjectMetadata` literal in tests and `create_project` with `allow_private_targets: false`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-storage`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/storage-engine crates/core
git commit -m "feat: persist scope rules and private target flag"
```

---

### Task 4: Exchange persistence and history queries

**Files:**
- Create: `crates/storage-engine/migrations/project/0003_history.sql`
- Modify: `crates/storage-engine/src/project.rs`
- Test: `crates/storage-engine/tests/history.rs` (new)

**Interfaces:**
- Consumes: `CapturedExchange`, `ExchangeSummary`, `HistoryFilter`, `RequestId`.
- Produces:
  - `ProjectStore::insert_exchange(&CapturedExchange) -> Result<(), StorageError>`.
  - `ProjectStore::list_exchanges(&HistoryFilter, limit: u32, offset: u32) -> Result<Vec<ExchangeSummary>, StorageError>` (returns up to `limit`; caller asks `limit + 1`).
  - `ProjectStore::exchange(RequestId) -> Result<Option<CapturedExchange>, StorageError>`.
  - `ProjectStore::clear_history() -> Result<u64, StorageError>`.
  - `ProjectStore::purge_history_before(cutoff) -> Result<u64, StorageError>`.

- [ ] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn exchanges_roundtrip_with_bodies_and_filters() {
    let (_dir, store, _meta) = open_store().await;
    let first = exchange_fixture("GET", "example.com", "/a", 200);
    let second = exchange_fixture("POST", "api.example.com", "/b", 201);
    store.insert_exchange(&first).await.unwrap();
    store.insert_exchange(&second).await.unwrap();

    let all = store.list_exchanges(&HistoryFilter::default(), 10, 0).await.unwrap();
    assert_eq!(all.len(), 2);

    let filter = HistoryFilter { host: Some("api.".into()), method: Some("POST".into()), status: Some(201) };
    let filtered = store.list_exchanges(&filter, 10, 0).await.unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, second.id);

    let loaded = store.exchange(first.id).await.unwrap().unwrap();
    assert_eq!(loaded.request.body.captured, first.request.body.captured);
    assert_eq!(loaded.response.unwrap().body.sha256, first.response.unwrap().body.sha256);
}

#[tokio::test]
async fn clearing_history_cascades_bodies() {
    let (_dir, store, _meta) = open_store().await;
    store.insert_exchange(&exchange_fixture("GET", "example.com", "/", 200)).await.unwrap();
    assert_eq!(store.clear_history().await.unwrap(), 1);
    assert!(store.list_exchanges(&HistoryFilter::default(), 10, 0).await.unwrap().is_empty());
    assert_eq!(count_body_rows(&path).await, 0); // raw SqlitePool query on the same file
}

#[tokio::test]
async fn generated_and_unknown_exchanges_roundtrip_without_origin_head() {
    let (_dir, store, _meta) = open_store().await;
    let mut blocked = exchange_fixture("GET", "blocked.test", "/", 403);
    blocked.response = None;
    blocked.scope = ScopeStatus::Unknown;
    store.insert_exchange(&blocked).await.unwrap();
    let loaded = store.exchange(blocked.id).await.unwrap().unwrap();
    assert!(loaded.response.is_none());
    assert_eq!(loaded.scope, ScopeStatus::Unknown);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-storage --test history`
Expected: FAIL with missing table/method.

- [ ] **Step 3: Implement persistence**

Create `http_exchanges` and `http_bodies` with the spec's columns and indexes, including `CHECK (scope_status IN ('in_scope','out_of_scope','unknown'))`. Insert exchange and non-empty bodies in one transaction; store bodies only when `observed_len > 0 || !captured.is_empty()`. `response_head` is NULL whenever `response` is None (generated responses, CONNECT); never synthesize origin-looking bytes. When `response_head` exists but `status_code`/`response_version` are NULL (malformed origin head), rebuild a `CapturedResponse` with `status: None`, `version: None`, and the raw head bytes intact; its body is empty when no body row exists. `list_exchanges` selects summaries ordered by `started_at DESC, id DESC`; host filter uses lowercase `instr(host, ?) > 0`, method filter is uppercased exact match, status is exact. `exchange` loads the row plus request/response body rows and rebuilds `CapturedExchange`, returning `CorruptData` on bad ids/timestamps. `clear_history` deletes exchanges (bodies cascade) and returns affected exchange count.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-storage`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/storage-engine
git commit -m "feat: persist http exchanges and query history"
```

---

### Task 5: Proxy crate and HTTP head engine

**Files:**
- Modify: `Cargo.toml` (workspace member and dependencies)
- Create: `crates/proxy-engine/Cargo.toml`
- Create: `crates/proxy-engine/src/lib.rs`
- Create: `crates/proxy-engine/src/error.rs`
- Create: `crates/proxy-engine/src/http.rs`
- Test: `crates/proxy-engine/tests/http_heads.rs`

**Interfaces:**
- Consumes: `HeaderField`, `HttpVersion` from common; `httparse`, `http::Uri`.
- Produces:
  - `ProxyError { Io, Storage, Bind { addr, source }, Runtime(String) }`.
  - `http::{read_head, parse_request, parse_response, serialize_request_head, serialize_response_head, RequestTarget, ParsedRequest, ParsedResponse, BodyFraming, HttpError}` (crate-private).
  - `read_head` cap `MAX_HEAD_BYTES = 64 * 1024`, `MAX_HEADERS = 200`.

- [ ] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn reads_one_head_and_leaves_the_rest() {
    let mut input = &b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nBODY"[..];
    let raw = read_head(&mut input, MAX_HEAD_BYTES).await.unwrap();
    assert_eq!(raw, b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(input, b"BODY");
}

#[test]
fn parses_absolute_form_and_rejects_host_mismatch() {
    let raw = b"GET http://Example.com:80/a?b=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let req = parse_request(raw).unwrap();
    assert_eq!(req.target.authority(), ("example.com".into(), 80));
    assert_eq!(req.target.origin_form(), "/a?b=1");

    let bad = b"GET http://example.com/ HTTP/1.1\r\nHost: evil.test\r\n\r\n";
    assert!(parse_request(bad).is_err());
}

#[test]
fn rejects_ambiguous_framing() {
    assert!(parse_request(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
    assert!(parse_request(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n").is_err());
    assert!(parse_request(b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n").is_err());
    assert!(parse_request(b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, gzip\r\n\r\n").is_err());
}

#[test]
fn rejects_obs_fold_and_oversized_heads() {
    assert!(parse_request(b"GET / HTTP/1.1\r\nHost: x\r\nX: a\r\n b\r\n\r\n").is_err());
    assert!(parse_request(&vec![b'a'; MAX_HEAD_BYTES + 1]).is_err());
}

#[test]
fn serializes_origin_form_with_connection_close() {
    let headers = vec![HeaderField { name: "Host".into(), value: b"example.com".to_vec() }];
    let head = serialize_request_head("GET", "/a", HttpVersion::Http11, &headers);
    assert!(head.starts_with(b"GET /a HTTP/1.1\r\n"));
    assert!(head.ends_with(b"Connection: close\r\n\r\n"));
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-proxy --test http_heads`
Expected: FAIL; crate does not exist.

- [ ] **Step 3: Implement the head engine**

Add the crate and workspace dependencies `rustsec-common`, `rustsec-storage`, `rustsec-event-system`, `thiserror`, `tracing`, `httparse = "1.10"`, `http = "1"`, `sha2 = "0.10"`; enable Tokio features `net` and `io-util`. `read_head` reads until `\r\n\r\n`, enforcing the cap, and returns the raw bytes read even when parsing later fails. `parse_request` uses `httparse` with `MAX_HEADERS`, rejects obs-fold by scanning for `\r\n[ \t]`, requires a single matching `Host`, validates method token, version, target form, and framing. `parse_response` takes the request method so `HEAD` gets `BodyFraming::None`; `204`, `304`, and `1xx` also have no body; `101` is an error. `serialize_*` emit CRLF lines, remove hop-by-hop headers (`Connection` tokens, `Proxy-Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade`), append `Connection: close`, and end with a blank line. Keep `Transfer-Encoding: chunked` or `Content-Length` when they framed the body.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-proxy`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/proxy-engine
git commit -m "feat: add strict http head parsing"
```

---

### Task 6: Body framing, relay, and capped capture

**Files:**
- Create: `crates/proxy-engine/src/body.rs`
- Modify: `crates/proxy-engine/src/lib.rs`
- Test: `crates/proxy-engine/tests/bodies.rs`

**Interfaces:**
- Consumes: `BodyRef`, `BodyFraming`, Tokio `AsyncRead`/`AsyncWrite`.
- Produces:
  - `BodyCapture::new(limit: u64)`, `push(&[u8])`, `finish() -> BodyRef`.
  - `relay_body(reader, writer, framing, &mut BodyCapture) -> io::Result<u64>` returning payload bytes relayed.
  - `read_chunked`/`write_chunked` internals; chunk extensions and trailers are preserved on the wire, trailers bounded to 8 KiB.

- [ ] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn content_length_relay_captures_all_bytes() {
    let mut input = &b"hello"[..];
    let mut output = Vec::new();
    let mut capture = BodyCapture::new(1024);
    let sent = relay_body(&mut input, &mut output, BodyFraming::ContentLength(5), &mut capture).await.unwrap();
    assert_eq!(sent, 5);
    assert_eq!(output, b"hello");
    assert_eq!(capture.finish().captured, b"hello");
}

#[tokio::test]
async fn large_body_is_forwarded_but_capture_truncates() {
    let data = vec![b'x'; 256 * 1024];
    let mut input = &data[..];
    let mut output = Vec::new();
    let mut capture = BodyCapture::new(1024);
    relay_body(&mut input, &mut output, BodyFraming::ContentLength(data.len() as u64), &mut capture).await.unwrap();
    assert_eq!(output.len(), data.len());
    let body = capture.finish();
    assert_eq!(body.captured.len(), 1024);
    assert_eq!(body.observed_len, data.len() as u64);
    assert!(body.truncated);
}

#[tokio::test]
async fn chunked_relay_preserves_frames_and_decodes_capture() {
    let mut input = &b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n"[..];
    let mut output = Vec::new();
    let mut capture = BodyCapture::new(1024);
    relay_body(&mut input, &mut output, BodyFraming::Chunked, &mut capture).await.unwrap();
    assert_eq!(output, b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n");
    assert_eq!(capture.finish().captured, b"hello world");
}

#[tokio::test]
async fn close_delimited_reads_to_eof() {
    let mut input = &b"until-eof"[..];
    let mut output = Vec::new();
    let mut capture = BodyCapture::new(64);
    relay_body(&mut input, &mut output, BodyFraming::CloseDelimited, &mut capture).await.unwrap();
    assert_eq!(output, b"until-eof");
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-proxy --test bodies`
Expected: FAIL with missing `BodyCapture`.

- [ ] **Step 3: Implement body relay**

Use `BufReader` for chunked line reads; enforce a 1 KiB chunk-size line limit and a 8 KiB trailer limit. Copy in 16 KiB chunks for length/close-delimited bodies. `BodyCapture` appends only up to `limit`, counts every forwarded payload byte as `observed_len`, sets `truncated` when any byte was dropped, and computes SHA-256 over the captured bytes in `finish`. Write raw chunk framing to the writer and the decoded payload to the capture.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-proxy`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/proxy-engine
git commit -m "feat: stream and capture http bodies"
```

---

### Task 7: Proxy lifecycle, counters, and event types

**Files:**
- Create: `crates/proxy-engine/src/server.rs`
- Modify: `crates/proxy-engine/src/lib.rs`
- Modify: `crates/event-system/src/lib.rs`
- Test: `crates/proxy-engine/tests/lifecycle.rs`
- Test: `crates/event-system/tests/events.rs`

**Interfaces:**
- Consumes: `ProxySettings`, `ProxyState`, `ProxyMetrics`, `EventBus`, `ProjectStore`.
- Produces:
  - `ProxySettings { listen: SocketAddr, max_connections: usize, connect_timeout: Duration, request_timeout: Duration, capture_limit: u64, capture_slots: usize, writer_queue: usize }`; production defaults are 16 capture slots and a 64-message writer queue.
  - `ProxyCounters` with `snapshot() -> ProxyMetrics`, including `storage_errors`.
  - `ProxyHandle::start(settings, project_id: ProjectId, project_db: PathBuf, policy: Arc<RwLock<ScopePolicy>>, events: EventBus) -> Result<ProxyHandle, ProxyError>`, `addr()`, `state() -> ProxyState`, `counters()`, `stop(self)`; `Drop` shuts down.
  - `AppEvent::{ProxyStateChanged { project_id, state }, ExchangeCaptured { project_id, summary }, ProxyWarning { project_id, message }}`.

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn starts_on_ephemeral_port_and_stops() {
    let env = test_env(); // private temp project DB + EventBus
    let handle = ProxyHandle::start(settings("127.0.0.1:0"), env.project_id, env.db, env.policy(), env.events.clone()).unwrap();
    let addr = handle.addr();
    assert_ne!(addr.port(), 0);
    let stats = handle.counters().snapshot();
    assert_eq!(stats.active_connections, 0);
    handle.stop();
    assert!(TcpListener::bind(addr).is_ok());
}

#[test]
fn drop_stops_the_listener() {
    let env = test_env();
    let addr = {
        let handle = ProxyHandle::start(settings("127.0.0.1:0"), env.project_id, env.db, env.policy(), env.events.clone()).unwrap();
        handle.addr()
    };
    assert!(TcpListener::bind(addr).is_ok());
}

#[test]
fn occupied_port_reports_bind_failure() {
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = occupied.local_addr().unwrap();
    let error = ProxyHandle::start(settings(&addr.to_string()), ...).unwrap_err();
    assert!(matches!(error, ProxyError::Bind { .. }));
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-proxy --test lifecycle`
Expected: FAIL with missing types.

- [ ] **Step 3: Implement lifecycle**

Spawn a named thread with a current-thread Tokio runtime. Open the project store, bind the listener, and report `Result<SocketAddr, ProxyError>` through a `std::sync::mpsc::sync_channel(1)`; the starter waits up to 5 s. The runtime owns:

- an accept loop with a `Semaphore(max_connections)` acquired before each `accept`;
- a `Semaphore(capture_slots)` whose `OwnedSemaphorePermit` travels with each non-CONNECT exchange until the writer commits or drops it;
- a `JoinSet` with a cancellation `watch::Receiver<bool>`;
- a bounded writer channel (`writer_queue`) served by one writer task.

`connection_timeout` bounds DNS plus the whole connect phase. `request_timeout` is a total deadline for client/upstream head reads and a per-I/O idle timeout for body relay; CONNECT tunnels are exempt. On cancel: stop accepting, signal tasks to finalize partial exchanges with error `proxy stopped`, wait up to 2 s, abort stragglers with a counted warning, drop the writer sender, wait up to 2 s for the writer to drain, close the store, then set state. Counters are `Arc<ProxyCounters>` of atomics; storage failures increment `storage_errors`, emit `ProxyWarning`, and never stop the listener. The handle shares `Arc<Mutex<ProxyState>>`: start sets `Running`, listener/runtime failures set `Failed` and emit `ProxyStateChanged::Failed`, shutdown sets `Stopped`. Add event variants and event-system tests for emitting/cloning them.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-proxy -p rustsec-event-system`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/proxy-engine crates/event-system
git commit -m "feat: add proxy lifecycle and counters"
```

---

### Task 8: Forward one exchange, persist evidence, and map errors

**Files:**
- Modify: `crates/proxy-engine/src/server.rs`
- Create: `crates/proxy-engine/src/forward.rs`
- Create: `crates/proxy-engine/tests/support/mod.rs`
- Test: `crates/proxy-engine/tests/forwarding.rs`

**Interfaces:**
- Consumes: head engine, body engine, `ProjectStore`, `EventBus`, `ScopePolicy`.
- Produces: plaintext exchange flow over one client connection; generated error responses; persisted rows; `ExchangeCaptured` event with `summary()`.

- [ ] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn captures_a_get_exchange() {
    let origin = spawn_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello").await;
    let env = started_proxy().await; // policy includes 127.0.0.1, private targets allowed
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client.write_all(format!("GET http://127.0.0.1:{}/a HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", origin.port(), origin.port()).as_bytes()).await.unwrap();

    let response = read_to_end(&mut client).await;
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with(b"hello"));

    let rows = wait_for_exchange(&env.store, 1).await;
    let summary = &rows[0];
    assert_eq!(summary.method, "GET");
    assert_eq!(summary.host, "127.0.0.1");
    assert_eq!(summary.status, Some(200));
    let detail = env.store.exchange(summary.id).await.unwrap().unwrap();
    assert!(detail.request.raw_head.starts_with(b"GET http://"));
    assert_eq!(detail.response.unwrap().body.captured, b"hello");
}

#[tokio::test]
async fn upstream_failure_is_502_and_recorded() {
    let env = started_proxy().await;
    let response = send_raw(&env.addr, b"GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n").await;
    assert!(response.starts_with(b"HTTP/1.1 502"));
    let rows = wait_for_exchange(&env.store, 1).await;
    assert!(rows[0].error.as_deref().unwrap_or_default().contains("connect"));
    assert!(env.store.exchange(rows[0].id).await.unwrap().unwrap().response.is_none());
}

#[tokio::test]
async fn malformed_upstream_keeps_partial_head_bytes() {
    let origin = spawn_origin(b"HTTP/1.1 200 OK\r\nBroken-Header\r\n\r\n").await;
    let env = started_proxy().await;
    let response = send_raw(
        &env.addr,
        format!("GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", origin.port(), origin.port()).as_bytes(),
    ).await;
    assert!(response.starts_with(b"HTTP/1.1 502"));
    let rows = wait_for_exchange(&env.store, 1).await;
    let stored = env.store.exchange(rows[0].id).await.unwrap().unwrap();
    let partial = stored.response.expect("partial origin head is evidence");
    assert_eq!(partial.status, None);
    assert!(partial.raw_head.starts_with(b"HTTP/1.1 200 OK\r\nBroken-Header"));
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-proxy --test forwarding`
Expected: FAIL with a closed connection / no rows.

- [ ] **Step 3: Implement forwarding**

Parse the client head, evaluate scope, resolve DNS, connect under `connection_timeout`, send the normalized request head, acquire a capture slot before reading a non-CONNECT request body, relay the request body, read and parse the response head under the head deadline, send the normalized response head, relay the response body under per-I/O idle timeouts, then build the exchange.

- Generated `400`/`403`/`501`/`502`/`504` responses leave `response: None`; never store synthetic bytes in `response_head`.
- A malformed origin head keeps the raw bytes read in `CapturedResponse.raw_head` with `status: None`, `version: None`, and an error.
- A malformed client request is persisted only when method, target, and host are extractable; otherwise increment a rejected counter and log a warning with the reason only.
- Enqueue the exchange with its capture-slot permit. The writer inserts it, emits `ExchangeCaptured`, and drops the permit.
- On insert failure increment `storage_errors`, emit `ProxyWarning`, and drop only that exchange. Keep the listener running; a full queue awaits (backpressure).
- Make the writer loop generic over an insert function so a unit test can force one failure and assert the permit is released and the next insert succeeds.
- Handle `Expect: 100-continue` locally, and use one exchange per client connection with `shortcut: client keep-alive is not implemented; add when browsing latency matters`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-proxy`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/proxy-engine
git commit -m "feat: forward and capture http exchanges"
```

---

### Task 9: Scope enforcement integration and CONNECT tunnels

**Files:**
- Modify: `crates/proxy-engine/src/server.rs`
- Modify: `crates/proxy-engine/src/forward.rs`
- Test: `crates/proxy-engine/tests/scope_and_connect.rs`

**Interfaces:**
- Consumes: `ScopePolicy::check_host`, `check_resolved`, `ScopeBlock`.
- Produces: 403 for out-of-scope/excluded/private targets (recorded); opaque `CONNECT` with metadata exchange; live policy updates through the shared `Arc<RwLock<ScopePolicy>>`.

- [ ] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn out_of_scope_is_403_and_recorded() {
    let env = started_proxy_with_policy(policy_include("example.com")).await;
    let response = send_raw(&env.addr, b"GET http://evil.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n").await;
    assert!(response.starts_with(b"HTTP/1.1 403"));
    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].scope, ScopeStatus::OutOfScope);
    assert!(rows[0].error.as_deref().unwrap().contains("scope"));
    assert!(env.store.exchange(rows[0].id).await.unwrap().unwrap().response.is_none());
}

#[tokio::test]
async fn private_block_is_in_scope_and_explained() {
    let env = started_proxy_with_policy(policy_include("127.0.0.1")).await; // private opt-in off
    let response = send_raw(&env.addr, b"GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
    assert!(response.starts_with(b"HTTP/1.1 403"));
    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].scope, ScopeStatus::InScope);
    assert!(rows[0].error.as_deref().unwrap_or_default().contains("private"));
}

#[tokio::test]
async fn unsupported_scheme_is_unknown_scope() {
    let env = started_proxy().await;
    let response = send_raw(&env.addr, b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    assert!(response.starts_with(b"HTTP/1.1 400"));
    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].scope, ScopeStatus::Unknown);
}

#[tokio::test]
async fn policy_updates_apply_without_restart() {
    let env = started_proxy_with_policy(policy_include("example.com")).await;
    env.policy.write().unwrap().rules.push(rule("allowed.test", Include));
    let response = send_raw(&env.addr, b"GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n").await;
    assert!(!response.starts_with(b"HTTP/1.1 403"));
}

#[tokio::test]
async fn connect_tunnel_is_opaque_and_recorded() {
    let origin = spawn_echo_server().await;
    let env = started_proxy_with_policy(policy_include("127.0.0.1")).await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client.write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", origin.port()).as_bytes()).await.unwrap();
    assert!(read_head_from(&mut client).await.starts_with(b"HTTP/1.1 200"));
    client.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");

    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].method, "CONNECT");
    assert_eq!(rows[0].status, Some(200));
    assert_eq!(rows[0].bytes_sent, 4);
    assert_eq!(rows[0].bytes_received, 4);
    let detail = env.store.exchange(rows[0].id).await.unwrap().unwrap();
    assert!(detail.request.body.captured.is_empty());
    assert!(detail.response.is_none());
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-proxy --test scope_and_connect`
Expected: FAIL (no 403/tunnel).

- [ ] **Step 3: Implement scope and CONNECT**

Before DNS/connect, evaluate `check_host`; after `lookup_host`, evaluate `check_resolved` on the full address list. Block with a generated 403 body naming the reason category (not the resolved IP list). Set `OutOfScope` for not-listed/excluded, `InScope` when host rules pass even if the private-address policy or DNS/connect is what blocks it, and `Unknown` only when no scope decision ran (for example an unsupported scheme rejected during parsing). `CONNECT`: parse authority-form, apply the same checks, connect, write `HTTP/1.1 200 Connection Established\r\n\r\n`, then `copy_bidirectional` under cancellation, count bytes, and persist a metadata exchange with method `CONNECT`, scheme `https`, `response: None`, and no captured body. Scope changes are read from the shared policy on each request. Apply the total head deadline to each head read and the per-I/O idle timeout to every body read/write so a slow sender cannot pin a connection indefinitely; CONNECT tunnels are exempt from `request_timeout`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-proxy`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/proxy-engine
git commit -m "feat: enforce scope and tunnel connect"
```

---

### Task 10: Core active project and proxy control ops

**Files:**
- Modify: `crates/core/Cargo.toml`
- Modify: `crates/core/src/core.rs`
- Modify: `crates/core/src/error.rs`
- Modify: `crates/core/src/ops.rs`
- Modify: `crates/core/src/lib.rs`
- Test: `crates/core/tests/proxy_ops.rs`

**Interfaces:**
- Consumes: `rustsec-proxy::{ProxyHandle, ProxySettings}`, `ProxyState`, `ProxyMetrics`.
- Produces:
  - `SuiteCore.active: Mutex<Option<ActiveProject>>` and `proxy: Mutex<Option<RunningProxy>>`.
  - `ProjectStore` kept open for the active project.
  - `OpRequest::{StartProxy, StopProxy, ProxyStatus}` and `OpOutcome::{ProxyStarted, ProxyStopped, ProxyStatus}`.
  - `SuiteCore::{start_proxy, stop_proxy, proxy_status}`; `close_project` becomes `async`.

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn starts_and_stops_proxy_for_open_project() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config_with_free_port(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);
    ops.submit(OpRequest::StartProxy { project_id: project.id }).unwrap();
    let started = wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStarted { .. }));
    assert!(matches!(started, OpOutcome::ProxyStarted { .. }));

    ops.submit(OpRequest::ProxyStatus).unwrap();
    let status = wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStatus { .. }));
    assert!(matches!(status, OpOutcome::ProxyStatus { state: ProxyState::Running { .. }, .. }));

    ops.submit(OpRequest::StopProxy).unwrap();
    let stopped = wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStopped { .. }));
    assert!(matches!(stopped, OpOutcome::ProxyStopped { .. }));
}

#[test]
fn start_requires_the_open_project() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config_with_free_port(), env.events.clone()).unwrap();
    let project = create_project(&ops);
    ops.submit(OpRequest::StartProxy { project_id: project.id }).unwrap();
    let failed = wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. }));
    assert!(matches!(failed, OpOutcome::Failed { message } if message.contains("not open")));
}

#[test]
fn switching_projects_stops_the_proxy() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config_with_free_port(), env.events.clone()).unwrap();
    let first = create_and_open(&ops);
    let second = create_project(&ops);
    ops.submit(OpRequest::StartProxy { project_id: first.id }).unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStarted { .. }));

    ops.submit(OpRequest::OpenProject { id: second.id }).unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::Opened { .. }));
    ops.submit(OpRequest::ProxyStatus).unwrap();
    let status = wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStatus { .. }));
    assert!(matches!(status, OpOutcome::ProxyStatus { state: ProxyState::Stopped, .. }));
}

#[test]
fn dropping_ops_stops_the_proxy() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config_with_free_port(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);
    ops.submit(OpRequest::StartProxy { project_id: project.id }).unwrap();
    let addr = match wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStarted { .. })) {
        OpOutcome::ProxyStarted { addr, .. } => addr,
        other => panic!("unexpected outcome: {other:?}"),
    };
    drop(ops);
    assert!(std::net::TcpListener::bind(addr).is_ok());
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-core --test proxy_ops`
Expected: FAIL with unknown variants.

- [ ] **Step 3: Implement core proxy control**

Add `rustsec-proxy` to `core` dependencies. `open_project` verifies the store, purges expired history, stores `ActiveProject`, and stops the proxy/closes a previous project first. `start_proxy` requires the active id, builds `ProxySettings` from config (capture limit = `storage.max_body_bytes`, capture slots 16, writer queue 64), loads `ScopePolicy` from the store, starts the handle with the active DB path, and emits `ProxyStateChanged::Running`. `stop_proxy` consumes the handle (join with the bounded drain), emits `Stopped`, and returns the project id. `proxy_status` returns `handle.state()` (shared state set by the proxy thread) with metrics; after a runtime failure it reports `Failed`. `ProxyHandle::drop` stops and joins, so dropping `SuiteCore` at worker exit (window close) stops the proxy. Map `ProxyError` into `CoreError::Proxy`. Update lifecycle tests for `close_project(...).await` and the new metadata field.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-core`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/core
git commit -m "feat: start and stop the proxy from core"
```

---

### Task 11: Core scope and history ops

**Files:**
- Modify: `crates/core/src/core.rs`
- Modify: `crates/core/src/ops.rs`
- Test: `crates/core/tests/history_ops.rs`

**Interfaces:**
- Consumes: storage scope/history APIs, `ExchangeDetail`, `HistoryFilter`.
- Produces:
  - `OpRequest::{ListScope, AddScopeRule, DeleteScopeRule, SetAllowPrivateTargets, ListExchanges, GetExchange, ClearHistory}`.
  - `OpOutcome::{Scope, ScopeRuleAdded, ScopeRuleDeleted, PrivateTargetsChanged, Exchanges, Exchange, HistoryCleared}`.
  - Scope mutations update both SQLite and the running proxy's `Arc<RwLock<ScopePolicy>>`.
  - `BODY_PREVIEW_LIMIT: usize = 256 * 1024`.

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn scope_rules_crud_and_bad_patterns_fail_cleanly() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);
    ops.submit(OpRequest::AddScopeRule { project_id: project.id, pattern: "example.com".into(), kind: ScopeKind::Include }).unwrap();
    let added = wait_for(&ops, |o| matches!(o, OpOutcome::ScopeRuleAdded { .. }));
    assert!(matches!(added, OpOutcome::ScopeRuleAdded { rules, .. } if rules.len() == 1));
    ops.submit(OpRequest::AddScopeRule { project_id: project.id, pattern: "**.bad".into(), kind: ScopeKind::Include }).unwrap();
    assert!(matches!(wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })), OpOutcome::Failed { .. }));
}

#[test]
fn history_pages_and_previews_are_capped() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);
    seed_exchanges(&env, project.id, 3, 300 * 1024).await; // inserts via ProjectStore
    ops.submit(OpRequest::ListExchanges { project_id: project.id, offset: 0, filter: HistoryFilter::default() }).unwrap();
    let page = wait_for(&ops, |o| matches!(o, OpOutcome::Exchanges { .. }));
    let rows = match page {
        OpOutcome::Exchanges { rows, has_more, .. } => {
            assert!(!has_more);
            assert_eq!(rows.len(), 3);
            rows
        }
        other => panic!("unexpected outcome: {other:?}"),
    };

    ops.submit(OpRequest::GetExchange { project_id: project.id, request_id: rows[0].id }).unwrap();
    let detail = wait_for(&ops, |o| matches!(o, OpOutcome::Exchange { .. }));
    assert!(matches!(detail, OpOutcome::Exchange { detail, .. }
        if detail.exchange.response.unwrap().body.captured.len() == 256 * 1024
        && detail.response_preview_truncated));
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-core --test history_ops`
Expected: FAIL with unknown variants.

- [ ] **Step 3: Implement scope and history ops**

Every op checks the active project id. Scope add: parse `ScopeSpec` (map `ScopeError` to `CoreError::InvalidScope`), insert, reload rules, rebuild the running policy under the write lock, return the rules. Delete: remove, reload, rebuild the policy; deletion is always allowed. Set flag: update metadata and live policy. List exchanges: request `limit + 1` (limit 50) and split into `rows`/`has_more`. Get exchange: load, clone, cap each body at `BODY_PREVIEW_LIMIT`, set preview flags. Clear history: delete, return count. Retention purge happens on open.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-core`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/core
git commit -m "feat: expose scope and history operations"
```

---

### Task 12: UI state machine for proxy, scope, and history

**Files:**
- Modify: `crates/app-ui/src/app.rs`
- Modify: `crates/app-ui/src/lib.rs`
- Test: inline `#[cfg(test)]` module in `app.rs`

**Interfaces:**
- Consumes: new `OpOutcome`s, `AppEvent`s, `ProxyState`, `ProxyMetrics`, `ExchangeSummary`, `ExchangeDetail`, `ScopeRule`.
- Produces:
  - `Screen::{Launcher, Project, Settings, History, Scope, Exchange}`.
  - `SuiteApp` fields: `proxy_state`, `proxy_metrics`, `history: HistoryState`, `scope: ScopeState`, `selected_exchange`, `reveal_secrets`.
  - `HistoryState { rows, filter, offset, has_more, dirty, last_refresh: Option<Instant> }`.
  - `ScopeState { rules, allow_private_targets, pattern, kind, error }`.

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn proxy_scope_and_history_outcomes_update_state() {
    let (_dir, mut app) = app();
    let project = project("demo");
    app.handle_outcome(OpOutcome::Opened { project: project.clone() });
    app.handle_outcome(OpOutcome::ProxyStarted { project_id: project.id, addr: "127.0.0.1:8080".parse().unwrap() });
    assert!(matches!(app.proxy_state, ProxyState::Running { .. }));

    app.handle_outcome(OpOutcome::ScopeRuleAdded {
        project_id: project.id,
        rules: vec![rule("example.com")],
    });
    assert_eq!(app.scope.rules.len(), 1);

    app.handle_outcome(OpOutcome::Exchanges {
        project_id: project.id,
        rows: vec![summary("GET", 200)],
        offset: 0,
        has_more: true,
    });
    assert_eq!(app.history.rows.len(), 1);
    assert!(app.history.has_more);

    app.handle_outcome(OpOutcome::Exchange {
        project_id: project.id,
        detail: detail_fixture(),
    });
    assert_eq!(app.screen, Screen::Exchange);
    assert!(app.selected_exchange.is_some());
}

#[test]
fn closing_the_project_resets_network_state() {
    let (_dir, mut app) = app();
    let project = project("demo");
    app.handle_outcome(OpOutcome::Opened { project: project.clone() });
    app.handle_outcome(OpOutcome::ProxyStarted { project_id: project.id, addr: "127.0.0.1:8080".parse().unwrap() });
    app.handle_outcome(OpOutcome::Closed { project_id: project.id });
    assert_eq!(app.screen, Screen::Launcher);
    assert!(matches!(app.proxy_state, ProxyState::Stopped));
    assert!(app.history.rows.is_empty());
    assert!(app.scope.rules.is_empty());
}

#[test]
fn exchange_events_mark_history_dirty_and_status() {
    let (_dir, mut app) = app();
    let project = project("demo");
    app.handle_outcome(OpOutcome::Opened { project: project.clone() });
    app.record_event(AppEvent::ExchangeCaptured { project_id: project.id, summary: summary("GET", 200) });
    assert!(app.history.dirty);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-ui --lib`
Expected: FAIL with missing fields/variants.

- [ ] **Step 3: Implement state handling**

Handle every new outcome, resetting per-project state on `Opened` for a different id and on `Closed` (including `reveal_secrets = false`). `ProxyStateChanged` updates `proxy_state`; `ProxyStatus` updates state and metrics; `ExchangeCaptured` marks `dirty` and pushes the summary into the first history page only when the event matches the active project, the filter matches host/method/status, and offset is 0, trimming to 50; `ProxyWarning` sets the status bar to error and increments the visible warning count. Add navigation helpers `open_history`, `open_scope`, `open_exchange`, `go_project`. Request scope/history on screen entry through `CoreOps` (submit `ListScope`, `ListExchanges` offset 0). Keep all CoreOps commands as the only path to data.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-ui`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/app-ui
git commit -m "feat: add ui state for proxy scope and history"
```

---

### Task 13: Proxy, history, detail, and scope screens

**Files:**
- Create: `crates/app-ui/src/screens/history.rs`
- Create: `crates/app-ui/src/screens/exchange.rs`
- Create: `crates/app-ui/src/screens/scope.rs`
- Modify: `crates/app-ui/src/screens/mod.rs`
- Modify: `crates/app-ui/src/screens/project.rs`
- Modify: `crates/app-ui/src/app.rs` (screen dispatch, stats polling)
- Test: inline tests in `exchange.rs` for masking/hex helpers

**Interfaces:**
- Consumes: state and ops from Task 12, `widgets::{card, primary_button_widget, muted, mono_muted}`, `theme`.
- Produces: functional screens; `mask_header_value(name, value, reveal) -> String`; `hex_preview(bytes, max) -> String`.

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn masks_secret_headers_until_revealed() {
    for name in ["Authorization", "cookie", "SET-COOKIE", "x-api-key"] {
        assert_eq!(mask_header_value(name, "super-secret", false), "********");
        assert_eq!(mask_header_value(name, "super-secret", true), "super-secret");
    }
    assert_eq!(mask_header_value("Content-Type", "text/plain", false), "text/plain");
}

#[test]
fn hex_preview_is_bounded_and_formatted() {
    let preview = hex_preview(&[0xde, 0xad, 0xbe, 0xef], 4);
    assert!(preview.contains("de ad be ef"));
    assert!(hex_preview(&vec![0u8; 1024], 16).lines().count() <= 1);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-ui --lib`
Expected: FAIL with missing screens/helpers.

- [ ] **Step 3: Implement the screens**

Project screen: proxy card with state dot, bind address, Start/Stop, metrics (including storage errors and rejected malformed requests), plus History/Scope buttons; Start submits `StartProxy`, Stop submits `StopProxy`; while running request `ProxyStatus` at most once per second and repaint after 1 s. History: filter bar, Apply/Reset (offset 0), Refresh, Prev/Next, table, inline two-click clear, row click submits `GetExchange`; invalid status input shows an inline error instead of applying; the scope column renders `Unknown` as `—`; auto-refresh the current page at most once per second when `dirty`. Detail: metadata, request/response headers from typed fields with masking and a "Reveal secrets" checkbox, copy raw head/body buttons via `ui.ctx().copy_text` (copy is always raw and is an explicit action), text or hex body preview, truncation notices. If `response` is None, show "Response generated by proxy" or "CONNECT tunnel established" instead of an empty head; if `response.status` is None, show "Malformed origin response; raw head preserved". Scope: pattern input with inline parse validation (`ScopeSpec::parse`), kind selector, Add, rule list with Remove, allow-private checkbox that submits immediately; explanation of empty-scope denial. No editing/scanning controls.

- [ ] **Step 4: Run tests and build**

Run: `cargo test -p rustsec-ui && cargo clippy -p rustsec-ui --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/app-ui
git commit -m "feat: add proxy history and scope screens"
```

---

### Task 14: Retain on open, manual acceptance, and documentation

**Files:**
- Modify: `crates/core/src/core.rs` (retention purge wiring if not already in Task 10)
- Modify: `README.md`
- Modify: `SECURITY.md`
- Modify: `CHANGELOG.md`
- Modify: `docs/architecture/overview.md`
- Modify: `docs/development/dependencies.md`
- Modify: `CONTRIBUTING.md`
- Test: `crates/core/tests/lifecycle.rs` (retention test)

**Interfaces:**
- Consumes: everything above.
- Produces: docs matching implemented behavior; retention test; green gate; manual acceptance evidence.

- [ ] **Step 1: Write the failing retention test**

```rust
#[tokio::test]
async fn opening_a_project_purges_expired_history() {
    let env = TestEnv::new();
    let core = env.core().await;
    let project = core.create_project(NewProject { name: "retention".into(), description: String::new() }).await.unwrap();
    let store = ProjectStore::open(&project.path).await.unwrap();
    store.insert_exchange(&exchange_fixture_dated(Utc::now() - Duration::days(31))).await.unwrap();
    store.insert_exchange(&exchange_fixture_dated(Utc::now())).await.unwrap();
    store.close().await;
    core.open_project(project.id).await.unwrap();
    let store = ProjectStore::open(&project.path).await.unwrap();
    let rows = store.list_exchanges(&HistoryFilter::default(), 10, 0).await.unwrap();
    assert_eq!(rows.len(), 1);
    store.close().await;
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p rustsec-core --test lifecycle opening_a_project_purges`
Expected: FAIL with two rows.

- [ ] **Step 3: Implement purge and update docs**

On `open_project`, after verification and before marking active, delete exchanges older than `Utc::now() - Duration::days(config.storage.retention_days)`. Update docs: Phase 2 status and limits, proxy setup and scope behavior, scope-status semantics (including private blocks as `InScope` with a target-policy error and `Unknown` when unevaluated), evidence provenance (NULL generated response heads, partial origin heads retained), timeout/memory/shutdown bounds, security posture (listener exists, plaintext storage, CONNECT opacity, one-exchange connections, header masking), dependency additions, changelog 0.2.0, contribution notes.

- [ ] **Step 4: Run the full gate**

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTSEC_CONFIG_DIR=/tmp/rustsec-p2/config RUSTSEC_DATA_DIR=/tmp/rustsec-p2/data cargo run -p rustsec-app -- --headless-check
```

Expected: all pass; headless prints `ok`.

- [ ] **Step 5: Manual acceptance**

Run the app against a local origin (for example `python3 -m http.server 9000`), create a project, add `127.0.0.1:9000` as an include rule, enable private targets, start the proxy, then:

```bash
curl -x http://127.0.0.1:8080 http://127.0.0.1:9000/ -o /dev/null -w '%{http_code}\n'   # 200, row present
curl -x http://127.0.0.1:8080 http://example.net/ -o /dev/null -w '%{http_code}\n'      # 403, row present
curl -x http://127.0.0.1:8080 https://example.com/ -o /dev/null -w '%{http_code}\n'     # only with example.com scoped; tunnel row
```

Verify history, detail heads/bodies, the generated-response note on blocked/CONNECT rows, masking, scope removal taking effect, Stop, project close, and clean exit with no `ERROR` log lines.

- [ ] **Step 6: Commit**

```bash
git add README.md SECURITY.md CHANGELOG.md docs crates
git commit -m "docs: record phase 2 proxy behaviour"
```

## Self-Review

- Spec coverage: goals 1-7 map to Tasks 7-10 (start/stop), 5-8 (HTTP), 4/6/8 (capture), 2/9/11 (scope), 3/4/11 (persistence), 12/13 (UI), 14 (docs/acceptance). Non-goals are not implemented.
- Ambiguous inputs are pinned by Review Focus tests in Tasks 4, 5, 6, 7, 8, 9, 10, 13.
- Type names are consistent across tasks: `ScopeSpec`/`ScopeRule`/`ScopePolicy`, `ProxyHandle`/`ProxySettings`/`ProxyMetrics`, `ExchangeSummary`/`ExchangeDetail`, `OpRequest`/`OpOutcome` variants.
- Proportion: the plan specifies interfaces and assertions; bodies are described only where the algorithm is not obvious (chunked relay, scope parse, lifecycle handshake).
