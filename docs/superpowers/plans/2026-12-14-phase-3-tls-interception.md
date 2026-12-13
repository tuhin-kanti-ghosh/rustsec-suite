# Phase 3 TLS Interception Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Decrypt and capture HTTPS traffic through the existing proxy engine when the user enables TLS interception with a locally generated CA, while never weakening upstream certificate verification.

**Architecture:** New `rustsec-tls` crate owns CA generation/loading, leaf minting, and rustls configs. Core manages CA ops and a live `Arc<RwLock<Option<Arc<InterceptionAuthority>>>>` (same pattern as scope policy); the proxy's CONNECT branch optionally terminates client TLS and originates validated upstream TLS, then runs the existing plaintext exchange flow generalized over byte streams.

**Tech Stack:** Rust 2024, `rustls` 0.23 (ring provider), `tokio-rustls` 0.26, `rcgen`, `rustls-native-certs`, existing Tokio/egui stack.

**Spec:** `docs/superpowers/specs/2026-12-14-phase-3-tls-interception-design.md`

## Global Constraints

- Upstream certificate verification is never disabled or bypassed by any code path, config, or test-only constructor leaking into production paths.
- CA generation is explicit and user-initiated only; no silent install into any trust store. CA files live under `<data>/ca/` in a `0700` directory, files `0600`.
- Proxy binds loopback by default; scope rules and resolved-address policy are evaluated before any TLS handshake, exactly as in Phase 2.
- No `unsafe`; UI touches no DB/socket/files (all CA operations are core ops); one-way dependencies: `app -> app-ui -> core -> {proxy -> tls, tls} -> common`.
- No storage schema change in this phase; intercepted exchanges reuse `http_exchanges` with `scheme = "https"`.
- ALPN is `http/1.1` only on both sides; HTTP/2, QUIC, pinning, and mTLS are documented non-goals with recorded errors.
- Gate for every task: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (or the task's targeted suite plus the gate before committing).

## Review Focus

- Client CONNECTs and then sends plaintext garbage with interception on → a recorded `client TLS handshake failed` row and a closed connection, never a hang or a panic.
- Upstream presents an untrusted or expired certificate → generated `502` CONNECT row (`upstream TLS failed`), nothing decrypted, verification never bypassed to make it work.
- Client offers only `h2` ALPN → client handshake failure recorded (not a silent hang or silent plaintext fallback).
- ClientHello SNI differs from the CONNECT authority host → handshake refused, leaf never minted for the mismatched name.
- Interception enabled in config but the CA files are deleted/corrupt at proxy start → visible start failure naming the CA problem; never a silent downgrade to opaque tunneling.

---

### Task 1: `rustsec-tls` crate — CA generation, loading, fingerprint

**Files:**
- Modify: `Cargo.toml` (workspace member; deps `rustls`, `tokio-rustls`, `rcgen`, `rustls-native-certs`, `rustsec-tls` path dep)
- Create: `crates/tls-engine/Cargo.toml`
- Create: `crates/tls-engine/src/lib.rs`, `crates/tls-engine/src/error.rs`, `crates/tls-engine/src/ca.rs`
- Modify: `crates/common/src/proxy.rs` (add `CaInfo`), `crates/common/src/lib.rs` (re-export)
- Test: inline `#[cfg(test)]` in `ca.rs`

**Interfaces:**
- Consumes: `rustsec_common::{CaInfo, ensure_private_dir, write_private_file_atomic}`, `rcgen`.
- Produces:
  - `CaInfo { fingerprint: String, created_at: DateTime<Utc> }` in `rustsec-common` (plain data, `Debug, Clone, PartialEq, Eq`).
  - `_tls::TlsError { Io(#[from] io::Error), AlreadyExists, NotGenerated, InvalidData(String), Crypto(String) }` with messages naming the file/operation, never key material.
  - `tls::{ca_status(data_dir), generate_ca(data_dir, replace), load_ca(data_dir), certificate_pem(&CaMaterial), CaMaterial}` and `CaMaterial::{info(), cert_der()}`.
  - Layout: `<data_dir>/ca/rustsec-ca.crt` (PEM), `<data_dir>/ca/rustsec-ca.key` (PKCS#8 PEM), dir via `ensure_private_dir`, files via `write_private_file_atomic`.

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn generates_loads_and_reports_the_same_ca() {
    let dir = private_tempdir();
    assert!(ca_status(dir.path()).unwrap().is_none());
    let generated = generate_ca(dir.path(), false).unwrap();
    assert_eq!(generated.info().fingerprint.len(), 64);
    assert!(generate_ca(dir.path(), false).is_err()); // AlreadyExists
    let loaded = load_ca(dir.path()).unwrap();
    assert_eq!(loaded.info(), generated.info());
    assert_eq!(ca_status(dir.path()).unwrap(), Some(generated.info().clone()));
    #[cfg(unix)] { assert_eq!(mode(&key_path), 0o600); assert_eq!(mode(&dir.join("ca")), 0o700); }
}

#[test]
fn replace_rotates_the_fingerprint() {
    let dir = private_tempdir();
    let first = generate_ca(dir.path(), false).unwrap();
    let second = generate_ca(dir.path(), true).unwrap();
    assert_ne!(first.info().fingerprint, second.info().fingerprint);
}

#[test]
fn load_without_ca_is_not_generated() {
    let dir = private_tempdir();
    assert!(matches!(load_ca(dir.path()), Err(TlsError::NotGenerated)));
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-tls`
Expected: FAIL (crate/types do not exist).

- [ ] **Step 3: Implement `rustsec-tls` CA module**

Use `rcgen`: `CertificateParams::new(vec![])` with `is_ca = IsCa::Ca(BasicConstraints::Unconstrained)`, `key_usages = [KeyCertSign, CrlSign]`, `not_before = now`, `not_after = now + 3650 days`, `distinguished_name` CN = "RustSec Suite Local CA"; key via `KeyPair::generate()` (ECDSA P-256 default), serialize cert/key PEM, write with the private helpers, then read back / compute fingerprint = hex SHA-256 of cert DER. `ca_status` reads only the cert file (parse not-before via `rcgen` re-parse or store no sidecar: derive `created_at` from the cert by parsing DER not-before with a minimal reader — rcgen exposes the signed cert; simplest: also parse via `x509-cert`? Avoid new dep: record `created_at` by re-reading file mtime? No — use rcgen's `Certificate::from_der` + params round-trip: `CertificateParams::from_der`? If unavailable, extract not-before with a small DER walk. Keep it simple: store `created_at` from generation time inside `CaMaterial` on generate/load by parsing the cert's validity with a tiny purpose-built TLV reader in `ca.rs` (tested by the round-trip assertion). `replace = false` must not touch existing files on conflict.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-tls` and `cargo clippy -p rustsec-tls --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/tls-engine crates/common
git commit -m "feat: add local CA generation and loading"
```

---

### Task 2: `InterceptionAuthority` — leaf minting and rustls configs

**Files:**
- Modify: `crates/tls-engine/src/lib.rs`, `crates/tls-engine/src/ca.rs` (add `authority.rs`)
- Create: `crates/tls-engine/src/authority.rs`
- Test: inline tests in `authority.rs`

**Interfaces:**
- Consumes: `CaMaterial` (Task 1), `rustls`, `tokio-rustls`, `rustls-native-certs`.
- Produces:
  - `InterceptionAuthority::new(material: CaMaterial) -> Result<Self, TlsError>` — native roots via `rustls_native_certs::load_native_certs()`; empty/error load is a construction error (`TlsError::Crypto("failed to load native roots: …")`), never an empty-root fallback.
  - `InterceptionAuthority::with_extra_roots(material, extra: &[CertificateDer]) -> Result<Self, TlsError>` — test constructor; production call sites must not use it.
  - `authority.server_config_for(host: &str) -> Arc<ServerConfig>` — ALPN `["http/1.1"]`, per-host cached (normalized host key; cache cleared wholesale past 256 entries), resolver mints/reuses a leaf for the CONNECT host and refuses when ClientHello SNI is present and differs (normalized comparison).
  - `authority.client_config() -> Arc<ClientConfig>` — roots = native (+ extras), ALPN `["http/1.1"]`.
  - Leaf: `rcgen` params signed by the CA params/key (issuer from `CaMaterial` — `CaMaterial` must retain the rcgen issuer keypair + params internally), SAN DNS or IP by host kind, EKU serverAuth, 7-day validity.

- [ ] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn minted_leaf_handshakes_with_ca_as_anchor() {
    // Generate CA; build authority; accept() with server_config_for("localhost")
    // over tokio::io::duplex; client connects trusting only the CA cert.
    // Assert handshake completes and negotiated ALPN is http/1.1.
}

#[tokio::test]
async fn wrong_anchor_is_rejected() {
    // Client trusts a *different* generated CA -> handshake Err.
}

#[tokio::test]
async fn sni_mismatch_is_refused() {
    // Client connects with SNI "other.example" to server_config_for("localhost")
    // -> handshake Err (resolver returns None), no leaf minted for the SNI name.
}

#[test]
fn server_config_is_cached_per_host() {
    let a = authority.server_config_for("Example.COM");
    let b = authority.server_config_for("example.com.");
    assert!(Arc::ptr_eq(&a, &b));
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-tls`
Expected: FAIL (authority types missing).

- [ ] **Step 3: Implement `authority.rs`**

Install the ring provider explicitly (`rustls::crypto::ring::default_provider().install_default()` guarded so double-install is harmless). Mint leaves with `CertificateParams::new(vec![host])` (rcgen auto-selects DNS SANs vs IP SANs from the string form), `signed_by(&params, &ca_params, &ca_key)` — therefore `CaMaterial` (Task 1) must retain `ca_params`/`ca_key` alongside DER/PEM; keep them out of any `Debug` output. Resolver: implement `rustls::server::ResolvesServerCert` capturing the CONNECT host; `resolve` checks `hello.server_name()`: `Some(sni)` normalized != normalized CONNECT host → `None`; else return the cached/`leaf_for` `CertifiedKey`. Build `ServerConfig::builder().with_no_client_auth().with_cert_resolver(resolver)` and set `alpn_protocols = vec![b"http/1.1".to_vec()]`. Client: `ClientConfig::builder().with_root_cert_store(roots).with_no_client_auth().with_single_cert(vec![], &[])` then ALPN http/1.1; roots from `load_native_certs()` certs (skip individual bad certs with a count check: zero usable roots → error).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-tls`
Expected: PASS (handshake tests included).

- [ ] **Step 5: Commit**

```bash
git add crates/tls-engine Cargo.lock
git commit -m "feat: mint leaves and build rustls configs"
```

---

### Task 3: Config flag and core CA operations

**Files:**
- Modify: `crates/configuration/src/config.rs` (`SecurityConfig.tls_interception_enabled: bool`, default `false`)
- Modify: `crates/core/Cargo.toml` (add `rustsec-tls`)
- Modify: `crates/core/src/core.rs` (`RunningProxy.tls`, `ca_status`, `generate_ca`, `set_tls_interception`, `start_proxy` enforcement)
- Modify: `crates/core/src/ops.rs` (new requests/outcomes, handler arms — extension fn used by `handle`)
- Test: `crates/core/tests/ca_ops.rs` (new), extend `crates/configuration` tests if present

**Interfaces:**
- Consumes: `rustsec_tls::{ca_status, generate_ca, load_ca, InterceptionAuthority, certificate_pem}`. Wiring the authority into `ProxyHandle::start`/`Shared` lands in Task 5; this task keeps the authority in `RunningProxy` and validates at `start_proxy` (load-or-fail), so the tree stays green with no dead fields.
- Produces:
  - `OpRequest::{CaStatus, GenerateCa { replace: bool }, SetTlsInterception { enabled: bool }}`
  - `OpOutcome::{CaStatus { info: Option<CaInfo>, interception_enabled: bool, certificate_pem: Option<String> }, CaGenerated { info: CaInfo }, TlsInterceptionChanged { enabled: bool }}`
  - `SuiteCore::{ca_status() -> (Option<CaInfo>, bool, Option<String>), generate_ca(replace) -> CaInfo, set_tls_interception(enabled) -> ()}` (sync; file IO on the worker thread only)
  - `RunningProxy.tls: Arc<RwLock<Option<Arc<InterceptionAuthority>>>>`, shared with the proxy handle.
  - `start_proxy` fails with `CoreError::Proxy` naming the CA when the flag is on but load fails; enabling via `set_tls_interception` loads the CA first and refuses when absent, then persists via the existing `save_config` path and swaps the live authority (`Some`/`None`).

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn ca_generation_enable_and_start_gating() {
    // Fresh env: CaStatus -> info None, enabled false.
    // SetTlsInterception(true) before generation -> Failed (mentions CA).
    // GenerateCa -> CaGenerated; files exist under data/ca with 0600 key.
    // Regenerate without replace -> Failed; with replace -> new fingerprint.
    // Enable -> TlsInterceptionChanged{true}; ProxyStatus still Stopped (no project needed for CA ops).
}
```

- [ ] **Step 2: Run core tests to verify they fail**

Run: `cargo test -p rustsec-core --test ca_ops`
Expected: FAIL (variants/methods missing).

- [ ] **Step 3: Implement config flag, core ops, and live authority plumbing**

`SecurityConfig` gains the field with `#[serde(default)]` semantics already provided by the struct-level `serde(default)`. Core CA methods use `self.paths.data_dir()`. `set_tls_interception(true)`: `load_ca` + `InterceptionAuthority::new` first (map errors to `CoreError::Proxy(ProxyError::Runtime(..))` with the CA reason), then persist config, then swap live authority if a proxy is running. `generate_ca`: delegate to `rustsec_tls::generate_ca(data_dir, replace)`; on success, if the flag is enabled and a proxy is running, rebuild and swap the live authority from the new material. `start_proxy`: when the flag is on, load the authority before spawning the handle and fail with `CoreError::Proxy` naming the CA when loading fails (the loaded value is handed to the proxy starting in Task 5; until then the core-side `RunningProxy.tls` slot caches it). `CaStatus` outcome includes the PEM only when a CA exists (`certificate_pem`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-core -p rustsec-configuration`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/core crates/configuration Cargo.lock
git commit -m "feat: expose CA operations and interception toggle"
```

---

### Task 4: Generalize the plaintext exchange flow over byte streams

**Files:**
- Modify: `crates/proxy-engine/src/forward.rs` (extract head-read/parse dispatch and scope-onward flow into generic helpers)

**Interfaces:**
- Consumes: current `handle_connection`/`handle_plain` structure (Phase 2).
- Produces:
  - `async fn exchange_after_head<CR, CW, UR, UW>(shared, cancel, client_r: BufReader<CR>, client_w: CW, up_r: BufReader<UR>, up_w: UW, raw_head, parsed, started_at, started)` — the current `handle_plain` body, generic over half types. Existing behavior (scope, resolve, capture slot, relay, error mapping) byte-for-byte unchanged.
  - `async fn read_and_parse_head(shared, cancel, reader, writer, started_at, started) -> Option<(Vec<u8>, ParsedRequest)>` — head read with timeout/cancel, parse-error recording (400/505 + `Unknown` rows), upgrade rejection (501); used by both TCP and TLS entry points. On `None` the caller returns (response already sent/recorded as today).
  - Plaintext TCP path passes its existing halves through these helpers; all Phase 2 integration tests must pass unchanged.

- [ ] **Step 1: Run the existing forwarding/scope suites as the baseline**

Run: `cargo test -p rustsec-proxy`
Expected: PASS (record the count before refactoring).

- [ ] **Step 2: Refactor `forward.rs` to the generic helpers**

Move code, do not change behavior: `handle_connection` keeps TcpStream split + dispatch (CONNECT → `handle_connect`, else helpers); a decrypted `CONNECT` or upgrade inside TLS is rejected by the caller in Task 5, not here. Watch the `finish!` macro lifetimes when generalizing (captures stay owned by the same function).

- [ ] **Step 3: Run tests to verify no behavior change**

Run: `cargo test -p rustsec-proxy`
Expected: PASS, same counts as baseline.

- [ ] **Step 4: Commit**

```bash
git add crates/proxy-engine
git commit -m "refactor: generalize exchange flow over byte streams"
```

---

### Task 5: Proxy interception branch for CONNECT

**Files:**
- Modify: `crates/proxy-engine/Cargo.toml` (add `rustsec-tls`, `tokio-rustls`)
- Modify: `crates/proxy-engine/src/server.rs` (`ProxyHandle::start` gains `tls: Arc<RwLock<Option<Arc<InterceptionAuthority>>>>`; `Shared.tls`)
- Modify: `crates/proxy-engine/src/forward.rs` (`handle_connect` branch, `PrefixStream`, failure rows)
- Modify: `crates/proxy-engine/tests/support/mod.rs` (env gains optional interception authority)
- Test: `crates/proxy-engine/tests/tls_interception.rs` (new)

**Interfaces:**
- Consumes: Task 2 authority, Task 4 `exchange_after_head`/`read_and_parse_head`.
- Produces:
  - `Shared.tls: Arc<RwLock<Option<Arc<InterceptionAuthority>>>>` read once per CONNECT.
  - Interception sequence per spec §3.6: existing scope/resolve/TCP-connect → upstream TLS handshake **before** `200` (timeout `connect_timeout`; failure → generated 502, or 504 on timeout, CONNECT row with `upstream TLS failed: …`) → write `200` → client TLS handshake over `PrefixStream` (leftover buffered bytes first; timeout `request_timeout`; failure → row `client TLS handshake failed: …`, `errors += 1`, close) → split both TLS streams → `read_and_parse_head` on the decrypted stream (decrypted CONNECT/upgrade → generated 400/501 over the decrypted writer, row `Unknown`) → `exchange_after_head` with scheme `https`.
  - `PrefixStream<R, W>`: `AsyncRead` from `Cursor<Vec<u8>>.chain(read_half)`, `AsyncWrite` delegated to the write half.

- [ ] **Step 1: Write failing integration tests**

```rust
// Origin: tokio-rustls server with a *separate* test CA leaf for 127.0.0.1
// serving `HTTP/1.1 200` + body. Proxy authority trusts origin CA via extra roots.
// Client: tokio-rustls client trusting the MITM CA.

#[tokio::test]
async fn prefix_stream_yields_leftover_bytes_first() {
    // Cursor(b"AB") chained in front of a duplex read half carrying b"CD":
    // reading yields b"ABCD" in order; writes go to the write half untouched.
}

#[tokio::test]
async fn intercepted_https_is_captured() {
    // CONNECT 127.0.0.1:<origin> -> 200 -> TLS (MITM CA) -> GET /hello HTTP/1.1
    // Assert client receives 200 + body; DB row: scheme https, method GET,
    // status Some(200), response body captured, response_head present.
}

#[tokio::test]
async fn untrusted_upstream_is_502_and_recorded() {
    // Origin CA NOT in proxy extra roots -> client gets HTTP 502 to CONNECT;
    // row error contains "upstream TLS"; no decrypted rows.
}

#[tokio::test]
async fn garbage_after_connect_is_recorded() {
    // CONNECT -> 200 -> send plain bytes -> connection closes;
    // row error contains "client TLS handshake failed".
}

#[tokio::test]
async fn h2_only_client_fails_handshake() {
    // Client ALPN ["h2"] only -> connection closes; row recorded (handshake).
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-proxy --test tls_interception`
Expected: FAIL (CONNECT tunneled opaquely; TLS client handshake gets raw bytes).

- [ ] **Step 3: Implement the interception branch**

Wire `Shared.tls` from `ProxyHandle::start`; snapshot per CONNECT. Upstream `ServerName::try_from(parsed.host)`; `TlsConnector::from(authority.client_config()).connect(name, upstream_tcp)` under `connect_timeout`. Reuse the existing failure-row builders (scope `InScope` for these post-scope failures; CONNECT method; `response: None`). Client side: `TlsAcceptor::from(authority.server_config_for(&parsed.host)).accept(prefix_stream)` under `request_timeout`. After establishment, split both TLS streams and reuse Task 4 helpers with the decrypted reader/writer; `started_at`/timings continue from the original CONNECT. Counters: decrypted payload bytes via existing counters in `exchange_after_head`; handshake failures `error_inc`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustsec-proxy`
Expected: PASS (new suite + Phase 2 suites unchanged).

- [ ] **Step 5: Commit**

```bash
git add crates/proxy-engine
git commit -m "feat: intercept tls inside connect tunnels"
```

---

### Task 6: UI — Settings TLS card, proxy-card indicator, detail note

**Files:**
- Modify: `crates/app-ui/src/app.rs` (fields `ca_info`, `ca_cert_pem`, `tls_interception_enabled`, `confirm_ca_replace`; outcomes; `open_settings` submits `CaStatus`)
- Modify: `crates/app-ui/src/screens/settings.rs` (TLS card)
- Modify: `crates/app-ui/src/screens/project.rs` (interception indicator on proxy card)
- Modify: `crates/app-ui/src/screens/exchange.rs` (intercepted note)
- Test: inline tests in `app.rs`

**Interfaces:**
- Consumes: Task 3 outcomes.
- Produces: Settings card with status/fingerprint/created, Generate (two-click Replace with confirm), Copy certificate (PEM from `ca_cert_pem`), enable checkbox (disabled without CA, submits `SetTlsInterception` immediately), manual-install instructions; proxy card shows `TLS interception: on` when running and enabled; detail shows the intercepted note for `scheme == "https" && method != "CONNECT"`.

- [ ] **Step 1: Write failing state test**

```rust
#[test]
fn ca_outcomes_update_settings_state() {
    // Opened project (any) -> CaStatus{info: Some(..), interception_enabled: false, pem}
    // asserts app.ca_info set; TlsInterceptionChanged{true} flips the flag.
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-ui --lib`
Expected: FAIL (fields/variants unhandled).

- [ ] **Step 3: Implement the UI pieces**

Follow existing screen patterns (cards, `widgets::primary_button`, inline two-click confirms as in history clear). `open_settings` additionally submits `OpRequest::CaStatus`. Checkbox change submits immediately and does not wait for the Settings Save button (state this in muted help text).

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p rustsec-ui && cargo clippy -p rustsec-ui --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/app-ui
git commit -m "feat: add TLS interception settings UI"
```

---

### Task 7: Core/startup enforcement test, docs, and manual acceptance

**Files:**
- Test: `crates/core/tests/ca_ops.rs` (add start-refusal case if not covered in Task 3)
- Modify: `README.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/architecture/overview.md`, `docs/development/dependencies.md`, `CONTRIBUTING.md`

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Add the start-refusal test**

With `tls_interception_enabled = true` persisted but CA files removed, `StartProxy` for the open project returns `Failed` mentioning the CA (never a running opaque proxy).

- [ ] **Step 2: Run it**

Run: `cargo test -p rustsec-core --test ca_ops`
Expected: PASS.

- [ ] **Step 3: Update docs**

Phase 3 status and limits (h2/QUIC/pinning/mTLS non-interception), CA setup steps (generate → install cert in client trust store → enable → scope → start), security posture (CA key handling, native-root verification, plaintext-at-rest already documented), dependency additions (`rustls`, `tokio-rustls`, `rcgen`, `rustls-native-certs`), changelog `0.3.0` entry.

- [ ] **Step 4: Run the full gate**

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTSEC_CONFIG_DIR=/tmp/rustsec-p3/config RUSTSEC_DATA_DIR=/tmp/rustsec-p3/data cargo run -p rustsec-app -- --headless-check
```

Expected: all pass; headless prints `ok`.

- [ ] **Step 5: Manual acceptance**

Run the app, generate the CA, add `example.com` as an include rule, enable interception, start the proxy, then:

```bash
curl --cacert <data>/ca/rustsec-ca.crt -x http://127.0.0.1:8080 https://example.com/ -o /dev/null -w '%{http_code}\n'  # 200, intercepted row in history
curl -x http://127.0.0.1:8080 https://127.0.0.1:9/ -o /dev/null -w '%{http_code}\n'                                     # private blocked (403) when opt-in off
```

Verify history row (scheme https, decrypted body), detail intercepted note, masking with reveal toggle, disable interception → opaque CONNECT row again, and clean exit with no `ERROR` log lines.

- [ ] **Step 6: Commit**

```bash
git add README.md SECURITY.md CHANGELOG.md CONTRIBUTING.md docs crates
git commit -m "docs: record phase 3 tls interception"
```
