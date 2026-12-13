# Phase 3 — TLS Interception Design

Status: draft for approval · Date: 2026-12-14 · Builds on Phase 2 (merged `2fd8dac`)
Authority: `docs/architecture/overview.md` §6 (TLS interception workflow)

## 1. Goal

Let the proxy decrypt, capture, and show HTTPS traffic through the same engine,
scope rules, history, and UI as plaintext HTTP — instead of relaying it as an
opaque `CONNECT` tunnel (Phase 2 behavior).

Success: with interception enabled and the local CA trusted by the client, an
`https://` request made through the proxy is captured as a normal exchange row
(scheme `https`, decrypted heads and bodies, real status) and appears in history
and detail views. Upstream certificate verification is **never** disabled or
bypassed in any mode.

## 2. Non-goals

- HTTP/2 or HTTP/3/QUIC interception. Intercepted connections negotiate
  `http/1.1` only; clients offering only `h2` get a clear handshake failure.
- Upstream mutual TLS (client certificates): origins requiring mTLS will fail
  the upstream handshake and be recorded as errors.
- Defeating certificate pinning. Pinned clients will fail; that is documented,
  not worked around.
- Silent CA installation into any OS/browser trust store. The user installs the
  certificate themselves; the UI only displays/copies it.
- Editing/replaying captured requests, scanner, intruder, reporting (later phases).

## 3. Decisions

1. **New crate `crates/tls-engine`** (`rustsec-tls`), dependency direction
   `core -> proxy -> tls -> common` (tls also used directly by core). It owns CA
   generation/loading, leaf minting, and rustls configuration construction. No
   other crate touches CA key material.
2. **Stack:** `rustls` 0.23 (ring provider, default-features off + `ring`) +
   `tokio-rustls` 0.26 for async termination/connect, `rcgen` for CA/leaf
   certificate generation, `rustls-native-certs` for upstream roots. No OpenSSL.
3. **CA lifecycle (explicit, user-initiated):**
   - Stored under the data dir: `<data>/ca/rustsec-ca.crt` and
     `<data>/ca/rustsec-ca.key` in a `0700` directory, both files `0600`
     (via the existing private-file helpers), even though only the key is secret.
   - Fingerprint = lowercase hex SHA-256 of the DER certificate, shown in the UI.
   - Generation happens only through a core op. If a CA already exists,
     generation refuses unless `replace = true` (two-step confirm in UI);
     replacing invalidates client trust immediately and is warned about.
   - Certificate: self-signed CA, ECDSA P-256, 10-year validity, CA:TRUE.
     Leaf: ECDSA P-256, 7-day validity, SAN = DNS name or IP per host kind,
     serverAuth EKU, signed by the CA (`rcgen` issuer signing).
   - Leaf/config cache is in-memory per authority, keyed by normalized host,
     unbounded-growth guarded by clearing when it exceeds 256 entries
     (regeneration is cheap; correctness unaffected). Leaves are not persisted.
4. **Enablement is a persisted config flag**, `security.tls_interception_enabled`
   (default `false`), toggled immediately via a core op (like scope changes).
   Enabling requires a generated CA; core rejects otherwise with a clear error.
   The running proxy picks up enable/disable and CA replacement **without
   restart**: core owns `Arc<RwLock<Option<Arc<InterceptionAuthority>>>>` inside
   `RunningProxy` (same live-update pattern as `ScopePolicy`) and the proxy
   reads it per CONNECT. Starting the proxy while enabled but with no CA on
   disk fails visibly with that reason (never silently downgrades to opaque).
5. **Upstream verification is unconditional.** Client config roots come from
   `rustls-native-certs` at authority construction; failure to load native roots
   is a construction error surfaced to the user, never an empty/filtered root
   store. A test-only constructor additionally accepts extra root certificates
   (used by integration tests with a throwaway origin CA); production paths
   never pass extras. There is no "dangerous" verifier anywhere.
6. **CONNECT flow with interception** (scope check first, exactly as Phase 2):
   1. `check_host`, resolve, `check_resolved`, TCP-connect to a checked address
     (all as today; failures keep today's 403/502/504 generated rows).
   2. Upstream TLS handshake to that socket (SNI = host; IP hosts use an IP
     server name; ALPN `http/1.1`; timeout = `connection_timeout_secs`).
     Failure here happens **before** `200` is sent, so it still maps to a
     generated `502`/`504` CONNECT row with error `upstream TLS failed: …`.
   3. Reply `200 Connection Established`, then terminate client TLS
     (timeout = `request_timeout_secs`). Server config is per-CONNECT-host:
     leaf minting uses the CONNECT authority host. If the client SNI is present
     and differs from the CONNECT host, the handshake is refused. Failure is
     recorded as a CONNECT row (status NULL, error
     `client TLS handshake failed: …`, counters `errors += 1`) and the
     connection closes; nothing can be sent after the `200`.
   4. The decrypted stream pair then runs the **existing plaintext exchange
     flow generalized over byte streams** (§4): origin-form request parsing,
     capture slot acquired before the decrypted request body (intercepted
     CONNECT therefore consumes a capture slot, unlike opaque tunnels),
     raw *decrypted* heads stored as evidence, scheme `https`.
   5. ALPN on both sides is `["http/1.1"]`. A client offering only `h2` fails
     the client handshake at step 3 and is recorded there.
7. **Buffered-bytes handoff:** the Phase 2 head reader buffers bytes past the
   CONNECT head (already-read ClientHello bytes). For interception, those
   leftover bytes are wrapped in a small prefix stream (`Cursor` chained in
   front of the read half, writes delegated to the write half) handed to the
   TLS acceptor. Plaintext and opaque paths keep today's behavior.
8. **No storage schema change.** Intercepted exchanges fit the Phase 2 schema
   (`scheme = 'https'`, method/status/heads/bodies real). Opaque CONNECT rows
   keep today's shape. UI distinguishes intercepted rows as
   `scheme = https && method != CONNECT`.
9. **No new event variants.** CA operations are user-initiated and answered by
   ops outcomes; generation failures surface as `Failed`. Live authority swaps
   are visible through the Settings screen state and the proxy card.
10. **UI (Settings + existing screens):**
    - Settings gains a "TLS interception" card: CA status (not generated /
      fingerprint + created date), Generate button (two-click Replace when one
      exists), Copy certificate (PEM) button, interception enable checkbox
      (disabled without a CA; submits immediately), and plain instructions to
      install the certificate into the browser/OS trust store manually.
    - Project proxy card shows `TLS interception: on/off` while running.
    - Exchange detail shows a "TLS intercepted with the local CA" note for
      intercepted rows.

## 4. Architecture and data flow

```text
core (worker)
  |-- CA ops -> rustsec-tls (files <data>/ca/*, fingerprint, authority build)
  |-- RunningProxy { handle, policy: Arc<RwLock<ScopePolicy>>,
  |                  tls: Arc<RwLock<Option<Arc<InterceptionAuthority>>>> }
  |        ^ live updates on generate/replace/enable/disable
  v
proxy thread (existing)
  CONNECT stream:
    scope -> resolve -> checked TCP connect          (Phase 2, unchanged)
    -> upstream TLS handshake (native roots, ALPN http/1.1)
    -> 200 -> client TLS handshake (minted leaf, ALPN http/1.1)
    -> split both TLS streams
    -> forward_http(client halves, upstream halves)   (generalized Phase 2 flow)
    -> writer (same bounded writer, capture slot for bodies)
```

`forward_http` is the current plaintext path refactored from concrete
`TcpStream` halves to generic `AsyncRead + AsyncWrite + Unpin + Send` streams
(each side split internally with `tokio::io::split`, read side buffered).
Both plaintext TCP and intercepted TLS call it; opaque CONNECT keeps its
existing bidirectional copy.

## 5. Interfaces

### 5.1 `rustsec-tls` (new crate)

```rust
pub struct CaInfo { pub fingerprint: String, pub created_at: DateTime<Utc> }
pub struct CaMaterial { /* cert_der, key_der (pkcs8), info */ }

pub fn ca_status(data_dir: &Path) -> Result<Option<CaInfo>, TlsError>;
pub fn generate_ca(data_dir: &Path, replace: bool) -> Result<CaMaterial, TlsError>;
pub fn load_ca(data_dir: &Path) -> Result<CaMaterial, TlsError>;
pub fn certificate_pem(material: &CaMaterial) -> String; // for UI copy/export

pub struct InterceptionAuthority { /* ca, server cache, client config */ }
impl InterceptionAuthority {
    pub fn new(material: CaMaterial) -> Result<Self, TlsError>;            // native roots
    pub fn with_extra_roots(material: CaMaterial, extra: &[CertificateDer]) -> Result<Self, TlsError>; // tests only
    pub fn server_config_for(&self, host: &str) -> Arc<ServerConfig>;     // cached per host
    pub fn client_config(&self) -> Arc<ClientConfig>;
}

pub enum TlsError { Io, AlreadyExists, NotGenerated, InvalidData(String), Crypto(String) }
```

- `created_at` comes from the certificate's not-before time.
- Errors never include key material; messages name the failing file/operation.

### 5.2 Configuration

`SecurityConfig { allow_remote_bind: bool, tls_interception_enabled: bool }`
(default `false`, serde-defaulted so existing config files keep loading).

### 5.3 Core ops

```rust
OpRequest::CaStatus
OpRequest::GenerateCa { replace: bool }
OpRequest::SetTlsInterception { enabled: bool }

OpOutcome::CaStatus { info: Option<CaInfo>, interception_enabled: bool }
OpOutcome::CaGenerated { info: CaInfo }
OpOutcome::TlsInterceptionChanged { enabled: bool }
```

`CaInfo` is a plain data type defined in `rustsec-common` (like `ProxyMetrics`)
so outcomes stay storage/tls-agnostic. `start_proxy` builds/loads the authority
when the flag is on (error if CA missing/unloadable); `GenerateCa` and
`SetTlsInterception` update the live `RunningProxy` authority when a proxy is
running for the active project. CA generation itself is global (data-dir based,
not per-project): allowed with no project open.

### 5.4 Proxy changes

- `ProxySettings` unchanged. `Shared` gains
  `tls: Arc<RwLock<Option<Arc<InterceptionAuthority>>>>` (std RwLock, same as policy).
- `handle_connect`: after TCP connect, if `tls` is `Some(authority)` run the
  §3.6 interception branch; else today's opaque copy.
- `handle_plain` → generalized `forward_http` over generic streams (§4);
  plaintext TCP path passes its streams through unchanged.
- Counters: intercepted exchanges count as completed exchanges and body bytes
  (decrypted payload), same as plaintext; handshake failures count `errors`.
- Timeouts: upstream TLS handshake bounded by `connection_timeout_secs`;
  client TLS handshake by `request_timeout_secs`; after establishment the
  decrypted flow uses the usual per-I/O idle timeouts. Capture slots and
  writer bounds unchanged.

## 6. Testing strategy

- **`rustsec-tls` unit:** generation writes `0600` key/cert in a `0700` dir;
  second generate without `replace` fails `AlreadyExists`; `replace` rotates the
  fingerprint; status/load round-trip preserves fingerprint; leaf for a DNS host
  and for an IP host is minted, cached (same object on second call), and carries
  the right SAN; a full in-process TLS handshake over duplex streams succeeds
  client→minted-leaf with the CA as trust anchor, and fails with the wrong anchor.
- **Proxy integration (raw TCP + tokio-rustls test peers):**
  - Round trip: TLS origin (test CA, leaf for `127.0.0.1`) serves a canned
    response; proxy authority trusts origin CA via extra roots; client trusts
    MITM CA, CONNECTs, upgrades, sends an origin-form GET → 200 with body;
    DB row: scheme `https`, method `GET`, status 200, captured bodies/heads.
  - Upstream with an untrusted CA → generated `502` CONNECT row
    (`upstream TLS failed`), nothing decrypted.
  - Client that Connects then sends plaintext garbage → recorded
    `client TLS handshake failed` row, connection closed.
  - Interception disabled/None → existing opaque CONNECT tests unchanged.
- **Core ops:** CA status before generation is `None`; generate → status +
  files exist with `0600`; enable without CA fails; enable → start proxy uses
  interception (integration via ops or proxy handle); start with flag on but CA
  deleted fails with a clear message; replace rotates fingerprint.
- **UI state:** `CaStatus`/`TlsInterceptionChanged` outcomes update settings
  state; enable checkbox disabled without CA (state-level assertions in `app.rs` tests).
- **Manual acceptance:** generate CA in the app, `curl --cacert <ca.pem> -x
  http://127.0.0.1:8080 https://example.com/` with `example.com` scoped →
  200, intercepted row in history with decrypted body; untrusted-origin and
  interception-off cases behave as above.

## 7. Risks

- **`rcgen`/rustls API churn:** versions pinned in workspace; minting code is
  isolated in `rustsec-tls` so upgrades stay local.
- **Client failures are opaque by nature:** after `200`, a distrusting client
  only sees a TLS alert; the recorded row carries the reason. README/SECURITY
  document installing the CA and the pinning/h2/mTLS limits.
- **Clock skew:** leaf (7 d) and CA (10 y) validity assume a sane system clock;
  minting uses current time, same trust assumption as the rest of the app.
- **Native roots load failure** (minimal containers): authority construction
  fails loudly at enable/start instead of rejecting all upstreams mysteriously.

## 8. Task outline (for the implementation plan)

1. `rustsec-tls`: CA generate/load/status/fingerprint + permission tests.
2. `rustsec-tls`: leaf minting, server/client configs, handshake tests.
3. Config flag `security.tls_interception_enabled` + validation.
4. Core CA ops + live authority in `RunningProxy`; `start_proxy` enforcement.
5. Proxy: live TLS handle in `Shared`; interception branch (upstream-first handshake, failure rows).
6. Proxy: generalize plaintext flow over streams; intercepted capture.
7. UI: Settings TLS card, proxy-card indicator, detail note.
8. Integration suites: round trip, untrusted upstream, bad client handshake, opaque regression.
9. Docs (README/SECURITY/architecture/CHANGELOG) + manual acceptance; full gate.

## 9. Explicitly deferred

HTTP/2 interception, QUIC, upstream client certificates, OS keyring storage for
the CA key, per-project CAs, certificate-install helpers (OS trust-store
modification), and any UI claim that a connection is "secure" — the UI only
states that traffic was intercepted with the local CA.
