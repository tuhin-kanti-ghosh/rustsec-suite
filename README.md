# RustSec Suite

A local, offline-first web application security workbench written in Rust.

**Status: Phase 9.** The desktop shell, project/scope management, scope-enforced
HTTP/1.1 forward proxy with captured history and opaque CONNECT tunnels, optional
TLS interception, Repeater, Intruder (Sniper), site map and scanner, notes and HTML
reports, WebSocket session capture, and the WASM request-header plugin hook are
implemented. No UI control pretends otherwise.

## Features

- Native desktop application (eframe/egui 0.38) with a dark instrument-panel theme and a
  light option.
- Project lifecycle: create, list, open, rename, and close projects. Each project owns a
  private directory and SQLite database.
- Global project registry in `app.db`; per-project metadata in `project.db`. SQLite runs in
  WAL mode with embedded migrations.
- Typed configuration in TOML with validation, atomic writes, and environment overrides.
- Structured logging to a private file with a configurable level.
- Bounded, typed event bus; slow subscribers lag instead of blocking the core.
- Core operations run on a dedicated worker thread behind a bounded command channel. The UI
  never opens a database or blocks on storage work.
- `--headless-check` verifies configuration, storage, and core initialization without a
  window.
- Clean shutdown: dropping the UI closes the command channel and joins the core worker.
- Forward proxy (loopback by default): strict HTTP/1.1 parsing, one plaintext exchange
  per client connection, streamed bodies with capped capture, and generated errors
  (400/403/501/502/504/505) that never overwrite origin evidence.
- Scope enforcement per project: include/exclude host, wildcard, port, and CIDR rules,
  plus a resolved-address policy that blocks loopback/private/link-local targets unless
  the project opts in. Changes apply to the running proxy without a restart.
- Captured history per project: raw request/response heads, decoded bodies (capped at
  `storage.max_body_bytes`), timings, and the scope decision. Generated responses keep
  a NULL response head; malformed origin heads keep their partial bytes.
- `CONNECT` tunnels are relayed opaquely by default (metadata only). With TLS
  interception enabled (Settings -> TLS interception), the proxy terminates the
  client's TLS with a per-host leaf signed by your local CA, opens a **validated**
  upstream TLS connection (OS native roots; verification is never disabled), and
  captures the decrypted exchange. Sensitive header values are masked in the detail
  view until explicitly revealed.
- Repeater: load any captured request from the detail screen (or start blank), edit
  method/host/port/path/headers/body, and send it directly. Sends are scope-checked
  exactly like proxied traffic, support validated HTTPS, and every attempt is
  recorded in history as a `repeater` exchange.
- Intruder: fuzz one template with a `{{payload}}` marker and a payload list
  (up to 5000, 10 concurrent sends). Every attempt is scope-checked and recorded
  as an `intruder` exchange with a browsable per-payload result index.
- Target site map derived from history, plus a scanner: passive header/cookie
  analysis (no traffic) and bounded active probes (reflection, CORS, TRACE)
  whose findings are stored, deduped, and triageable (open/acknowledged/
  false positive) with links to evidence exchanges.
- Notes on exchanges and findings, plus one-click HTML report export
  (scope, findings, scan history) written into the project `reports/`
  directory — evidence snippets only, false positives excluded by default.
- Plugins: import per-project WASM modules (Wasmtime sandbox: no filesystem,
  network, environment, or args; fuel + memory capped) that transform
  Repeater request headers at send time. Plugin failures abort the send
  visibly; nothing is transmitted untransformed after a plugin error.
- WebSocket sessions through the proxy (plaintext or intercepted TLS): the
  101 handshake is recorded as an exchange and every frame's metadata
  (direction, opcode, length, masking) is stored — payloads never are.

## Deliberately not implemented

HTTP/2 or QUIC interception (ALPN is `http/1.1` only), upstream mutual TLS,
bypassing certificate pinning, live-traffic breakpoints, redirect following in
the Repeater, Intruder modes beyond Sniper, client keep-alive (one exchange per
connection), and body file-spooling (captured bodies are capped in the database).
Clients that pin certificates or require mTLS cannot be intercepted and fail with
a recorded error.

## Using the proxy

1. Open a project, add include rules on the Scope screen (for example `127.0.0.1:9000`
   for a local lab, with "allow private targets" enabled).
2. Start the proxy on the project screen (default `127.0.0.1:8080`).
3. Point a tool at it, for example:
   `curl -x http://127.0.0.1:8080 http://127.0.0.1:9000/`
4. Review or clear the capture on the HTTP history screen. Stopping the proxy, closing
   the project, switching projects, or closing the window shuts it down cleanly.

For HTTPS inspection: in Settings, generate the local CA, install
`<data>/ca/rustsec-ca.crt` into your browser/OS trust store, enable TLS interception,
then browse normally through the proxy, e.g.
`curl --cacert <data>/ca/rustsec-ca.crt -x http://127.0.0.1:8080 https://example.com/`.

## Requirements

- Stable Rust 1.95 or newer (edition 2024).
- Linux: a Wayland or X11 session. Ubuntu/Debian build packages:

  ```bash
  sudo apt-get install -y libgl1-mesa-dev libxkbcommon-dev libwayland-dev libx11-dev \
      libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
  ```

- macOS and Windows are supported by eframe; CI runs formatting, Clippy, and tests on all
  three platforms.
- SQLite is bundled through `libsqlite3-sys`; no system SQLite package is required.

## Build and run

```bash
cargo build
cargo run -p rustsec-app
cargo run -p rustsec-app -- --headless-check
```

The headless check prints the resolved configuration path, the number of registered
projects, and `ok`, then exits 0.

## Where data lives

Default roots use the platform directories from the `directories` crate:

| Purpose | Default |
| --- | --- |
| Configuration | `<platform config dir>/rustsec-suite/config.toml` |
| Data | `<platform data dir>/rustsec-suite/` |
| Registry | `<data>/app.db` |
| Projects | `<data>/projects/<slug>-<uuid8>/project.db` |
| Logs | `<data>/logs/rustsec.log` |

Override both roots for testing or portable use:

```bash
RUSTSEC_CONFIG_DIR=/tmp/rustsec/config \
RUSTSEC_DATA_DIR=/tmp/rustsec/data \
cargo run -p rustsec-app
```

On Unix, application directories are created with mode 0700 and configuration, database,
and log files are set to 0600. An existing group/world-accessible directory is rejected
rather than silently chmodded. The log is append-only; rotate it externally if you
need retention limits. Captured exchanges are purged on project open after
`storage.retention_days` (default 30) and can be cleared manually from history.

## Workspace

| Crate | Responsibility |
| --- | --- |
| `crates/common` | typed project IDs, capture/scope/proxy domain types, private filesystem helpers |
| `crates/event-system` | `AppEvent`, bounded broadcast `EventBus`, UI subscription wrapper |
| `crates/configuration` | `AppConfig`, `AppPaths`, TOML load/save/validation |
| `crates/storage-engine` | SQLite pools, embedded migrations, registry, project, scope, and history stores |
| `crates/proxy-engine` | scope-enforced HTTP/1.1 forward proxy, CONNECT tunnels, WebSocket relay, capture writer |
| `crates/tls-engine` | local CA generation/loading, leaf minting, rustls configs for interception |
| `crates/plugin-engine` | Wasmtime sandbox for request-header transforms |
| `crates/core` | project lifecycle, `SuiteCore`, proxy/intruder/scanner control, `CoreOps` worker bridge |
| `crates/app-ui` | egui theme, launcher, project, history/detail, repeater/intruder/target/findings/notes/plugins, scope and settings screens |
| `crates/app` | binary entry point, logging, composition root, headless check |

Dependency direction is one-way: `app -> app-ui -> core -> {proxy -> tls, tls,
plugins} -> common`, with `core` and `proxy` also consuming `storage`/`event-system`
directly. The UI does not depend on SQLite or sockets.

## Development gate

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p rustsec-app -- --headless-check
```

CI additionally runs `cargo-deny` and `cargo-audit`.

## Security and scope

RustSec Suite is for authorized testing only. Use it against systems you own or have
written permission to test. The application makes no telemetry or cloud calls. Its only
listener is the user-started proxy, loopback by default. See [SECURITY.md](SECURITY.md) for the threat
model and reporting process.

## Documentation

- [Architecture overview](docs/architecture/overview.md)
- [Dependencies and upgrade policy](docs/development/dependencies.md)
- [Phase 1 implementation plan](docs/superpowers/plans/2026-12-13-phase-1-foundation.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).
