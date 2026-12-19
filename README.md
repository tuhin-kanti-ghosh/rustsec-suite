# RustSec Suite

A desktop workbench for testing web applications you are authorized to test.
Everything runs on your machine and stays there: no telemetry, no cloud calls, no
account.

Written in Rust with egui. Built and tested on Linux; the same code builds on macOS
and Windows.

## What it does

RustSec Suite sits between your browser or CLI tool and the target:

- **Proxy.** HTTP/1.1 forward proxy with strict parsing, streamed bodies, capped
  capture, persistent client connections, and pooled idle upstream connections.
  Binds to loopback by default.
- **HTTPS interception.** Optional. Generates a local CA, mints per-host
  certificates, and opens the upstream connection with normal certificate
  verification, which is never disabled.
- **Scope.** Per-project include/exclude rules for hosts, wildcards, ports, and
  CIDRs, plus a resolved-address policy that blocks loopback and private targets
  unless the project opts in. Out-of-scope requests get a 403 and a history row.
  Rule changes apply to the running proxy.
- **History.** Raw request/response heads, decoded bodies, timings, and the scope
  decision, stored per project in SQLite. Sensitive header values stay masked until
  you reveal them. Captured request and response bodies larger than 1 MiB are
  written to private files under the project's `bodies/` directory and deleted
  when history is cleared or expires.
- **Repeater.** Edit and resend any captured request, or start blank. Save
  named requests per project and load them later. Sends are scope-checked and
  recorded like proxied traffic.
- **Auth profiles.** Save named header sets per project (for example a bearer
  token and session cookie) and select one in the Repeater or Intruder. Profile
  headers are applied at send time after header plugins and replace request
  headers with the same name, case-insensitively. Values stay masked in the Auth
  profiles screen until revealed.
- **Intercept.** Pause requests or responses in the proxy, edit method, path,
  status, headers, and body, then forward or drop. A hold timeout forwards
  untouched messages so a forgotten breakpoint cannot hang a connection, and
  Forward all/Drop all clears every pending message. Match-and-replace rules
  rewrite headers or bodies automatically. The destination authority stays fixed
  while a message is paused, and framing headers are recomputed after every edit.
- **Intruder.** Four attack modes over `{{payload}}` markers: Sniper (one
  marker, one payload set), Battering ram (one set applied to every marker),
  Pitchfork (one set per marker, paired in lockstep until the shortest ends),
  and Cluster bomb (all combinations, capped at 5,000 attempts). Templates can
  have up to 16 markers; each set holds up to 5,000 payloads. Runs use 10
  concurrent sends, and each attempt records the payload used at every marker.
  Save named attack presets (template, mode, payload sets, and auth profile)
  per project and load them later.
- **Scanner and site map.** Passive header/cookie checks and limited active probes
  (reflection, CORS, TRACE). Findings are deduped and can be triaged as open,
  acknowledged, or false positive, with links to evidence exchanges.
- **Reports.** One-click HTML export (scope, findings, scan history) into the
  project's `reports/` directory, using the built-in layout or a saved custom
  HTML template. Placeholders are filled with escaped project data in one pass;
  evidence snippets only, false positives excluded by default.
- **WebSocket capture.** The 101 handshake is recorded as an exchange and frame
  metadata (direction, opcode, length, masking) is stored. Payloads are not.
- **Plugins.** Per-project WASM modules run under Wasmtime with no filesystem,
  network, environment, or argument access. They rewrite Repeater request headers;
  a plugin failure aborts the send instead of transmitting an untransformed request.

Once a proxy is started, stopping it, closing the project, switching projects, or
closing the window shuts it down cleanly.

## What it does not do

HTTP/2 or QUIC interception (ALPN is `http/1.1` only), upstream mutual TLS,
certificate-pinning bypass, and redirect following in the Repeater. Captured
bodies are capped in memory at
`storage.max_body_bytes` (default 16 MiB); bytes beyond the cap are truncated,
not buffered. Bodies larger than 1 MiB (within the cap) spill to private
files in the project `bodies/` directory. Close-delimited bodies and bodies
above the configured interception limit are forwarded without being paused;
chunked bodies are paused only while their decoded size fits the limit, and an
oversized chunked stream falls back to streaming with a warning. A buffered
chunked message is forwarded with `Content-Length` and its trailers are dropped.
WebSocket frames bypass interception. Client connections are kept alive for
HTTP/1.1 and plain HTTP reuses idle upstream connections to the same origin
(rechecked against the current scope policy); intercepted HTTPS tunnels reuse
one upstream TLS connection and close the client connection when the origin
closes it. Clients that pin certificates or
require mTLS cannot be intercepted; those connections fail with a recorded error.
Report templates are raw HTML with fixed placeholders; there is no PDF export or
scheduled reporting.

## Install

### Linux (x86_64)

Download the tarball from [Releases](https://github.com/tuhin-kanti-ghosh/rustsec-suite/releases),
extract it, and run the installer:

```bash
tar xzf rustsec-suite-*.tar.gz
cd rustsec-suite-*/
./install.sh
```

This puts the binary in `~/.local/bin`, the icon in
`~/.local/share/icons/hicolor/256x256/apps`, and a launcher entry in
`~/.local/share/applications`. Start **RustSec Suite** from your app menu, or run
`rustsec-suite`.

Make sure `~/.local/bin` is on your `PATH` if you want to start it from a terminal.

### From source

Stable Rust 1.97 or newer (edition 2024). On Debian/Ubuntu:

```bash
sudo apt-get install -y libgl1-mesa-dev libxkbcommon-dev libwayland-dev libx11-dev \
    libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

Then:

```bash
cargo build --release -p rustsec-app
./scripts/install-desktop-entry.sh
```

The script prefers `target/release` and falls back to `target/debug`. SQLite is
bundled through `libsqlite3-sys`, so no system SQLite package is needed.

## First run

1. Create a project.
2. Open **Scope** and add an include rule. For a local lab, use something like
   `127.0.0.1:3000` and tick **Allow private and loopback targets**.
3. Start the proxy on the project screen. Default: `127.0.0.1:8080`.
4. Send traffic through it:

   ```bash
   env -u NO_PROXY -u no_proxy curl -x http://127.0.0.1:8080 http://127.0.0.1:3000/
   ```

   The `env -u` part only matters on machines whose shell exports `NO_PROXY` for
   loopback.

5. Open **HTTP history** to inspect, replay, or clear captures.

For HTTPS, go to **Settings**, generate the local CA, and install
`<data>/ca/rustsec-ca.crt` into your browser or OS trust store. Enable TLS
interception, then use the proxy normally:

```bash
curl --cacert <data>/ca/rustsec-ca.crt -x http://127.0.0.1:8080 https://example.com/
```

### Intercepting live traffic

Open **Intercept** from the project screen. Enable **Pause requests** or
**Pause responses**, then click **Apply settings**. The next matching message
stays open in the proxy until you edit it and press **Forward**, or press
**Drop** to close the exchange without forwarding. **Forward all** and **Drop all**
resolve every pending message at once. A message left paused is forwarded
unchanged after the hold timeout (default 120 seconds, configurable from 5 to
3600).

At most 16 messages are held at once, and each connection handles one exchange at
a time. Fixed-length and chunked bodies are paused when they are at or below the
configured body limit; close-delimited and oversized bodies pass through without
being paused, with a warning when interception or a body rule had to skip them. A
paused chunked body is decoded for editing and forwarded with `Content-Length`
instead of chunked framing, with trailers dropped. The host, scheme, and port are
not editable while paused, so an edit cannot move a request outside the project
scope. Framing headers such as `Content-Length` and `Transfer-Encoding` are
recalculated after every edit.

**Match and replace** rules rewrite header values or bodies without pausing.
Rules apply in order, and a rule never touches framing headers.

## Where data lives

Default roots come from the platform directories:

| Purpose | Default |
| --- | --- |
| Configuration | `<platform config dir>/rustsec-suite/config.toml` |
| Data | `<platform data dir>/rustsec-suite/` |
| Registry | `<data>/app.db` |
| Projects | `<data>/projects/<slug>-<uuid8>/project.db` |
| Captured bodies | `<data>/projects/<slug>-<uuid8>/bodies/` |
| Logs | `<data>/logs/rustsec.log` |

Override both roots for testing or portable use:

```bash
RUSTSEC_CONFIG_DIR=/tmp/rustsec/config \
RUSTSEC_DATA_DIR=/tmp/rustsec/data \
cargo run -p rustsec-app
```

On Unix, application directories are created with mode 0700, and config,
database, log, and spilled-body files with 0600. An existing
group/world-accessible directory is rejected rather than silently chmodded. The
log is append-only; rotate it yourself if you need retention limits. Captured
exchanges older than `storage.retention_days` (default 30) are purged when a
project opens, and you can clear history manually; both remove spilled-body
files.

## Workspace

| Crate | Responsibility |
| --- | --- |
| `crates/common` | typed project IDs, capture/scope/proxy domain types, private filesystem helpers |
| `crates/event-system` | `AppEvent`, bounded broadcast bus, UI subscription wrapper |
| `crates/configuration` | `AppConfig`, `AppPaths`, TOML load/save/validation |
| `crates/storage-engine` | SQLite pools, embedded migrations, registry/project/scope/history stores |
| `crates/proxy-engine` | scope-enforced HTTP/1.1 proxy, CONNECT tunnels, WebSocket relay, capture writer |
| `crates/tls-engine` | local CA, leaf minting, rustls configs for interception |
| `crates/plugin-engine` | Wasmtime sandbox for Repeater header transforms |
| `crates/core` | project lifecycle, `SuiteCore`, proxy/intruder/scanner control, `CoreOps` worker bridge |
| `crates/app-ui` | egui theme and screens |
| `crates/app` | binary entry point, logging, composition root, headless check |

Dependencies point one way: `app -> app-ui -> core -> {proxy -> tls, tls, plugins}
-> common`, with `core` and `proxy` also using `storage` and `event-system`. The UI
never opens a database or a socket.

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p rustsec-app -- --headless-check
```

`--headless-check` verifies configuration, storage, and core initialization without
opening a window, prints the resolved config path and registered project count, then
exits 0. CI also runs `cargo-deny`, which checks RustSec advisories, licenses,
banned crates, and sources.

## Security

Use RustSec Suite only against systems you own or have written permission to test.
The application makes no network connections except the ones you start through the
proxy. See [SECURITY.md](SECURITY.md) for the threat model and how to report
problems.

## Documentation

- [Architecture overview](docs/architecture/overview.md)
- [Dependencies and upgrade policy](docs/development/dependencies.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).
