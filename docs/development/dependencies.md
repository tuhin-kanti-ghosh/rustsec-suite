# Dependencies and Upgrade Policy

Phases 1-2 keep the dependency surface small and deliberately avoid a web runtime. The UI is
native egui; the core is Rust end to end. Versions are pinned in the workspace manifest and
locked in `Cargo.lock`.

## Runtime dependencies

| Dependency | Version | Why it exists in Phase 1 |
| --- | --- | --- |
| `eframe` / `egui` | 0.38 | Native window, renderer, input, and immediate-mode widgets without an embedded web view. MSRV 1.95. |
| `tokio` | 1.54 | Current-thread runtimes for the core worker, event bus, and proxy thread. Enabled features: `rt`, `macros`, `sync`, `time`, `net`, `io-util`. |
| `sqlx` | 0.9.1 | Async SQLite access with embedded migrations. `sqlite-bundled` keeps the build independent of a system SQLite. Runtime queries are used; compile-time database macros are not. |
| `serde` / `toml` | 1.0.230 / 1.2.3 | Typed, human-editable configuration with `deny_unknown_fields`. |
| `tracing` / `tracing-subscriber` / `tracing-appender` | 0.1.44 / 0.3.23 / 0.2.5 | Structured logs to one private append-only file with level filtering. |
| `uuid` | 1.29.3 | Random v4 project identifiers. |
| `chrono` | 0.4.46 | UTC timestamps stored as RFC 3339 text. |
| `thiserror` | 2.0.21 | Typed library errors. |
| `anyhow` | 1.0.105 | Error context in the binary and startup path. |
| `directories` | 6.0.0 | Platform configuration and data directories. |
| `tempfile` | 3.27 | Test-only temporary directories. |
| `rustls` / `tokio-rustls` | 0.23 / 0.26 | Phase 3: TLS termination and upstream validated connections (ring provider). |
| `rcgen` | 0.14 | Phase 3: local CA and per-host leaf certificate generation (ring crypto). |
| `rustls-native-certs` | 0.8 | Phase 3: OS native root store for upstream verification. |
| `wasmtime` / `wasmtime-wasi` | 24 | Phase 9: sandboxed plugin execution (preview1 commands, fuel/memory limits). |
| `serde_json` | 1 | Plugin hook JSON contract (engine stdin/stdout). |
| `httparse` | 1.10 | Phase 2: HTTP head tokenization only; all framing validation is owned by the proxy crate. |
| `http` | 1.x | Phase 2: URI parsing and status reason phrases in the proxy crate. |
| `sha2` | 0.10 | SHA-256 digests of captured bodies in the proxy crate and spill-file verification in storage. |

## Deliberate omissions

- No web framework, no embedded browser, and no JavaScript runtime.
- No OpenSSL/native-tls and no HTTP/2 stack: interception negotiates `http/1.1` only.
  HTTP parsing stays the hand-rolled engine in `rustsec-proxy` on `httparse` tokens.
- No database ORM; SQLx with explicit SQL and manual row mapping keeps migrations and error
  behavior visible.
- No plugin runtime or scripting engine.
- No telemetry, crash reporting, or cloud SDK.

## Upgrade policy

1. Update the pin in the root `[workspace.dependencies]` table, not in individual crates.
2. Run the full gate: `cargo fmt --all --check`,
   `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and
   `--headless-check`.
3. Run `cargo deny check` and `cargo audit`. Advisories are blocking; yanked crates are
   reviewed.
4. eframe/egui and sqlx are upgraded as a unit with their respective MSRV checked against
   the workspace `rust-version`.
5. No git dependencies. Registries are limited to crates.io by `deny.toml`.
6. Commit the updated `Cargo.lock`. A dependency change without the lock file is incomplete.
7. Major upgrades get a short note in `CHANGELOG.md` and, when behavior changes, a migration
   note in the architecture document.

## MSRV

The workspace requires Rust 1.95, driven by eframe 0.38. Raising it is a minor-version change
and requires updating `rust-version`, CI, and this document together.
