# RustSec Suite

A local, offline-first web application security workbench written in Rust.

**Status: Phase 1.** The desktop shell, project management, configuration, logging,
SQLite storage, and the typed event system are implemented. The intercepting proxy, HTTP
history, TLS workflow, scanner, intruder, and reporting are **not implemented**. No UI
control pretends otherwise.

## Phase 1 features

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

## Deliberately not implemented

Proxy listener, HTTP request/response capture, TLS interception or CA management, scope
enforcement, scanner, intruder, WebSocket tooling, plugins, and report generation. The
configuration model has proxy fields ready for testing, but no listener is ever started in
Phase 1.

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
rather than silently chmodded. The Phase 1 log is append-only; rotate it externally if you
need retention limits.

## Workspace

| Crate | Responsibility |
| --- | --- |
| `crates/common` | typed project IDs, name validation/slugging, private filesystem helpers |
| `crates/event-system` | `AppEvent`, bounded broadcast `EventBus`, UI subscription wrapper |
| `crates/configuration` | `AppConfig`, `AppPaths`, TOML load/save/validation |
| `crates/storage-engine` | SQLite pools, embedded migrations, registry and project stores |
| `crates/core` | project lifecycle, `SuiteCore`, `CoreOps` worker bridge |
| `crates/app-ui` | egui theme, launcher, project overview, settings, dialogs, status bar |
| `crates/app` | binary entry point, logging, composition root, headless check |

Dependency direction is one-way: `app -> app-ui -> core -> storage -> common`, with
`core` also consuming `configuration` and `event-system`. The UI does not depend on SQLite.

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
written permission to test. The application is offline in Phase 1: it makes no telemetry or
cloud calls and starts no network listener. See [SECURITY.md](SECURITY.md) for the threat
model and reporting process.

## Documentation

- [Architecture overview](docs/architecture/overview.md)
- [Dependencies and upgrade policy](docs/development/dependencies.md)
- [Phase 1 implementation plan](docs/superpowers/plans/2026-12-13-phase-1-foundation.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).
