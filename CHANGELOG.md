# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic
versioning.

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
