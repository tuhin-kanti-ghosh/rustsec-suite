# Contributing

## Phase boundaries

Each phase is complete when it builds, the gate passes, and the desktop shell exposes
only working controls. Do not add placeholder crates, mock traffic, dead buttons, or
unfinished screens. New phases arrive with their own plan and tests. Phase 2 added the
scope-enforced HTTP proxy, captured history, and CONNECT tunnels; TLS interception is a
later phase and must never bypass certificate verification. Phase 3 added TLS
interception behind an explicit CA + enable toggle; upstream verification must
never be weakened.

## Setup

Install stable Rust 1.95 or newer. On Linux install the eframe build dependencies listed in
the [README](README.md#requirements).

```bash
cargo build
cargo test --workspace
```

## Required gate

Every change must pass:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p rustsec-app -- --headless-check
```

`unsafe` is forbidden at the workspace level. Do not add `#[allow]` for a lint without a
comment that explains why the alternative is worse, and keep it as narrow as possible.

## Design rules

- UI work goes through `CoreOps`; the UI never opens a database and never blocks on
  storage work.
- Errors must carry context and surface in the UI. No silent `let _ =` on a failure that
  affects user data.
- Validate at trust boundaries: configuration input, project names, paths, database rows.
- Private data stays private: 0700 directories, 0600 files on Unix. Do not disable TLS
  verification or add network calls to the foundation.
- Prefer the smallest complete change. Do not add abstraction or configuration for a use
  case that does not exist yet.

## Tests

- Non-trivial logic needs at least one test: branches, loops, parsers, persistence,
  permissions, money or security decisions.
- Lifecycle changes extend `crates/core/tests/lifecycle.rs`; proxy/core-op changes extend
  `crates/core/tests/proxy_ops.rs` and `history_ops.rs`.
- Proxy parser, framing, forwarding, and scope changes extend `crates/proxy-engine`
  unit tests and its raw-TCP integration suites with a local origin.
- Direct-send (Repeater) changes extend `crates/proxy-engine/tests/repeater.rs`
  and `crates/core/tests/repeater_ops.rs`.
- Worker protocol changes extend `crates/core/tests/ops.rs`.
- Schema changes add a new migration; never edit an applied migration.
- UI state transitions extend the tests in `crates/app-ui/src/app.rs`.
- Use temporary directories and real SQLite files for storage tests. Do not mock SQLite.

## Commits

Use imperative, scoped messages, for example:

```text
feat: phase 1 foundation
fix: reject non-loopback bind without opt-in
docs: record phase 1 dependency policy
```

Include the tests you ran in the pull request description. Security-sensitive changes
(configuration validation, path handling, permissions, database schema) need an explicit
review note.
