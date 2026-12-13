# Phase 1 — Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Ship a launching Rust desktop application that creates, persists, opens, renames, and closes local security-testing projects, with configuration, logging, storage, and a typed event system, and no nonfunctional UI.

**Architecture:** A seven-crate Cargo workspace. `core` owns project lifecycle and talks to SQLite through `storage-engine`; the egui UI submits commands to a bounded worker thread and drains typed outcomes/events, so no database call runs on the UI thread. Only Phase 1 crates exist.

**Tech Stack:** Rust 1.95+ (edition 2024), eframe/egui 0.38, tokio 1.54, sqlx 0.9 with bundled SQLite, serde/toml, tracing, uuid, chrono, thiserror.

**Spec:** Master specification supplied 2026-12-13; design decisions and threat model are recorded in `docs/architecture/overview.md`.

## Global Constraints

- Stable Rust; edition 2024; MSRV 1.95 (matches eframe 0.38).
- `unsafe_code = "forbid"` at workspace level.
- Proxy defaults: host `127.0.0.1`, port `8080`, explicit forward proxy mode.
- Non-loopback proxy bind is refused unless `security.allow_remote_bind = true`.
- No telemetry, no network calls, no cloud dependency in Phase 1.
- No placeholder crates, no mock traffic, no dead buttons.
- Every non-trivial module has tests; CI denies Clippy warnings.
- Project data is private: 0700 directories, 0600 files on Unix.
- Dependencies are pinned in `Cargo.lock`; no git dependencies; workspace deps only.
- All UI work goes through `CoreOps`; UI never opens a database.

## File Structure

| Path | Responsibility |
| --- | --- |
| `crates/common/` | `ProjectId`, project-name validation/slugify, private-filesystem helpers |
| `crates/event-system/` | `AppEvent`, bounded `EventBus` |
| `crates/configuration/` | `AppConfig`, `AppPaths`, TOML load/save/validation |
| `crates/storage-engine/` | SQLite pools, embedded migrations, `GlobalStore`, `ProjectStore` |
| `crates/core/` | `SuiteCore` lifecycle, `CoreError`, `CoreOps` worker bridge |
| `crates/app-ui/` | egui theme, launcher, project overview, settings, dialogs, status bar |
| `crates/app/` | binary entry, logging, `--headless-check` |
| `tests` | integration tests live beside the crate they test (`crates/*/tests`) |

## Review Focus

1. **Name/path escape** — a project named `../../etc` or `..` must stay inside the projects root (test: `core::lifecycle::rejects_path_traversal_names`).
2. **Half-created projects** — a failed project DB write must leave no registry row and no partial directory (test: `storage::project_store::failed_create_is_reported` + cleanup code in core).
3. **Bind address fail-closed** — `0.0.0.0` without explicit authorization must fail config validation (test: `configuration::remote_bind_requires_opt_in`).
4. **Corrupt database** — opening a non-SQLite file must return an error, not panic or overwrite it (test: `storage::global_store::corrupt_file_is_an_error`).
5. **Worker failure visibility** — a fatal worker init error must reach the UI as `OpOutcome::Fatal`, never an eternal spinner (test: `core::ops::fatal_init_is_reported`).

---

### Task 1: Workspace and quality gates

**Files:**
- Create: `Cargo.toml`, `rustfmt.toml`, `deny.toml`, `.gitignore`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE`
- Create: `.github/workflows/ci.yml`
- Create: all seven crate `Cargo.toml` files

**Interfaces:**
- Consumes: none.
- Produces: workspace dependency aliases (`rustsec-common`, `rustsec-event-system`, `rustsec-configuration`, `rustsec-storage`, `rustsec-core`, `rustsec-ui`), workspace lints, CI commands.

- [x] **Step 1: Create the workspace manifests and metadata**

Workspace resolver `3`, MSRV `1.95`, edition `2024`, `unsafe_code = "forbid"`. Pin eframe/egui `0.38.0`, sqlx `0.9.1`, tokio `1.54.2`, chrono `0.4.46`, uuid `1.29.3`, tracing `0.1.44`, serde `1.0.230`, toml `1.2.3`, thiserror `2.0.21`.

- [x] **Step 2: Add CI**

Run on Linux/macOS/Windows: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`. Add `rustsec/audit-check` and `EmbarkStudios/cargo-deny-action`. Install Linux eframe build packages on Ubuntu.

- [x] **Step 3: Verify the empty workspace resolves**

Run: `cargo metadata --no-deps --format-version 1`
Expected: exit 0 with seven members.

---

### Task 2: Domain types and private filesystem

**Files:**
- Create: `crates/common/Cargo.toml`, `crates/common/src/lib.rs`, `src/ids.rs`, `src/project.rs`, `src/fs.rs`
- Test: inline `#[cfg(test)]` modules

**Interfaces:**
- Consumes: `uuid`, `thiserror`.
- Produces:
  - `ProjectId::generate() -> ProjectId`, `short(self) -> String`, `Display`, `FromStr`.
  - `normalize_project_name(&str) -> Result<String, NameError>`, `normalize_description(&str) -> Result<String, NameError>`.
  - `slugify(&str) -> String`.
  - `ProjectSummary { id, name, description, path, created_at, last_opened_at }`.
  - `ensure_private_dir(&Path) -> io::Result<()>`, `write_private_file_atomic(&Path, &[u8]) -> io::Result<()>`.

- [x] **Step 1: Write failing tests**

```rust
#[test]
fn rejects_empty_and_control_names() {
    assert_eq!(normalize_project_name("   "), Err(NameError::Empty));
    assert_eq!(normalize_project_name("a\nb"), Err(NameError::ControlCharacters));
}

#[test]
fn slug_is_filesystem_safe() {
    assert_eq!(slugify("../../My Project!"), "my-project");
    assert_eq!(slugify(".."), "project");
}

#[test]
fn id_roundtrips_through_text() {
    let id = ProjectId::generate();
    assert_eq!(id.to_string().parse::<ProjectId>().unwrap(), id);
    assert_eq!(id.short().len(), 8);
}
```

- [x] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustsec-common`
Expected: compile errors because the APIs do not exist.

- [x] **Step 3: Implement the types**

Trim names; reject empty, >128 chars, control characters. Descriptions allow `\n`, `\r`, `\t`, max 4096 chars. Slug is ASCII lowercase alphanumeric runs joined by `-`, max 48 chars, fallback `project`. Private directory helper sets 0700 on Unix via `std::os::unix::fs::PermissionsExt` under `#[cfg(unix)]`; atomic file writes use a `.tmp` sibling, `sync_all`, and rename.

- [x] **Step 4: Verify pass**

Run: `cargo test -p rustsec-common`
Expected: all tests pass.

---

### Task 3: Bounded typed event bus

**Files:**
- Create: `crates/event-system/Cargo.toml`, `src/lib.rs`
- Test: `crates/event-system/tests/events.rs`

**Interfaces:**
- Consumes: `ProjectId`.
- Produces:
  - `AppEvent::{ProjectCreated, ProjectOpened, ProjectRenamed, ProjectClosed, ConfigurationSaved}`.
  - `EventBus::new(usize)`, `subscribe() -> broadcast::Receiver<AppEvent>`, `emit(AppEvent) -> usize`, `subscriber_count() -> usize`.

- [x] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn subscribers_receive_events_in_order() {
    let bus = EventBus::new(16);
    let mut a = bus.subscribe();
    let mut b = bus.subscribe();
    let id = ProjectId::generate();
    bus.emit(AppEvent::ProjectOpened { project_id: id, name: "demo".into() });
    assert_eq!(a.recv().await.unwrap(), AppEvent::ProjectOpened { project_id: id, name: "demo".into() });
    assert_eq!(b.recv().await.unwrap(), a.try_recv().unwrap_err_or_same(id));
}
```

Also: no-subscriber emit does not panic; a capacity-2 subscriber that reads after five emits observes `Lagged`.

- [x] **Step 2: Run to fail**

Run: `cargo test -p rustsec-event-system`
Expected: compile errors.

- [x] **Step 3: Implement over `tokio::sync::broadcast`**

Capacity is clamped to at least 1. `emit` returns the receiver count and ignores zero receivers. Document that slow subscribers lag rather than block publishers.

- [x] **Step 4: Verify pass**

Run: `cargo test -p rustsec-event-system`

---

### Task 4: Configuration and paths

**Files:**
- Create: `crates/configuration/Cargo.toml`, `src/lib.rs`, `src/config.rs`, `src/paths.rs`
- Test: `crates/configuration/tests/config.rs`

**Interfaces:**
- Consumes: `common::fs`.
- Produces:
  - `AppConfig { proxy, storage, ui, logging, security }` with `Default`, `validate`, serde.
  - `Theme::{Dark, Light}`, `LogLevel::{Error, Warn, Info, Debug, Trace}`.
  - `AppPaths::{resolve, from_dirs, ensure, config_file, global_db, projects_dir, logs_dir}`.
  - `load_or_create(&AppPaths) -> Result<AppConfig, ConfigError>`, `load(Path)`, `save(Path, &AppConfig)`.

- [x] **Step 1: Write failing tests**

```rust
#[test]
fn remote_bind_requires_opt_in() {
    let mut cfg = AppConfig::default();
    cfg.proxy.listen_host = "0.0.0.0".parse().unwrap();
    assert!(cfg.validate().is_err());
    cfg.security.allow_remote_bind = true;
    assert!(cfg.validate().is_ok());
}

#[test]
fn missing_config_is_created_and_reloaded() {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_dirs(dir.path().join("cfg"), dir.path().join("data"));
    let cfg = load_or_create(&paths).unwrap();
    assert!(paths.config_file().exists());
    assert_eq!(load(paths.config_file()).unwrap(), cfg);
}
```

Also: unknown TOML field is rejected; port 0 rejected; theme roundtrip; on Unix config file mode is 0600.

- [x] **Step 2: Run to fail**

Run: `cargo test -p rustsec-configuration`

- [x] **Step 3: Implement**

Defaults: proxy `127.0.0.1:8080`, 512 connections, 30 s connect timeout, 60 s request timeout; retention 30 days; max body 16 MiB; dark theme; info logging; remote bind false. Unknown fields denied. Validation: loopback unless opt-in, port 1..=65535, limits non-zero and bounded, retention 1..=3650 days. `resolve` honours `RUSTSEC_CONFIG_DIR` and `RUSTSEC_DATA_DIR`, else `directories::ProjectDirs`. Save via `write_private_file_atomic`.

- [x] **Step 4: Verify pass**

Run: `cargo test -p rustsec-configuration`

---

### Task 5: SQLite storage

**Files:**
- Create: `crates/storage-engine/Cargo.toml`, `src/lib.rs`, `src/error.rs`, `src/pool.rs`, `src/global.rs`, `src/project.rs`
- Create: `migrations/global/0001_init.sql`, `migrations/project/0001_init.sql`
- Test: `crates/storage-engine/tests/global_store.rs`, `tests/project_store.rs`

**Interfaces:**
- Consumes: `ProjectId`, `ProjectSummary`, private filesystem helpers.
- Produces:
  - `GlobalStore::{open, upsert, find, list_recent, touch, rename, close}`.
  - `ProjectStore::{create, open, metadata, rename, close}`.
  - `ProjectMetadata { id, name, description, created_at, updated_at }`.
  - `StorageError` with `Database`, `Migration`, `Io`, `Corrupt`, `AlreadyExists`, `NonUtf8Path`.

- [x] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn registry_roundtrip_and_ordering() {
    let dir = tempfile::tempdir().unwrap();
    let store = GlobalStore::open(&dir.path().join("app.db")).await.unwrap();
    let a = summary("alpha");
    let mut b = summary("beta");
    store.upsert(&a).await.unwrap();
    store.upsert(&b).await.unwrap();
    b.last_opened_at = Some(chrono::Utc::now());
    store.touch(b.id, b.last_opened_at.unwrap()).await.unwrap();
    let rows = store.list_recent(10).await.unwrap();
    assert_eq!(rows[0].id, b.id);
}

#[tokio::test]
async fn corrupt_file_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    std::fs::write(&path, b"not sqlite").unwrap();
    assert!(GlobalStore::open(&path).await.is_err());
}
```

Also: project create/open/rename reopens with persisted metadata; duplicate create is `AlreadyExists`; Unix file mode 0600.

- [x] **Step 2: Run to fail**

Run: `cargo test -p rustsec-storage`

- [x] **Step 3: Implement pools and migrations**

`SqliteConnectOptions`: `create_if_missing`, WAL, `foreign_keys(true)`, 5 s busy timeout; max 4 connections. Run `sqlx::migrate!` for the matching directory. Map rows manually with `SqliteRow`; RFC 3339 timestamps. Global upsert preserves `last_opened_at` and `archived` on conflict. `list_recent` orders by `COALESCE(last_opened_at, created_at) DESC`.

- [x] **Step 4: Verify pass**

Run: `cargo test -p rustsec-storage`

---

### Task 6: Core project lifecycle

**Files:**
- Create: `crates/core/Cargo.toml`, `src/lib.rs`, `src/error.rs`, `src/core.rs`
- Test: `crates/core/tests/lifecycle.rs`

**Interfaces:**
- Consumes: config, storage, events, common.
- Produces:
  - `SuiteCore::initialize(AppPaths, AppConfig, EventBus) -> Result<Self, CoreError>`.
  - `create_project(NewProject) -> Result<ProjectSummary>`.
  - `list_projects() -> Result<Vec<ProjectSummary>>`.
  - `open_project(ProjectId) -> Result<ProjectSummary>`.
  - `rename_project(ProjectId, &str) -> Result<ProjectSummary>`.
  - `close_project(ProjectId)`, `save_config(AppConfig)`, `config() -> AppConfig`.
  - `constant PROJECT_DB_FILE: &str = "project.db"`.

- [x] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn full_lifecycle_persists_and_emits() {
    let env = TestEnv::new();
    let core = env.core().await;
    let mut events = env.events.subscribe();
    let created = core.create_project(NewProject { name: "Demo".into(), description: "x".into() }).await.unwrap();
    assert!(created.path.starts_with(env.paths.projects_dir()));
    let opened = core.open_project(created.id).await.unwrap();
    assert!(opened.last_opened_at.is_some());
    let renamed = core.rename_project(created.id, "Renamed").await.unwrap();
    assert_eq!(renamed.name, "Renamed");
    assert_eq!(core.list_projects().await.unwrap().len(), 1);
    let texts = drain(&mut events);
    assert!(texts.iter().any(|e| matches!(e, AppEvent::ProjectCreated { .. })));
    assert!(texts.iter().any(|e| matches!(e, AppEvent::ProjectOpened { .. })));
    assert!(texts.iter().any(|e| matches!(e, AppEvent::ProjectRenamed { .. })));
}
```

Also: `..` and `../../etc` names stay under the projects root; empty name is rejected; missing open is `ProjectNotFound`; registry id and DB id mismatch is an error.

- [x] **Step 2: Run to fail**

Run: `cargo test -p rustsec-core`

- [x] **Step 3: Implement lifecycle**

Path: `projects_dir/<slug>-<uuid8>/project.db`, created with `create_dir` (not `create_dir_all`) so collisions fail. On DB failure, remove the new directory and return the error. Registry is a cache; on open, project DB metadata wins and must match the id. Emit events only after durable writes. Config updates validate, write, then swap the in-memory value.

- [x] **Step 4: Verify pass**

Run: `cargo test -p rustsec-core`

---

### Task 7: Non-blocking worker bridge

**Files:**
- Create: `crates/core/src/ops.rs`
- Test: `crates/core/tests/ops.rs`

**Interfaces:**
- Consumes: `SuiteCore`, `EventBus`, `AppConfig`, `AppPaths`.
- Produces:
  - `CoreOps::start(AppPaths, AppConfig, EventBus) -> Result<CoreOps, CoreError>`.
  - `submit(OpRequest) -> Result<(), SubmitError>` where `SubmitError::{Busy, Closed}`.
  - `drain() -> Vec<OpOutcome>`.
  - `OpRequest::{ListProjects, CreateProject, OpenProject, RenameProject, SaveConfig}`.
  - `OpOutcome::{Ready{projects}, Projects{projects}, Created{project}, Opened{project}, Renamed{project}, ConfigSaved{config}, Failed{message}, Fatal{message}}`.

- [x] **Step 1: Write failing tests**

```rust
#[test]
fn worker_initializes_and_creates() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths, env.config, env.events.clone()).unwrap();
    assert!(matches!(wait_for(&ops, |o| matches!(o, OpOutcome::Ready { .. })), true));
    ops.submit(OpRequest::CreateProject { name: "Demo".into(), description: String::new() }).unwrap();
    let outcome = wait_for(&ops, |o| matches!(o, OpOutcome::Created { .. }));
    assert!(matches!(outcome, OpOutcome::Created { .. }));
    assert!(wait_for(&ops, |o| matches!(o, OpOutcome::Projects { projects } if projects.len() == 1)));
}

#[test]
fn fatal_init_is_reported() {
    // pass a data dir that is actually a regular file
    let outcome = wait_for(&ops, |o| matches!(o, OpOutcome::Fatal { .. }));
    assert!(matches!(outcome, OpOutcome::Fatal { .. }));
}
```

- [x] **Step 2: Run to fail**

Run: `cargo test -p rustsec-core --test ops`

- [x] **Step 3: Implement the worker**

Dedicated named thread; current-thread tokio runtime; bounded `SyncSender<OpRequest>` capacity 16; outcomes over `std::sync::mpsc`; each request handled sequentially; errors logged and returned as `Failed` strings; init failure is `Fatal`. Drop closes the sender and joins the thread.

- [x] **Step 4: Verify pass**

Run: `cargo test -p rustsec-core --test ops`

---

### Task 8: Desktop UI and binary

**Files:**
- Create: `crates/app-ui/Cargo.toml`, `src/lib.rs`, `src/app.rs`, `src/theme.rs`, `src/screens/{mod,projects,project,settings}.rs`, `src/widgets.rs`
- Create: `crates/app/Cargo.toml`, `src/main.rs`, `src/logging.rs`

**Interfaces:**
- Consumes: `CoreOps`, `OpRequest`, `OpOutcome`, `AppConfig`, `AppEvent`.
- Produces: `rustsec_ui::SuiteApp::new(config, config_path, data_dir, ops, events) -> SuiteApp`; `rustsec-suite` binary with `--headless-check`.

- [x] **Step 1: Build the UI skeleton and smoke-check the binary**

Run: `cargo run -p rustsec-app -- --headless-check`
Expected: prints configuration/storage OK and exits 0.

- [x] **Step 2: Implement screens with real actions only**

- Launcher: loading, empty, error, and project rows with Open.
- New project dialog: validates non-empty name in UI and core; disables Create while submitting.
- Project overview: id, created, last opened, DB path, activity list, Rename, Close.
- Settings: dark/light theme applied live, log level persisted (takes effect on restart), Save/Reset, read-only paths, privacy note.
- Status bar: success/error messages; worker outcomes drive transitions; while busy request repaint every 100 ms.
- Keyboard: Enter submits create/rename dialogs; Escape cancels.

- [x] **Step 3: Launch the real window**

Run: `timeout 8 cargo run -p rustsec-app`
Expected: window opens with no panic; timeout exits 124. Verify no `ERROR` lines in the log.

- [x] **Step 4: Verify the built-in checks**

Run: `cargo run -p rustsec-app -- --headless-check`
Expected: exit 0.

---

### Task 9: Documentation, CI, and phase verification

**Files:**
- Create: `README.md`, `docs/development/dependencies.md`, `docs/architecture/overview.md`, `CHANGELOG.md`
- Modify: `docs/superpowers/plans/2026-12-13-phase-1-foundation.md` (check boxes as tasks complete)

- [x] **Step 1: Document only implemented behavior**

README lists Phase 1 features and explicitly lists proxy/TLS/scanner as not implemented. Architecture doc records risks, HTTP model, proxy lifecycle, TLS workflow, DB schema, and testing strategy. Dependency doc records why each dependency is used and the upgrade policy.

- [x] **Step 2: Run the full gate**

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p rustsec-app -- --headless-check
```

Expected: all pass; headless check prints `ok`.

- [x] **Step 3: Commit**

```bash
git add -A
git commit -m "feat: phase 1 foundation"
```

- [x] **Step 4: Stop for review**

Report files, architecture, dependencies, tests, results, limitations, and the next phase. Do not start Phase 2.

---

## Self-Review

- **Spec coverage:** Phase 1 requirements (workspace, bootstrap, GUI, logging, config, SQLite, events, project management) each map to a task. Proxy/TLS/scanner/reporting are intentionally out of Phase 1 and documented as such.
- **Step scan:** every step names a command or a concrete API; no TBDs.
- **Type consistency:** `ProjectSummary` comes only from `common`; `ProjectMetadata` is storage-internal; UI never imports storage types.
- **Review focus:** paths (Task 2/6), partial projects (Task 5/6), bind fail-closed (Task 4), corrupt DB (Task 5), worker visibility (Task 7).
- **Proportion:** plan describes interfaces and test assertions, not full bodies.
