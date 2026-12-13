# Phase 6 Scanner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Derive a site map from history, run passive header/cookie analysis and three bounded active probes, and store triageable findings.

**Architecture:** Pure check functions in `rustsec-proxy::scanner`; passive scans run synchronously in core over detail-loaded exchanges; active scans run on a dedicated engine thread (Intruder pattern) sending via `send_direct` with `source = scanner`. Findings/runs persist via migration `0005`.

**Tech Stack:** Rust 2024, existing stack; no new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-14-phase-6-scanner-design.md`

## Global Constraints

- Active probes only from latest GET templates, capped at 50 targets; every send scope-checked + recorded (`source = scanner`).
- Passive analysis sends nothing. Evidence capped at 512 chars; dedupe on (check, scheme, host, port, path) among open/acknowledged findings.
- No `unsafe`; gate per task: fmt, clippy `-D warnings`, targeted tests.

## Review Focus

- Origin already sends CSP/HSTS correctly → no findings for those checks (no false positives on compliant responses in tests).
- Active probe against an origin that reflects everything → findings created with exchange links; against a non-reflecting origin → zero active findings.
- Re-running a passive scan → zero *new* findings (dedupe), run row still recorded.
- Active scan cancelled mid-run → run row `cancelled`, findings created so far retained.
- Exchange without response (blocked CONNECT etc.) → skipped by passive analysis, never panics.

---

### Task 1: Common types, migration `0005`, storage findings/runs

**Files:**
- Modify: `crates/common/src/ids.rs` (`FindingId`, `ScanRunId`), `crates/common/src/capture.rs` (`Severity`, `FindingStatus`, `Finding`, `SiteMapNode`, `ScanMode`, `ScanRun`, `TrafficSource::Scanner`), `crates/common/src/lib.rs`
- Create: `crates/storage-engine/migrations/project/0005_scanner.sql`
- Create: `crates/storage-engine/src/scanner_store.rs` (+ `mod` in lib.rs)
- Test: `crates/storage-engine/tests/scanner_store.rs`

**Interfaces:**
- Produces: types above; `ProjectStore::{insert_scan_run(&ScanRun), finish_scan_run(id, status: &str, targets_checked: u32, findings_created: u32, error: Option<&str>), insert_finding(&Finding) -> Result<bool> (false when deduped), list_findings(Option<Severity>, Option<FindingStatus>) -> Vec<Finding>, set_finding_status(id, FindingStatus) -> Result<Option<Finding>>}`.
- Dedupe inside `insert_finding` (SELECT existing open/acknowledged with same check/scheme/host/port/path). Evidence truncated to 512 chars in the storage layer.

- [ ] **Step 1: Write failing tests** — insert/list/filter findings, dedupe second insert returns false, status update persists, severity text round-trips.
- [ ] **Step 2: Run** — `cargo test -p rustsec-storage --test scanner_store` → FAIL.
- [ ] **Step 3: Implement** migration + APIs.
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** — `feat: persist scan runs and findings`.

### Task 2: Passive analysis functions

**Files:**
- Create: `crates/proxy-engine/src/scanner.rs` (pure `analyze_exchange(&CapturedExchange) -> Vec<Finding>`)
- Modify: `crates/proxy-engine/src/lib.rs`
- Test: inline `#[cfg(test)]` in `scanner.rs`

**Interfaces:**
- Consumes: `CapturedExchange` (response may be None → empty vec).
- Produces: `pub fn analyze_exchange(exchange: &CapturedExchange) -> Vec<Finding>` implementing the 8 passive checks from the spec §3.2, each `Finding` with fresh id, `status = Open`, `created_at = exchange.started_at` (deterministic), `exchange_id = Some(exchange.id)`, evidence naming the observed header/absence (≤512 chars).

- [ ] **Step 1: Write failing tests** — compliant response → no findings; missing headers → the four missing-header checks; https without HSTS → medium, http without HSTS → none; cookie without flags → one finding naming missing flags; ACAO `*` → cors-wildcard; Server header → info; response None → empty.
- [ ] **Step 2: Run** — `cargo test -p rustsec-proxy scanner` → FAIL.
- [ ] **Step 3: Implement** header lookup helpers (case-insensitive, first value), cookie flag parsing (split `;`, case-insensitive attribute names).
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** — `feat: add passive response analysis checks`.

### Task 3: Core site-map + passive scan + findings ops

**Files:**
- Modify: `crates/core/src/core.rs` (`site_map`, `start_passive_scan`, `list_findings`, `set_finding_status`), `crates/core/src/ops.rs` (variants/arms)
- Test: `crates/core/tests/scanner_ops.rs`

**Interfaces:**
- Produces: `OpRequest::{SiteMap, StartScan{mode}, ScanStatus, CancelScan, ListFindings{severity, status}, SetFindingStatus{finding_id, status}}` and outcomes `{SiteMapNodes{rows}, ScanComplete{run_id, findings_created, targets_checked}, ScanStarted{run_id}, ScanStatus{status: Option<ScanRunStatus>}, ScanCancelled{status} (reuse ScanStatus outcome for cancel), Findings{rows}, FindingUpdated{finding}}`. `ScanRunStatus` lives in proxy crate (Task 4 engine) — for Task 3 define it in common (`{ run_id, checked, total, running }`) so both passive outcome and engine share it.
- Site map derive: `list_exchanges(default filter, 5000, 0)` → group by (scheme,host,port,target-path-without-query) in core; node path = target with query stripped at `?`; count, last_seen (max started_at), last_status (newest exchange's status).
- Passive scan: summaries newest-first → unique (scheme,host,port,path) latest exchange ids (cap 1000) → `exchange(id)` detail each (skip failures silently? no — count as checked only when analyzed; load errors skip with targets_checked unchanged) → `analyze_exchange` → dedupe-insert, count created. Run row inserted first (`running`), finished at end (`complete`). No response exchanges skipped by analyzer.

- [ ] **Step 1: Write failing tests** — seed store with 2 exchanges (one weak headers, one compliant, same/different paths): site map groups counts; passive scan creates expected findings once, second scan creates 0; findings list filters by severity; ack updates status; no-open-project failures.
- [ ] **Step 2: Run** — FAIL (variants/methods missing).
- [ ] **Step 3: Implement** core methods + ops (active `StartScan` returns `ScanStarted` placeholder handled in Task 4 — for Task 3, active mode returns `Failed("active scan starts in the engine task")`? No: implement active start in Task 4; Task 3's `StartScan{Active}` arm delegates to a `start_active_scan` stub returning Err(InvalidRequest("active scan not available yet")) replaced in Task 4. Prefer: Task 3 implements passive fully; active arm added in Task 4.)
- [ ] **Step 4: Run tests** — `cargo test -p rustsec-core` PASS.
- [ ] **Step 5: Commit** — `feat: add site map and passive scan operations`.

### Task 4: Active scan engine thread

**Files:**
- Create: `crates/proxy-engine/src/scanner_engine.rs` (or extend `scanner.rs`)
- Modify: `crates/proxy-engine/src/lib.rs`, `crates/core/src/core.rs` (`scan` handle slot like intruder; stop on open/close), `crates/core/src/ops.rs` (active start/cancel/status arms)
- Test: `crates/proxy-engine/tests/scanner_active.rs`

**Interfaces:**
- Produces: `ScannerHandle::{start(spec, project_id, db, policy, settings, events) -> (Self, ScanRunId), status(), cancel()}` with `ScannerSpec { templates: Vec<DirectRequest>, token: String, settings }` (templates = latest GET per unique path, built by core; token derived from run id in core and passed in). Events `ScanProgress { project_id, run_id, checked, total }`, `ScanFinished { project_id, run_id, error }` in event-system.
- Engine: sequential per template: reflected-probe send, cors send, trace send (skip trace when template method != GET? templates are GET-only by construction; trace check substitutes method), each via `send_direct` with source stamped `Scanner`; findings inserted via store (dedupe in storage layer); progress event after each template; cancel between templates via watch; finalize run row.

- [ ] **Step 1: Write failing tests** — reflecting origin (query echo + ACAO echo + TRACE echo server variant via raw canned responses keyed by request content) → 3 finding types created; non-reflecting origin → none; cancel → finished event + run cancelled (poll DB via raw query or findings count stays bounded).
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** engine + core wiring (StartScan Active → handle start, ScanStatus from handle, CancelScan).
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** — `feat: add active scan engine`.

### Task 5: UI Target + Findings screens

**Files:**
- Create: `crates/app-ui/src/screens/target.rs`, `crates/app-ui/src/screens/findings.rs`
- Modify: `crates/app-ui/src/app.rs` (Screen::Target/Findings, states, arms, polls), `screens/mod.rs`, `screens/project.rs` (Target button)

**Interfaces:**
- Target screen: on open submit `SiteMap`; host sections (collapsing) with path rows (count/last status/last seen); buttons: "Run passive scan", "Run active scan", "Stop" (when active), link to Findings. Progress text from status events/poll.
- Findings screen: severity + status filter selects → `ListFindings` on change/open; table rows click → inline detail (evidence, meta, status buttons submitting `SetFindingStatus`, "View exchange" when linked).
- State: `TargetState { nodes: Vec<SiteMapNode>, scan_running: bool, scan_checked: u32, scan_total: u32, run_id: Option<ScanRunId> }`, `FindingsState { rows: Vec<Finding>, severity_filter: Option<Severity>, status_filter: Option<FindingStatus>, selected: Option<FindingId> }`.

- [ ] **Step 1: Write failing state test** — SiteMapNodes outcome fills target state grouped count; Findings outcome + SetFindingStatus outcome updates row status.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** screens + navigation + polling.
- [ ] **Step 4: Run tests + clippy** — PASS.
- [ ] **Step 5: Commit** — `feat: add target map and findings screens`.

### Task 6: Docs, live acceptance, gate

- [ ] **Step 1: Live acceptance** — harness: seed DB with crafted exchanges (weak + compliant), run core passive analysis via scanner::analyze + storage inserts through a small example (or reuse ops in a test already covering); print findings. Active: local origin reflecting query → reflected-probe finding via engine example. Delete harness.
- [ ] **Step 2: Docs** — Phase 6 status, check list with severities, active-probe safety notes, changelog 0.6.0.
- [ ] **Step 3: Full gate** — fmt/clippy/workspace/headless.
- [ ] **Step 4: Commit** — `docs: record phase 6 scanner`.
