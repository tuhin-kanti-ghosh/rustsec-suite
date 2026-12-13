# Phase 5 Intruder Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fuzz one request template with a payload list (single `{{payload}}` marker, Sniper), recording every attempt as an `intruder` exchange with browsable run results.

**Architecture:** Engine thread in `rustsec-proxy` (mirrors `ProxyHandle`) owns a project store pool, runs up to 10 `send_direct` calls concurrently, inserts exchanges/results, and streams `IntruderProgress`/`IntruderFinished` events. Core holds the handle and exposes start/status/cancel/list ops.

**Tech Stack:** Rust 2024, existing Tokio stack; no new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-14-phase-5-intruder-design.md`

## Global Constraints

- Scope/validation identical per send via `send_direct`; engine adds no bypass.
- One active run at a time; `MAX_PAYLOADS = 5000`; marker literal `{{payload}}`.
- No `unsafe`; UI networking none; storage writes only through store APIs.
- Gate per task: fmt, clippy `-D warnings`, targeted tests.

## Review Focus

- Template without marker or empty/oversized payload list → refused at start, no run row, no traffic.
- Cancel/stop/project-switch mid-run → in-flight aborts, run row finalized `cancelled`, no orphan `running` rows after restart paths (drop).
- A payload invalidating the request (bad host chars) → result row with error and NULL exchange; run continues with remaining payloads.
- Scope-tightened mid-run does NOT affect the snapshot policy (documented); blocked payloads still record `OutOfScope` rows via send_direct.

---

### Task 1: Common types, migration `0004`, storage run/result APIs

**Files:**
- Modify: `crates/common/src/ids.rs` (`IntruderRunId`), `crates/common/src/capture.rs` (`TrafficSource::Intruder`, `IntruderResultSummary`), `crates/common/src/lib.rs`
- Create: `crates/storage-engine/migrations/project/0004_intruder.sql`
- Modify: `crates/storage-engine/src/history.rs` (source mapping + intruder APIs) or new `intruder.rs` storage module
- Test: `crates/storage-engine/tests/intruder_store.rs` (new)

**Interfaces:**
- Produces: `IntruderRunId` (generate/Display/FromStr like `RequestId`); `intruder_runs` + `intruder_results` tables; `ProjectStore::{insert_intruder_run(run), finish_intruder_run(id, status, completed), insert_intruder_result(run_id, result), list_intruder_results(run_id)}` with `IntruderRun { id, started_at, total, template_scheme, template_host, template_port }` and status text mapping (`running|complete|cancelled|failed`).

- [ ] **Step 1: Write failing tests** — run+results round-trip ordered by insertion; clear_history cascades linked results (exchange FK) while run row remains.
- [ ] **Step 2: Run** — `cargo test -p rustsec-storage --test intruder_store` → FAIL.
- [ ] **Step 3: Implement** migration + APIs + source mapping (`intruder`).
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** — `feat: persist intruder runs and results`.

### Task 2: Proxy-engine intruder engine

**Files:**
- Create: `crates/proxy-engine/src/intruder.rs`
- Modify: `crates/proxy-engine/src/lib.rs`, `crates/proxy-engine/src/client.rs` (source stamp already via caller-set field: `send_direct` stamps Repeater — generalize: add `source: TrafficSource` to `DirectSettings`? No: stamp after return in engine (exchange.source = Intruder) before insert; keep client unchanged)
- Test: `crates/proxy-engine/tests/intruder.rs` (new)

**Interfaces:**
- Produces: `MARKER`, `MAX_PAYLOADS`, `IntruderSpec { template, payloads, policy, settings }`, `IntruderHandle::{start(spec, project_id, db_path, events) -> Result<(Self, IntruderRunId), ProxyError>, status(), cancel()}`, `IntruderRunStatus { run_id, completed, total, running }`. Drop cancels + joins.
- Engine: substitute MARKER in scheme/host/method/path/headers/body-bytes per payload; `send_direct` per payload under semaphore(10) in JoinSet; on `Ok(exchange)` stamp source, insert exchange + result; on `Err(validation)` insert result-only row (exchange_id NULL, error). Progress event after each result; cancel via watch: abort JoinSet, finalize `cancelled`; normal end finalize `complete`; engine-internal failure finalize `failed` + `IntruderFinished{error}`.

- [ ] **Step 1: Write failing tests** — marker path template ×3 payloads against recording origin: 3 results/exchanges, progress 3/3, ordering by payload insertion; invalid payload (path becomes `no-slash` after substitution from marker at path start... use marker in host making invalid host) → NULL-exchange result with error, run completes; cancel against slow origin → finished event + run row cancelled (poll DB).
- [ ] **Step 2: Run** — `cargo test -p rustsec-proxy --test intruder` → FAIL.
- [ ] **Step 3: Implement** engine thread mirroring `ProxyHandle` (ready channel not needed: spawn returns handle immediately; store open inside thread, failures emit `IntruderFinished{error}` + run row `failed` best-effort).
- [ ] **Step 4: Run tests** — PASS incl. existing proxy suites.
- [ ] **Step 5: Commit** — `feat: add intruder engine`.

### Task 3: Core intruder ops and handle lifecycle

**Files:**
- Modify: `crates/core/src/core.rs` (`intruder` slot alongside proxy; stop on open/close), `crates/core/src/ops.rs` (new variants/arms), `crates/event-system/src/lib.rs` (events)
- Test: `crates/core/tests/intruder_ops.rs` (new)

**Interfaces:**
- Produces ops per spec §5. Validation shared with engine: marker presence helper in proxy crate `pub fn template_has_marker(&DirectRequest) -> bool` (Task 2) reused by core.

- [ ] **Step 1: Write failing tests** — start against local origin (template marker in path, 3 payloads) → poll `IntruderStatus` until not running (deadline) → `ListIntruderResults` len 3; second start while running refused (use slow origin + long payload list, then cancel); no-marker template refused; start without open project refused.
- [ ] **Step 2: Run** — FAIL (variants missing).
- [ ] **Step 3: Implement** ops + handle slot; `stop_intruder()` called from `open_project` (before switching) and `close_project`; drop via field.
- [ ] **Step 4: Run tests** — `cargo test -p rustsec-core` PASS.
- [ ] **Step 5: Commit** — `feat: expose intruder operations`.

### Task 4: UI Intruder screen

**Files:**
- Create: `crates/app-ui/src/screens/intruder.rs`
- Modify: `crates/app-ui/src/app.rs` (Screen::Intruder, `IntruderState`, event/outcome arms, poll-while-open), `crates/app-ui/src/screens/mod.rs`, `crates/app-ui/src/screens/project.rs` (Intruder button), `crates/app-ui/src/screens/repeater.rs` ("Send to Intruder" copies repeater fields)
- Test: inline in `app.rs`

**Interfaces:**
- `IntruderState { template fields mirror RepeaterState minus result/body-binary handling (text body only), payloads_text: String, run_id: Option<IntruderRunId>, completed: u32, total: u32, running: bool, rows: Vec<IntruderResultSummary>, status_filter: String, error: Option<String> }`.
- Progress events update counts; `IntruderStatus` poll every ≥500ms while screen open + repaint; on finish, auto-submit `ListIntruderResults`.
- Results grid: payload (mono, truncated), status or —, response length, duration ms, error; filter by status text contains; row click → `GetExchange` when exchange_id Some.

- [ ] **Step 1: Write failing state test** — progress event updates counters; finished event flips running=false; results outcome fills rows; copy-from-repeater copies fields.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** screen + state + nav.
- [ ] **Step 4: Run tests + clippy** — PASS.
- [ ] **Step 5: Commit** — `feat: add intruder screen`.

### Task 5: Docs, live acceptance, gate

**Files:** README/SECURITY/CHANGELOG/overview/CONTRIBUTING; temporary example harness (deleted before commit).

- [ ] **Step 1: Live acceptance** — harness runs engine vs local Python origin (path marker, 3 payloads incl. one invalid), prints statuses; DB rows inspected.
- [ ] **Step 2: Docs** — Phase 5 status, Intruder usage + limits (sniper only, snapshot policy, concurrency), changelog 0.5.0.
- [ ] **Step 3: Full gate** — fmt/clippy/workspace tests/headless-check.
- [ ] **Step 4: Commit** — `docs: record phase 5 intruder`.
