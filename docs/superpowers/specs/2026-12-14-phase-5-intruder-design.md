# Phase 5 — Intruder Design

Status: draft (autonomous run, user pre-authorized) · Date: 2026-12-14 · Builds on Phase 4 (merged `716866f`)

## 1. Goal

Fuzz one request template with a list of payloads: substitute a marker in the
template with each payload, send it through the Phase 4 direct engine
(scope-checked per send), and record every attempt as a `source = intruder`
exchange plus a run/result index the UI can browse.

Success: operator loads a template (from Repeater state or an exchange),
marks a payload position with `{{payload}}`, pastes a payload list, starts the
attack, watches progress, and browses per-payload status/length/duration with
click-through to the captured exchange.

## 2. Non-goals

- Attack types beyond Sniper (single position, each payload once):
  pitchfork, cluster bomb, battering ram are later phases if ever.
- Payload generators beyond a literal list (no number ranges, no wordlist
  files, no extensions/rulesets), response-matching/grep rules, auto-redirect.
- Running two attacks at once (one active run per project; a second start is
  refused while one runs).
- Rate limiting beyond the fixed concurrency bound; scheduling/retry.

## 3. Decisions

1. **Engine in `rustsec-proxy`** (`intruder` module) running on its **own
   thread + current-thread runtime**, mirroring `ProxyHandle`: core holds an
   `IntruderHandle`, the engine owns a `ProjectStore` pool for the active
   project, and results stream back as events. The core worker never blocks
   on an attack.
2. **Marker is the literal `{{payload}}`**, substituted in scheme-host/path
   fields, header names/values, and body bytes (byte-level replace in body).
   A template with no marker is a validation error at start. Substitution in
   the host is allowed but each send still passes full scope validation in
   `send_direct`.
3. **Sniper only**: one marker position set (all occurrences replaced), each
   payload tried once, in list order. Payloads come from a multiline text
   input split on lines (empty lines skipped), capped at 5000 (`MAX_PAYLOADS`
   in the proxy crate; core enforces the same cap before starting).
4. **Concurrency:** up to 10 sends in flight (`JoinSet` + semaphore);
   completion order may differ from list order — results are keyed by the
   exchange and stored with their payload, so browsing is exact.
5. **Storage (migration `0004_intruder.sql`):**
   - `intruder_runs(id, started_at, finished_at, status, total, completed, template_scheme, template_host, template_port, payload_count)` with `status IN ('running','complete','cancelled','failed')`.
   - `intruder_results(run_id FK CASCADE, exchange_id FK http_exchanges CASCADE, payload, status_code, response_length, duration_ms, error)` — `response_length` = response body observed length (0 when none).
   - Every attempted send still creates its full `http_exchanges` row via
     `send_direct` (`source = intruder`); validation-failed payloads
     (e.g. payload breaks the method token) record **no** exchange and a
     result row with `exchange_id NULL` + error.
6. **Policy/settings snapshot at start** (like proxy start): scope rules +
   private flag + timeouts + capture limit are loaded once by core and passed
   to the engine. Scope edits during a run apply to the *next* run.
7. **Cancellation:** core `CancelIntruder` signals the engine's watch channel;
   in-flight tasks abort, the run row is finalized as `cancelled`, and
   `IntruderFinished` is emitted. `IntruderHandle::drop` (project switch/close,
   window close) follows the same path. No new traffic is started after cancel.
8. **Events (no bodies):** `IntruderProgress { project_id, run_id, completed, total }`
   after each result, `IntruderFinished { project_id, run_id, error }` once.
   UI polls `IntruderStatus` while the Intruder screen is open; events are
   advisory.
9. **UI:** Intruder screen with template fields shared with Repeater
   (load-from-Repeater button copies current Repeater fields; load-from-
   exchange arrives via the Repeater state), payload list textarea, marker
   hint, Start/Stop buttons, progress bar + counts, results table
   (payload, status, length, duration, error) with status-code filter text
   input and row click → exchange detail. Project screen gains an
   "Intruder" navigation button.
10. **New IDs/types:** `IntruderRunId(Uuid)` in common (same pattern as
    `RequestId`); `TrafficSource::Intruder`; storage source mapping extended.

## 4. Architecture

```text
egui Intruder screen
  | StartIntruder { project_id, template, payloads }      ^ events
  v                                                        |
core worker: SuiteCore.intruder: Mutex<Option<IntruderHandle>>
  |  loads policy/settings snapshot, spawns engine thread
  v
proxy-engine intruder thread (current-thread runtime)
  |-- run row insert -> [substitute -> send_direct -> insert exchange
  |                      -> insert result -> progress event] x payloads (<=10 inflight)
  |-- finalize run row -> IntruderFinished
```

## 5. Interfaces

Common: `TrafficSource::Intruder`, `IntruderRunId`,
`IntruderResultSummary { exchange_id: Option<RequestId>, payload: String, status: Option<u16>, response_length: u64, duration_ms: u64, error: Option<String> }`.

Proxy engine:

```rust
pub const MAX_PAYLOADS: usize = 5000;
pub const MARKER: &str = "{{payload}}";

pub struct Intruder/templateSpec {
    pub template: DirectRequest,
    pub payloads: Vec<String>,
    pub policy: ScopePolicy,
    pub settings: DirectSettings,
}

pub struct IntruderHandle { /* thread, cancel watch sender, shared status */ }
impl IntruderHandle {
    pub fn start(spec, project_id, project_db: PathBuf, events: &EventBus) -> Result<(Self, IntruderRunId), ProxyError>;
    pub fn status(&self) -> IntruderRunStatus;
    pub fn cancel(&self);
    // Drop stops and joins (bounded: tasks abort on cancel).
}
pub struct IntruderRunStatus { pub run_id: IntruderRunId, pub completed: u32, pub total: u32, pub running: bool }
```

Core ops:

```rust
OpRequest::StartIntruder { project_id, template: DirectRequest, payloads: Vec<String> }
OpRequest::IntruderStatus
OpRequest::CancelIntruder
OpRequest::ListIntruderResults { project_id, run_id }
OpOutcome::IntruderStarted { project_id, run_id, total: u32 }
OpOutcome::IntruderStatus { status: Option<IntruderRunStatus> }   // None when no run has been started this session
OpOutcome::IntruderResults { project_id, run_id, rows: Vec<IntruderResultSummary> }
```

Validation (core, before spawn): active project matches; no run active;
payloads nonempty and ≤ MAX_PAYLOADS; marker present in template
(host/path/method/headers/body text). Failures are `Failed` outcomes with
clear messages.

Storage (`ProjectStore`): `insert_intruder_run(...)`, `finish_intruder_run(id, status, completed)`,
`insert_intruder_result(...)`, `list_intruder_results(run_id) -> Vec<IntruderResultSummary>`
(ordered by insertion rowid).

## 6. Testing strategy

- **Storage:** run/result insert, list ordering, cascade on clear_history
  (results reference exchanges; clearing history deletes exchanges → results cascade via FK on exchange_id... note: `exchange_id` nullable FK with CASCADE only applies when set; run rows remain — assert run row survives, its results with exchanges cascade away only with exchange rows. Design test accordingly: clear_history removes exchanges and their linked results.)
- **Engine integration (raw origin):** template with marker in path, 3 payloads
  → 3 exchanges (source intruder), results ordered by completion with correct
  payloads/status/error-null; progress reaches 3/3; invalid payload (breaks
  path validation) → result row with NULL exchange + error, run completes.
- **Core ops:** start → status running eventually finished (poll with timeout)
  → results via op; start while running refused; cancel mid-run (slow origin)
  → run row `cancelled`, status stops progressing; template without marker
  refused.
- **UI state:** IntruderProgress/Finished events update progress fields;
  results outcome fills table state; load-from-repeater copies template fields.
- **Manual acceptance:** harness binary runs engine against local Python
  origin with 3 payloads, prints statuses; DB rows inspected.

## 7. Risks

- **Load on target:** 10 concurrent sends with user timeouts can stress a
  fragile origin; documented, user-controlled payload count is the throttle.
- **DB write contention:** engine pool + core pool on one WAL file (same
  pattern as proxy writer).
- **Marker collisions:** a literal `{{payload}}` legitimately in a captured
  body is substituted too — documented; choose templates accordingly.

## 8. Task outline

1. Common + storage: `IntruderRunId`, `TrafficSource::Intruder`, migration `0004`, run/result APIs (+tests).
2. Proxy engine `intruder.rs`: handle, thread, substitution, bounded sends, events (+integration tests).
3. Core ops: start/status/cancel/list + handle slot lifecycle (+ops tests).
4. UI: Intruder screen, progress/results, navigation (+state tests).
5. Docs + live acceptance + full gate.
