# Phase 7 Reporting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Notes on exchanges/findings and one-click HTML report export from project data.

**Architecture:** `notes` table (migration 0006) with exactly-one-parent CHECK; core renders reports as escaped HTML strings and writes them atomically under `<project>/reports/`; UI notes sections in detail screens and export controls on the Findings screen.

**Tech Stack:** Rust 2024, existing stack; no new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-14-phase-7-reporting-design.md`

## Global Constraints

- Reports contain evidence snippets only (≤512 chars stored), never bodies/full headers; everything interpolated is HTML-escaped.
- No "secure" verdict language in generated output.
- Notes bodies capped at 10,000 chars (core validation); no `unsafe`.

## Review Focus

- Finding evidence containing `<script>`/quotes → escaped in report HTML, never raw markup.
- False positives excluded by default; included (marked) only with the flag.
- Note attached to exactly one parent; clearing history cascades exchange notes but leaves finding notes.
- Report path lands inside the project directory `reports/` with private permissions.

---

### Task 1: Note types, migration `0006`, storage notes APIs

**Files:**
- Modify: `crates/common/src/ids.rs` (`NoteId`), `crates/common/src/capture.rs` (`Note`, `NoteParent`), `crates/common/src/lib.rs`
- Create: `crates/storage-engine/migrations/project/0006_notes.sql`, `crates/storage-engine/src/notes.rs`
- Test: `crates/storage-engine/tests/notes_store.rs`

**Interfaces:**
- Produces: `ProjectStore::{insert_note(&Note), list_notes(parent: NoteParent) -> Vec<Note> (newest first), delete_note(id) -> Result<bool>}`.

- [ ] **Step 1: Write failing tests** — insert/list per parent isolation, cascade on clear_history for exchange notes (finding notes survive), delete semantics.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** types + migration + APIs (parent mapping to the one non-null FK column).
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** — `feat: persist notes on exchanges and findings`.

### Task 2: Core notes ops + report generation

**Files:**
- Create: `crates/core/src/report.rs` (pure `render_report(...)` + `escape_html`)
- Modify: `crates/core/src/core.rs` (notes methods, `generate_report`), `crates/core/src/lib.rs` (mod report private), `crates/core/src/ops.rs`
- Test: `crates/core/tests/reporting_ops.rs`

**Interfaces:**
- Produces: `OpRequest::{ListNotes{parent}, AddNote{parent, body}, DeleteNote{note_id}, GenerateReport{include_false_positives}}` (all with `project_id`), outcomes `{Notes{rows}, NoteAdded{note}, NoteDeleted{note_id}, ReportGenerated{path, findings_included}}`.
- `generate_report`: loads active summary (name/path), scope rules, findings (all), recent runs (add `list_scan_runs(limit)` storage read), renders, writes `<project_dir>/reports/report-<ts>.html` via `ensure_private_dir` + `write_private_file_atomic`.

- [ ] **Step 1: Write failing tests** — render escapes markup in evidence; false positives excluded by default/included with flag; op writes file under project, reads back content sections; notes CRUD through ops; empty note body refused.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** render (sections per spec §3.4) + ops. Needs storage `list_scan_runs` read API (add in Task 1 file or here in scanner_store).
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** — `feat: add notes and HTML report export`.

### Task 3: UI notes sections + export controls

**Files:**
- Create: `crates/app-ui/src/screens/notes.rs` (shared `notes_section(ui, state...)` helper used by exchange + finding detail)
- Modify: `crates/app-ui/src/app.rs` (notes state per parent kind, outcomes, load-on-open tracking), `crates/app-ui/src/screens/exchange.rs`, `crates/app-ui/src/screens/findings.rs` (export button + FP checkbox)

**Interfaces:**
- App state: `exchange_notes: Vec<Note>`, `finding_notes: Vec<Note>`, `notes_loaded_for: Option<NoteParent>`, `note_draft: String`, `include_false_positives: bool`.
- Detail screens submit `ListNotes` when the shown parent differs from `notes_loaded_for` (checked during render).

- [ ] **Step 1: Write failing state test** — `Notes` outcome fills list; `NoteAdded` appends; `NoteDeleted` removes.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** shared notes section widget + both detail usages + export controls.
- [ ] **Step 4: Run tests + clippy** — PASS.
- [ ] **Step 5: Commit** — `feat: add notes UI and report export controls`.

### Task 4: Docs, live acceptance, gate

- [ ] **Step 1: Live acceptance** — example binary driving core ops (seed finding+note, generate report, print path/findings count); delete harness.
- [ ] **Step 2: Docs** — Phase 7 status, report/notes usage + leakage posture, changelog 0.7.0.
- [ ] **Step 3: Full gate** — fmt/clippy/workspace/headless.
- [ ] **Step 4: Commit** — `docs: record phase 7 reporting`.
