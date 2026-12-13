# Phase 7 — Reporting and Notes Design

Status: draft (autonomous run, user pre-authorized) · Date: 2026-12-14 · Builds on Phase 6 (merged `b1297dd`)

## 1. Goal

Turn findings and scope into a shareable artifact, and let operators attach
notes to evidence and findings: `Notes` on exchanges/findings stored in the
project DB, and one-click HTML report export (findings + scope + scan history)
written into the project directory.

Success: from the Findings screen the operator exports a self-contained HTML
report (false positives excluded unless opted in) and can read/write short
notes on any exchange or finding inside the detail views.

## 2. Non-goals

- Report templates/custom templating, PDF generation, scheduled reports.
- Exporting raw traffic/bodies in reports (evidence snippets only).
- Sharing/syncing notes or reports anywhere (local files only).
- "Secure" verdict language anywhere in generated output.

## 3. Decisions

1. **Notes storage (migration `0006_notes.sql`):**
   `notes(id, exchange_id NULL FK CASCADE, finding_id NULL FK CASCADE, body, created_at, updated_at)`
   with `CHECK ((exchange_id IS NOT NULL) <> (finding_id IS NOT NULL))` (exactly one parent).
   Body capped at 10_000 chars at the core layer. Deleting an exchange
   (clear history) cascades its notes; findings are never deleted, only
   re-statused, so finding notes persist.
2. **Types:** `NoteId` (uuid newtype). `Note { id, exchange_id: Option<RequestId>, finding_id: Option<FindingId>, body: String, created_at, updated_at }` in common.
3. **Core ops:**
   - `ListNotes { project_id, parent: NoteParent }` where
     `NoteParent::Exchange(RequestId) | Finding(FindingId)` (common enum).
   - `AddNote { project_id, parent, body }` → `NoteAdded { note }`.
   - `DeleteNote { project_id, note_id }` → `NoteDeleted { note_id }`.
   - `GenerateReport { project_id, include_false_positives: bool }` →
     `ReportGenerated { path: PathBuf, findings_included: usize }`.
4. **Report rendering lives in core** (`report.rs`): pure `render_report(project_name, generated_at, scope_rules, findings, runs) -> String`.
   - All interpolated strings HTML-escaped (`&<>"'`).
   - Sections: header (project, generated-at UTC, disclaimer), scope rules
     table (pattern/kind), findings grouped by severity (High→Info) with
     check id, target, status, evidence; false positives excluded unless the
     flag is set (then shown in their own final section, clearly marked);
     recent scan runs table (last 20: mode/status/targets/findings/started).
   - Footer: "This report lists observations from the checks that were run.
     Absence of a finding is not proof that an issue is absent."
5. **Report file:** written with `write_private_file_atomic` to
   `<project_dir>/reports/report-<YYYYMMDD-HHMMSS>.html` UTC; the `reports`
   dir is created with `ensure_private_dir` on first use. Same-second
   collisions overwrite atomically (acceptable; name includes seconds).
6. **UI:**
   - Findings screen: "Export report" button + "Include false positives"
     checkbox; success status shows the written path.
   - Exchange detail + Finding detail: Notes section (list newest-first with
     timestamps, add textarea + button, delete per note). Loading notes is
     triggered when a detail screen opens (submit `ListNotes` on detail
     entry from Exchange/Finding screens via existing open paths — exchange
     screen submits on render when its exchange id changed; finding detail
     submits when selection changes). To keep this simple and race-free,
     the detail screens submit `ListNotes` when the shown exchange/finding
     id differs from the last notes request tracked in app state.
7. **No new events.** Notes/report outcomes are direct op responses.

## 4. Testing strategy

- **Storage:** note insert/list per parent, exactly-one-parent CHECK enforced
  by DB, cascade with exchange deletion, delete returns existence correctly.
- **Core:** report render escapes `<script>` in evidence/host; false-positive
  filtering both ways; file written under project `reports/` with expected
  sections; notes ops round-trip through `CoreOps`; empty body rejected.
- **UI state:** notes outcome fills the detail notes list; delete outcome
  removes the row.
- **Manual acceptance:** harness/example via core ops seeds a finding + note,
  generates a report, prints path + first lines; delete harness.

## 5. Risks

- **Report leakage:** reports contain hostnames/paths/evidence snippets —
  same plaintext posture as the DB; documented in SECURITY.md. No bodies or
  full headers are included.
- **Timestamp collisions:** two exports within one second overwrite; noted.

## 6. Task outline

1. Common `NoteId`/`Note`/`NoteParent` + migration `0006` + storage notes APIs (+tests).
2. Core: notes ops + report rendering + `GenerateReport` (+ops/render tests).
3. UI: notes sections in exchange/finding detail + export controls (+state test).
4. Docs + live acceptance + gate.
