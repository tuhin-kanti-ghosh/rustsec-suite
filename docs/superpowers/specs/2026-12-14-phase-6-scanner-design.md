# Phase 6 — Site Map, Scanner, and Findings Design

Status: draft (autonomous run, user pre-authorized) · Date: 2026-12-14 · Builds on Phase 5 (merged `68fab43`)

## 1. Goal

Turn captured history into an attack-surface view and actionable findings:
a site map derived from exchanges, passive analysis of captured responses,
a bounded set of active checks sent through the direct engine, and stored
findings the operator can triage.

Success: operator opens the Target screen, sees hosts/paths discovered from
history, runs a passive scan (instant, no traffic) and/or an active scan
(bounded sends), and triages findings (open/acknowledged/false-positive)
from one list linked to evidence exchanges.

## 2. Non-goals

- Vulnerability classes beyond the defined check set (no SQLi/XSS exploitation
  testing; reflection detection only), crawling/spidering (no discovery beyond
  already-captured traffic plus the bounded active probes), authenticated
  scanning (no auth profiles/cookie jars yet).
- Remediation advice beyond one-line check descriptions; reports are Phase 7.
- Scheduled/background scans; scans run only on explicit operator action.

## 3. Decisions

1. **Site map is derived, not stored.** Core computes nodes from
   `http_exchanges` on demand: one node per `(scheme, host, port, path)` with
   exchange count, first/last seen, and last status. Latest 5000 exchanges
   are grouped in SQL after fetching summaries newest-first and aggregating
   in core (bounded, simple, always fresh). UI groups nodes by host in
   collapsing sections, paths sorted, newest host first.
2. **Passive checks** analyze the latest exchange per unique
   `(scheme, host, port, path)` (detail-loaded, cap 1000 unique targets,
   newest first). Checks (header/cookie based, pure functions in
   `rustsec-proxy::scanner`):
   - `missing-content-security-policy` (low) — no CSP header.
   - `missing-hsts` (medium, https only) — no Strict-Transport-Security.
   - `missing-x-content-type-options` (low) — header absent or not `nosniff`.
   - `missing-frame-protection` (low) — no X-Frame-Options and CSP lacks
     `frame-ancestors`.
   - `cookie-flags` (medium) — a `Set-Cookie` missing `Secure` (https only),
     `HttpOnly`, or `SameSite`; one finding per cookie naming missing flags.
   - `cors-wildcard` (medium) — `Access-Control-Allow-Origin: *` (notes
     credentials header when present).
   - `server-disclosure` (info) — `Server` header present (evidence = value).
   - `missing-referrer-policy` (info) — header absent.
   Passive scan runs synchronously in core (bounded local DB reads) and
   returns a completed run outcome.
3. **Active checks** (explicit start, background engine thread like
   Intruder, sequential sends, cancel between checks):
   - Templates: latest GET exchange per unique `(scheme, host, port, path)`,
     capped at 50 newest targets.
   - `reflected-probe` (medium): append `?rsecprobe=<token>` (or `&` if query
     exists) to the origin-form path; finding when the token appears in the
     response body. Token = first 12 hex chars of the run id.
   - `cors-reflection` (medium): add `Origin: https://probe.invalid`; finding
     when ACAO equals that origin, or `*` while
     `Access-Control-Allow-Credentials: true`.
   - `trace-enabled` (low): send `TRACE` with `X-Rsec-Probe: <token>`;
     finding when status is 200 and the token appears in body or headers.
   Sends go through `send_direct` (`source = scanner`), so scope is
   re-checked per send and every probe is a recorded exchange.
4. **Findings storage (migration `0005_scanner.sql`):**
   - `scan_runs(id, started_at, finished_at, mode, status, targets_checked, findings_created, error)` where mode ∈ passive/active, status ∈ running/complete/cancelled/failed.
   - `findings(id, check_id, title, severity, status, scheme, host, port, path, exchange_id FK SET NULL, evidence, created_at)` with severity ∈ info/low/medium/high, status ∈ open/acknowledged/false_positive. Evidence capped at 512 chars at insert.
   - **Dedupe:** a new finding is skipped when an identical
     `(check_id, scheme, host, port, path)` finding with status `open` or
     `acknowledged` already exists.
5. **Common types:** `FindingId`, `ScanRunId` (uuid newtypes like `RequestId`),
   `Severity { Info, Low, Medium, High }`, `FindingStatus { Open, Acknowledged, FalsePositive }`,
   `Finding { id, check_id: String, title, severity, status, scheme, host, port: u16, path, exchange_id: Option<RequestId>, evidence: String, created_at }`,
   `SiteMapNode { scheme, host, port, path, exchange_count: u32, last_seen: DateTime, last_status: Option<u16> }`,
   `TrafficSource::Scanner`.
6. **Core ops:**
   - `SiteMap { project_id }` → `SiteMapNodes { rows }` (synchronous derive).
   - `StartScan { project_id, mode }` (passive → `ScanComplete { run_id, findings_created, targets_checked }`; active → `ScanStarted { run_id }`).
   - `ScanStatus` → `ScanStatus { status: Option<ScanRunStatus> }` (poll while active screen open).
   - `CancelScan` → cancels active engine (passive is synchronous, nothing to cancel).
   - `ListFindings { project_id, severity: Option<Severity>, status: Option<FindingStatus> }` → `Findings { rows }` newest first, limit 500.
   - `SetFindingStatus { project_id, finding_id, status }` → `FindingUpdated { finding }`.
   Active engine mirrors the Intruder handle (own thread, own store pool,
   `ScanProgress`/`ScanFinished` events, drop cancels).
7. **UI:** new **Target** screen (nav from Project): site-map hosts as
   collapsing sections with path rows (count, last status/time), passive/active
   scan buttons, active progress + stop; **Findings** screen (nav from Target
   and Project): severity/status filter selects, table (severity dot, check,
   host+path, status, age), row → detail panel inline (evidence mono block,
   status buttons Open/Ack/False positive, "View exchange" when linked).
   Project card shows open findings count when > 0 (from a lightweight
   `ListFindings` on project open? — simpler: count arrives with the
   `Findings` outcome only; project screen shows it after visiting Target.
   Skip the badge in v1 rather than extra polling).

## 4. Architecture

```text
core (worker)
  |-- SiteMap op: list summaries (newest 5000) -> group in memory
  |-- passive StartScan: latest-per-path details -> scanner::analyze (pure)
  |                      -> dedupe+insert findings (sync)
  |-- active StartScan: spawn scanner engine thread (proxy crate)
        engine: templates -> sequential send_direct probes (source=scanner)
                -> findings insert -> ScanProgress events -> finalize run row
  |-- ListFindings / SetFindingStatus: store queries
findings/scan_runs tables (migration 0005)
```

## 5. Testing strategy

- **Passive unit (`scanner::analyze`):** table-driven crafted exchanges per
  check (present/absent headers, cookie variants, https-only gating).
- **Storage:** findings insert/list filters/status update; dedupe behavior via
  core-level scan test (second passive scan creates 0 new findings for same
  checks); run row lifecycle.
- **Core ops:** passive scan over seeded exchanges (via store inserts) →
  expected finding check_ids; site map grouping counts; finding status update.
- **Active engine integration (raw origin):** origin reflects query + echoes
  Origin ACAO → findings for `reflected-probe` and `cors-reflection`;
  TRACE-reflecting origin → `trace-enabled`; non-reflecting origin → zero
  findings; cancel mid-scan finishes cancelled.
- **UI state:** findings outcome fills rows; status filter fields; ack action
  outcome updates row status.
- **Manual acceptance:** harness seeds exchanges with weak headers, runs
  passive analysis, prints findings; active probe against local Python origin
  (CORS-less) yields no reflection findings (correct negative).

## 6. Risks

- **False positives** (e.g. CSP via meta tag, HSTS on http): severities are
  conservative and evidence text states exactly what was observed; dedupe and
  false-positive status keep triage usable.
- **Active probe safety:** only GET templates are probed, probes are additive
  query/header changes, sends are scope-checked and recorded; TRACE check is
  the only non-GET send and carries no body.
- **Passive scan cost:** detail loads bounded to 1000 unique paths.

## 7. Task outline

1. Common types + migration `0005` + storage findings/runs APIs (+tests).
2. Proxy `scanner` module: passive `analyze_exchange` (+unit tests).
3. Core ops: site map derive, passive scan, findings list/status (+ops tests).
4. Active scan engine thread + core start/cancel/status (+integration tests).
5. UI: Target + Findings screens (+state tests).
6. Docs + live acceptance + gate.
