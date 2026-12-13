# Phase 8 WebSocket Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Relay WebSocket sessions through the proxy after a scope-checked 101 handshake, recording per-frame metadata (never payloads).

**Architecture:** Parser detects WS upgrades; the connected flow special-cases handshake serialization and then runs a frame-aware bidirectional relay; frame rows are inserted from the connection task via a cloned store in `Shared`.

**Tech Stack:** Rust 2024, existing stack; no new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-14-phase-8-websocket-design.md`

## Global Constraints

- Non-WS upgrades still get 501; WS detection requires Upgrade+Connection+Sec-WebSocket-Key.
- Frame payloads are streamed, never buffered/stored; only metadata rows persist.
- Scope checks run before the handshake exactly as for HTTP; cancellation finalizes with `proxy stopped`.
- Gate per task: fmt, clippy `-D warnings`, targeted tests.

## Review Focus

- Client masking required by RFC: servers must receive masked client frames — relay preserves bytes verbatim, proxy never unmasks/re-masks.
- Origin replies non-101 to an upgrade → existing malformed-response handling (502 + partial head), no frame relay starts.
- Peer vanishes mid-frame → direction ends, recorded frames up to that point remain, exchange finalized.
- Fragmented message (FIN=0 + continuation) → separate rows per frame, no reassembly claims in UI.

---

### Task 1: WS frame types, migration `0007`, storage APIs

**Files:**
- Modify: `crates/common/src/capture.rs` (`WsDirection`, `WsFrameSummary`), `crates/common/src/lib.rs`
- Create: `crates/storage-engine/migrations/project/0007_websocket.sql`, `crates/storage-engine/src/ws_frames.rs`
- Test: `crates/storage-engine/tests/ws_frames.rs`

**Interfaces:**
- Produces: `ProjectStore::{insert_ws_frame(&WsFrameRow-ish params...), list_ws_frames(exchange_id) -> Vec<WsFrameSummary>}`; define input struct `NewWsFrame { exchange_id, direction, opcode, payload_len, masked, fin }` in common capture.rs next to summary (summary adds `created_at`).

- [ ] **Step 1: Write failing tests** — insert two frames (client masked text, server unmasked), list ordered, cascade on clear_history.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** migration + APIs.
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** — `feat: persist websocket frame metadata`.

### Task 2: HTTP layer — WS detection, 101 allowance, serializers

**Files:**
- Modify: `crates/proxy-engine/src/http.rs` (`ParsedRequest.websocket_upgrade`, `parse_response(raw, method, allow_upgrade)`, `serialize_websocket_request_head`, `serialize_websocket_response_head`)
- Modify: call sites of `parse_response` in `forward.rs`/`client.rs` (pass `false` except WS branch)
- Test: inline in `http.rs`

**Interfaces:**
- `serialize_websocket_request_head(method, origin_form, headers)`: like `serialize_request_head` but preserves `Upgrade`, `Connection`, `Sec-WebSocket-*`; appends no `Connection: close`.
- `serialize_websocket_response_head(status, version, headers)`: preserves `Upgrade`, `Connection`, `Sec-WebSocket-Accept`; appends nothing.

- [ ] **Step 1: Write failing tests** — detection matrix; 101 rejected without flag / accepted with; serializers preserve WS headers and contain no `Connection: close`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run tests** — PASS (existing suites unaffected).
- [ ] **Step 5: Commit** — `feat: detect websocket upgrades and serialize handshakes`.

### Task 3: Proxy WS relay branch

**Files:**
- Modify: `crates/proxy-engine/src/forward.rs` (branch in `forward_connected` when `parsed.websocket_upgrade`; frame relay loop; `Shared.store`), `crates/proxy-engine/src/server.rs` (clone store into Shared)
- Test: `crates/proxy-engine/tests/websocket.rs` (new; raw origin implementing handshake + frame echo)

**Interfaces:**
- In `forward_connected`: after scope/connect and **instead of** normal body relay: if `parsed.websocket_upgrade && method == GET && framing == None`: send WS request head, read response head with `allow_upgrade=true`; non-101 → existing malformed/generic error handling (502 path with partial/raw as appropriate); 101 → send WS response head, run `relay_frames` both directions concurrently with cancel; finalize exchange (status 101 head stored, empty body, payload byte counts, error on cancel).
- `relay_frames` inserts one row per frame via `Shared.store` before streaming its payload; insert failure increments `storage_errors` and continues relaying.
- `read_and_parse_head` upgrade rejection: allow when `websocket_upgrade` (non-WS upgrades still 501).

- [ ] **Step 1: Write failing tests** — handshake+masked echo round-trip with frame rows asserted; server fragmented message → two server frames; non-101 origin reply → 502 exchange, zero frame rows.
- [ ] **Step 2: Run** — FAIL (501 today).
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run tests** — PASS incl. all prior suites.
- [ ] **Step 5: Commit** — `feat: relay websocket sessions with frame capture`.

### Task 4: Core `ListWsFrames` op + UI frames section

**Files:**
- Modify: `crates/core/src/core.rs`, `crates/core/src/ops.rs`, `crates/app-ui/src/app.rs` (state + arms + load-on-open for 101 exchanges), `crates/app-ui/src/screens/exchange.rs` (frames table)

**Interfaces:**
- `OpRequest::ListWsFrames { project_id, exchange_id }` → `OpOutcome::WsFrames { project_id, exchange_id, frames: Vec<WsFrameSummary> }`.
- Exchange detail: when `response.status == Some(101)`, submit `ListWsFrames` once per exchange id (tracked like notes) and render the frames table under the response card.

- [ ] **Step 1: Write failing tests** — core op returns seeded frames; UI outcome fills `ws_frames` state.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run tests + clippy** — PASS.
- [ ] **Step 5: Commit** — `feat: surface websocket frames in exchange detail`.

### Task 5: Docs, live acceptance, gate

- [ ] **Step 1: Live acceptance** — Python stdlib script: handshake through the harness proxy to a Python echo origin, one masked text frame round-trip; inspect `ws_frames` rows in SQLite. Delete harness files.
- [ ] **Step 2: Docs** — Phase 8 status, WS behavior/limits (payloads never stored), changelog 0.8.0.
- [ ] **Step 3: Full gate** — fmt/clippy/workspace/headless.
- [ ] **Step 4: Commit** — `docs: record phase 8 websocket`.
