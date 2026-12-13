# Phase 9 Plugins Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Import per-project WASM plugins that transform Repeater request headers at send time, inside a fuel/memory-capped Wasmtime sandbox with no host access.

**Architecture:** New `rustsec-plugins` crate runs WASI command modules (JSON stdin→stdout) under wasmtime with fuel + store limits + capped stdout. Core imports/copies plugin files into the project, stores metadata, and applies enabled `transform_request_headers` plugins in `send_repeater` before `send_direct`.

**Tech Stack:** Rust 2024, `wasmtime`/`wasmtime-wasi` 24, `serde_json`; no other new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-14-phase-9-plugins-design.md`

## Global Constraints

- Plugins get no filesystem, network, environment, or args; stdin JSON in, stdout JSON out, caps enforced (fuel 10M, memory 64 MiB, stdout 1 MiB).
- Plugin failure aborts the send visibly; never send untransformed after a plugin error.
- Import copies bytes into the project plugins dir (≤16 MiB, `\0asm` magic checked); filenames sanitized (basename only, no separators/`..`).
- No `unsafe` in our code (wasmtime's internals excluded); gate per task: fmt, clippy `-D warnings`, targeted tests.

## Review Focus

- Plugin loops forever → fuel trap surfaces as a send error, worker unblocks.
- Plugin emits garbage/non-JSON or oversized output → validation error, nothing sent.
- Import path traversal (`../../etc/passwd` as filename) → sanitized/rejected; only `.wasm` basenames stored.
- Disabled plugin → not executed; deleted plugin file missing at send → clear error naming the plugin.

---

### Task 1: Plugin types, migration `0008`, storage APIs

**Files:**
- Modify: `crates/common/src/ids.rs` (`PluginId`), `crates/common/src/capture.rs` (`PluginHook`, `PluginInfo`), `crates/common/src/lib.rs`
- Create: `crates/storage-engine/migrations/project/0008_plugins.sql`, `crates/storage-engine/src/plugins.rs`
- Test: `crates/storage-engine/tests/plugins_store.rs`

**Interfaces:**
- Produces: `ProjectStore::{insert_plugin(&PluginInfo), list_plugins() -> Vec<PluginInfo> (created order), set_plugin_enabled(id, bool) -> Option<PluginInfo>, delete_plugin(id) -> Option<PluginInfo> (row removed; file cleanup is core's job)}`.

- [ ] **Step 1: Write failing tests** — insert/list/enable/delete round-trip; hook text round-trips.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** types + migration + APIs.
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** — `feat: persist project plugins metadata`.

### Task 2: `rustsec-plugins` engine + fixture plugin

**Files:**
- Modify: `Cargo.toml` (member, `wasmtime = "24"`, `wasmtime-wasi = "24"`, `serde_json` workspace dep if absent — check first, reuse existing)
- Create: `crates/plugin-engine/Cargo.toml`, `crates/plugin-engine/src/lib.rs`, `crates/plugin-engine/src/error.rs`
- Create: `crates/plugin-engine/tests/fixtures/header_transform.rs` (source) + `header_transform.wasm` (built artifact), `crates/plugin-engine/tests/engine.rs`
- Tooling (dev-time only): `rustup target add wasm32-wasip1`; build fixture in /tmp crate with `serde_json`, copy wasm in.

**Interfaces:**
- Produces: `PluginError { Io, InvalidWasm(String), Trap(String), InvalidOutput(String),}')` (thiserror, no key material), `pub fn run_transform_headers(wasm: &[u8], input_json: &str) -> Result<String, PluginError>` returning stdout text; limits as spec. Engine+store per call (simple, no pooling in v1).

- [ ] **Step 1: Build the fixture plugin wasm** — Rust wasip1 program: read stdin to string, parse JSON with serde_json, append `["X-Plugin", "ran"]` to headers array, print JSON to stdout. Save source under tests/fixtures and binary beside it.
- [ ] **Step 2: Write failing engine tests** — transform appends header; garbage bytes → InvalidWasm; infinite-loop fixture variant (second tiny wasm or same fixture behind env... simpler: handcrafted bytes test only for invalid; fuel trap tested via a loop fixture built similarly and committed, or skip-reset: build `loop_forever.wasm` too) → Trap; stdout >1MiB plugin → InvalidOutput.
- [ ] **Step 3: Run** — FAIL (crate missing).
- [ ] **Step 4: Implement** wasmtime runner: Config consume_fuel(true), Engine, Module::new, WasiCtxBuilder with MemoryInputPipe(stdin bytes) + MemoryOutputPipe(1MiB) cloned handle, StoreLimitsBuilder memory 64MiB, set_fuel(10_000_000), preview1 linker sync, instantiate, call `_start`, read pipe contents.
- [ ] **Step 5: Run tests** — PASS.
- [ ] **Step 6: Commit** — `feat: add sandboxed wasm plugin runner`.

### Task 3: Core plugin ops + Repeater hook application

**Files:**
- Modify: `crates/core/Cargo.toml` (`rustsec-plugins`), `crates/core/src/core.rs` (plugin CRUD + hook application in `send_repeater`), `crates/core/src/ops.rs`
- Test: `crates/core/tests/plugins_ops.rs`

**Interfaces:**
- Produces: `OpRequest::{ListPlugins, ImportPlugin{source_path: String, hook: PluginHook}, SetPluginEnabled{plugin_id, enabled}, DeletePlugin{plugin_id}}`; outcomes `{Plugins{rows}, PluginImported{info}, PluginEnabledChanged{info}, PluginDeleted{plugin_id}}` (all with project_id).
- `send_repeater` applies enabled `transform_request_headers` plugins in creation order: build input JSON from the (possibly already transformed) request, run, parse output headers (≤200 pairs, total value bytes ≤64KiB) else `InvalidRequest("plugin <name> failed: …")` and abort before `send_direct`.

- [ ] **Step 1: Write failing tests** — import fixture (path from CARGO_MANIFEST_DIR/../plugin-engine/tests/fixtures) → row + copied file exists; enable → repeater send to local origin carries `X-Plugin: ran` (origin captures header); disable → absent; garbage wasm import refused (magic check); delete removes row+file.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** ops + import (read ≤16MiB, magic check, sanitize basename: reject empty/`..`/separators after basename extraction, force `.wasm` suffix check) + hook application.
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** — `feat: apply header transform plugins in the repeater`.

### Task 4: UI Plugins card

**Files:**
- Modify: `crates/app-ui/src/app.rs` (state `plugins: Vec<PluginInfo>`, `plugin_path_input: String`; outcomes; load on `Opened`), `crates/app-ui/src/screens/project.rs` (Plugins card)

**Interfaces:**
- Project screen card lists plugins (name, hook label, enabled checkbox → `SetPluginEnabled`, Delete button), import row (path text + Import button → `ImportPlugin{hook: TransformRequestHeaders}`).

- [ ] **Step 1: Write failing state test** — `Plugins` outcome fills state; `PluginDeleted` removes row.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** card + state.
- [ ] **Step 4: Run tests + clippy** — PASS.
- [ ] **Step 5: Commit** — `feat: add plugins card to project screen`.

### Task 5: Docs, live acceptance, gate

- [ ] **Step 1: Live acceptance** — harness via core ops: import fixture, enable, send_repeater to local Python origin, origin log shows `X-Plugin: ran`; disable → absent. Delete harness.
- [ ] **Step 2: Docs** — Phase 9 status, plugin authoring contract (JSON in/out example), sandbox limits, security posture, changelog 0.9.0.
- [ ] **Step 3: Full gate** — fmt/clippy/workspace/headless.
- [ ] **Step 4: Commit** — `docs: record phase 9 plugins`.
