# Phase 9 — Plugins (Wasmtime Sandbox) Design

Status: draft (autonomous run, user pre-authorized) · Date: 2026-12-14 · Builds on Phase 8 (merged `1d49976`)
Authority: `docs/architecture/overview.md` §2 plugin-escape risk (Wasmtime sandbox, no host fs/net by default, fuel/memory limits)

## 1. Goal

Let operators extend the suite with local WebAssembly plugins without giving
them host code execution: import a `.wasm` command module per project, enable
it by name, and have it transform Repeater request headers at send time.

Success: import the reference fixture plugin, enable it, send a Repeater
request, and the request that leaves carries the plugin-added header; a
misbehaving plugin (trap/out-of-fuel/bad output) fails the send visibly and
nothing is transmitted untransformed-by-accident — the send is refused.

## 2. Non-goals

- Multiple hooks (only `transform_request_headers` in v1), plugin stores/
  marketplace, plugin-to-plugin calls, host APIs beyond stdin/stdout
  (no logging/config/network/filesystem host functions at all).
- Applying plugins to live proxy traffic, Intruder, or Scanner sends.
- Hot reload: plugin bytes are read from the project file at send time;
  replacing the file takes effect on the next send.

## 3. Decisions

1. **New crate `crates/plugin-engine`** (`rustsec-plugins`), deps:
   `wasmtime` 24, `wasmtime-wasi` 24 (preview1 sync linker), `serde_json`.
   Dependency direction: `core -> plugins -> common`. No other crate touches
   wasm execution.
2. **Plugin shape:** a WASI **command** module (`_start`) that reads one
   JSON object from stdin and writes one JSON object to stdout:
   `{"hook":"transform_request_headers","method":…,"scheme":…,"host":…,"port":…,"path":"…","headers":[[name,value],…]}`
   → `{"headers":[[name,value],…]}`. The host validates the output shape
   strictly (array of string pairs, ≤200 headers, values ≤64 KiB total);
   malformed output traps the send with an error.
3. **Sandbox limits (engine-enforced, documented):** fuel metering enabled
   with a fixed per-run budget (10,000,000 units), store memory limit
   64 MiB via `StoreLimitsBuilder`, stdout capture capped at 1 MiB,
   **no preopened directories, no network, no environment inheritance**
   (empty env/args), stdin is the only input channel.
4. **Storage (migration `0008_plugins.sql`):**
   `plugins(id TEXT PK, name TEXT, hook TEXT, filename TEXT, enabled INTEGER, created_at TEXT, UNIQUE(hook, filename))`.
   Wasm files live at `<project_dir>/plugins/<filename>` written with the
   private atomic writer on import (bytes copied by core from the source
   path the user typed in the UI).
5. **Common types:** `PluginId`, `PluginHook::{TransformRequestHeaders}`
   (`as_str` = `"transform_request_headers"`),
   `PluginInfo { id, name, hook, filename, enabled, created_at }`.
6. **Core ops:** `ListPlugins`, `ImportPlugin { source_path: String, hook }`
   (validates: file exists, ≤16 MiB wasm (recorded file size cap),
   magic bytes `\0asm`; copies into project plugins dir under a sanitized
   basename — path separators and `..` stripped/rejected),
   `SetPluginEnabled { plugin_id, enabled }`, `DeletePlugin { plugin_id }`
   (row + file removal).
7. **Hook application:** in `SuiteCore::send_repeater` only, after validation
   and before `send_direct`: for each enabled plugin in creation order, run
   it with the current request JSON; replace headers with its output.
   Any plugin error (trap, fuel, bad output, missing file) aborts the send
   with `CoreError::InvalidRequest("plugin <name> failed: …")` — nothing is
   sent and no exchange is recorded (the send never happened).
8. **UI:** Plugins card on the Project screen: list (name, hook, enabled
   checkbox, delete), import row (source path text field; hook is fixed to
   Header transform in v1 and labeled as such). List loads on project open
   (submitted from the `Opened` outcome handler).

## 4. Testing strategy

- **Engine integration:** fixture plugin (committed `.wasm` built from the
  committed `header_transform.rs` source in tests/fixtures) appends a header;
  a second fixture variant or bytes built inline loops forever → fuel trap
  error; non-wasm bytes → compile error; output-cap: plugin printing >1 MiB
  is truncated by the pipe cap and then fails JSON validation (documented
  behavior, asserted as error).
- **Core ops:** import fixture by path → row + copied file; enable → repeater
  send carries plugin header (local origin asserts received header);
  disable → header absent; broken plugin file (garbage wasm) → send fails,
  origin receives nothing; delete removes row+file.
- **Storage:** plugin rows CRUD + unique hook/filename.
- **Manual acceptance:** harness imports fixture via core ops, enables,
  sends to local Python origin, origin log shows plugin header.

## 5. Risks

- **Wasmtime API churn:** pinned to 24.x; sandbox setup isolated in
  `plugin-engine` so upgrades touch one crate.
- **Fuel is not a wall clock:** a plugin inside its fuel budget still runs
  for its duration before trapping; budgets are small and sends are
  user-initiated on the worker (documented).
- **Binary fixture in-repo:** mitigated by committing its Rust source
  alongside and documenting the rebuild command.

## 6. Task outline

1. Common types + migration `0008` + storage plugin APIs (+tests).
2. `plugin-engine` crate: WASI command runner with fuel/memory/stdout caps (+fixture plugin +tests).
3. Core plugin ops + Repeater hook application (+ops tests).
4. UI: Plugins card on project screen (+state test).
5. Docs + live acceptance + gate.
