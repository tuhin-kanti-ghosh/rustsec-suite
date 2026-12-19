# Security Policy

## Supported versions

| Version | Status |
| --- | --- |
| `0.1.x` (Phase 1) | Supported for security reports |
| `0.2.x` (Phase 2) | Supported for security reports |
| `0.3.x` (Phase 3) | Supported for security reports |
| `0.4.x` (Phase 4) | Supported for security reports |
| `0.5.x` (Phase 5) | Supported for security reports |
| `0.6.x` (Phase 6) | Supported for security reports |
| `0.7.x` (Phase 7) | Supported for security reports |
| `0.8.x` (Phase 8) | Supported for security reports |
| `0.9.x` (Phase 9) | Supported for security reports |
| `0.10.x` (Phases 10-17) | Supported for security reports |

## Reporting a vulnerability

Do not open a public issue for a security problem. Use GitHub's private vulnerability
reporting on the repository when it is available, or contact the maintainer privately
through the repository profile. Include the affected version, reproduction steps, and the
impact you believe is possible.

## Phase 4 posture

The Repeater sends operator-composed requests directly, bypassing any client.

- Every send goes through the same scope evaluation as proxied traffic
  (`check_host`, resolve-once, all-resolved-addresses private policy, checked
  connects only) at send time, from the project's stored rules. Blocked sends are
  recorded and nothing is transmitted.
- Repeater HTTPS uses native-root validated TLS; there is no unverified mode.
  User-supplied stale framing headers are stripped and recomputed, and the exact
  sent head is stored as evidence.
- Sends run on the core worker bounded by the configured timeouts; a slow origin
  delays other core operations until it times out (recorded as an error row).

## Phase 5 posture

Intruder runs are user-initiated payload fuzzing against in-scope targets.

- Payloads are sent only through the same scope-checked direct engine as the
  Repeater; each payload is re-validated and re-checked (the policy snapshot is
  taken at run start and does not change mid-run).
- Templates have at most 16 `{{payload}}` markers and each payload set holds at
  most 5000 payloads; Cluster bomb runs are capped at 5000 total attempts. At
  most 10 sends are in flight, with one run at a time per project; cancellation
  and project switches finalize the run row.
- Payload sets, attempted payload tuples, and run modes are stored in the
  project database (same plaintext-at-rest posture as captures).

## Saved requests and attack presets

Saved Repeater requests and Intruder attack presets are plaintext project data,
like captures. They can contain credentials in headers or bodies, and presets
also store payload lists; protect project directories accordingly. Deleting an
auth profile clears the reference from saved items but does not rewrite their
stored headers or bodies.

## Phase 6 posture

Scanner findings are observations, not verdicts: evidence text states exactly
what was observed, severities are conservative, and triage status (including
false positive) is stored per finding.

- Passive scans send no traffic. Active scans send only additive probes
  (query token, Origin header, TRACE with token header) from latest GET
  templates, capped at 50 targets, through the same scope-checked direct
  engine; every probe is a recorded `scanner` exchange.
- Findings dedupe per check+target while open/acknowledged; re-scans do not
  pile up duplicates.

## Phase 7 posture

Reports are local files in the project `reports/` directory (0600 via the
private atomic writer). They contain findings evidence snippets and scope
rules only — never traffic bodies or full headers — and every interpolated
string is HTML-escaped. Treat report files as sensitive: they disclose
hostnames, paths, and security observations.

## Phase 8 posture

WebSocket frame payloads are relayed but never stored or inspected; only
metadata (direction/opcode/length/masking/FIN) is recorded. Peers must still
mask/unmask per RFC 6455 — the proxy forwards frame bytes verbatim.

## Phase 9 posture

Plugins are untrusted code by definition and are treated that way: WASM
command modules run under Wasmtime with fuel metering, a 64 MiB store memory
limit, and 1 MiB stdout cap, with **no** preopened directories, network,
environment, or arguments. Importing a plugin copies its bytes into the
project plugins directory; only the operator's explicit enablement runs it,
and only for Repeater sends. A trapping or malformed plugin fails the send
with a visible error rather than falling back silently.

## Phase 3 posture

The Phase 2 proxy now optionally intercepts TLS when the user enables it.

- The local CA is generated only on explicit user action (Settings). Its key lives at
  `<data>/ca/rustsec-ca.key` with `0600` permissions in a `0700` directory and never
  leaves the `rustsec-tls` crate. Anyone with that key can mint trusted certificates:
  protect the data directory accordingly, and replace the CA (invalidating client
  trust) if it may have been exposed.
- Interception is off by default (`security.tls_interception_enabled = false`) and
  every CONNECT is still scope/policy-checked first. Upstream verification uses OS
  native roots and is **never** disabled; there is no accept-invalid-certificates mode.
- Intercepted exchanges are stored with the same plaintext-at-rest exposure as
  plaintext captures (full decrypted heads/bodies in the project database and
  spilled body files).

- The proxy is off until the user starts it for the open project. It binds loopback by
  default; non-loopback addresses require `security.allow_remote_bind = true` in
  configuration (not exposed in the UI).
- Every request is checked against the project scope (include/exclude rules) and a
  resolved-address policy. Empty include lists deny everything. Private, loopback,
  link-local, broadcast, multicast, and unspecified resolved addresses are blocked
  unless the project explicitly opts in. All resolved addresses are checked, and the
  proxy connects only to the checked addresses.
- Captured requests and responses are stored unencrypted in the project database
  and, above 1 MiB, in `<project>/bodies/` files (filesystem permissions only).
  Treat project directories as sensitive: they contain full headers and bodies,
  including credentials. Header values are masked in the UI detail view by
  default, but the stored bytes are complete.
- Without interception, `CONNECT` tunnels remain opaque: payload is relayed but never
  inspected or stored, and upstream TLS verification is the client's. With
  interception on, the client verifies our minted leaf (signed by the local CA the
  user installed) and the proxy verifies the origin against native roots.
- The application makes no telemetry or cloud calls. Outbound connections exist only
  for proxied requests the user/clients initiate.
- Project directories are created with 0700 permissions on Unix; configuration, database,
  spilled body, and log files are set to 0600. Existing group/world-accessible directories
  are rejected instead of silently chmodded.
- Project names cannot escape the projects root; the slug plus UUID directory is created
  with a non-recursive create so collisions fail.
- SQLite uses WAL mode and embedded migrations. A corrupt database returns an error and is
  never overwritten by a failed open.
- Configuration writes are atomic: write a private temporary sibling, `sync_all`, rename.
- Shutdown closes the command channel and joins the core worker. No detached database work
  survives the window.

## Known limitations

- Phase 1 data at rest is protected by filesystem permissions only. SQLite databases and
  spilled body files are not encrypted. Use full-disk encryption and a dedicated OS
  account for sensitive work.
- The log file is append-only and has no built-in rotation; rotate it externally.
- SQLite WAL and shared-memory sidecar files are created by SQLite with the same 0600 mode
  on Unix; the containing directory remains 0700.
- The hand-rolled HTTP parser
  is deliberately strict (ambiguous framing, obs-fold, duplicate Host/Content-Length,
  and host/authority mismatches are rejected), but it is new code: treat captured
  evidence from hostile origins accordingly.
- One plaintext exchange per client connection (`Connection: close` both ways); client
  keep-alive and upgrades are refused. Capture memory is bounded by 16 exchange slots
  with backpressure, a 64-message writer queue, and per-timeout handling documented in
  the architecture overview.

## Scope and authorization

RustSec Suite is intended only for systems you own or have explicit written authorization to
test. Out-of-scope or destructive use is not supported.
