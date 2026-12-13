# Security Policy

## Supported versions

| Version | Status |
| --- | --- |
| `0.1.x` (Phase 1) | Supported for security reports |
| `0.2.x` (Phase 2) | Supported for security reports |

## Reporting a vulnerability

Do not open a public issue for a security problem. Use GitHub's private vulnerability
reporting on the repository when it is available, or contact the maintainer privately
through the repository profile. Include the affected version, reproduction steps, and the
impact you believe is possible.

## Phase 2 posture

The Phase 1 desktop foundation now includes a user-started forward proxy.

- The proxy is off until the user starts it for the open project. It binds loopback by
  default; non-loopback addresses require `security.allow_remote_bind = true` in
  configuration (not exposed in the UI).
- Every request is checked against the project scope (include/exclude rules) and a
  resolved-address policy. Empty include lists deny everything. Private, loopback,
  link-local, broadcast, multicast, and unspecified resolved addresses are blocked
  unless the project explicitly opts in. All resolved addresses are checked, and the
  proxy connects only to the checked addresses.
- Captured requests and responses are stored unencrypted in the project database
  (filesystem permissions only). Treat project directories as sensitive: they contain
  full headers and bodies, including credentials. Header values are masked in the UI
  detail view by default, but the stored bytes are complete.
- `CONNECT` tunnels are opaque: payload bytes are relayed but never inspected, stored,
  or decrypted. Upstream TLS verification is performed by the client through the
  tunnel, never bypassed by the proxy. There is no TLS interception in Phase 2.
- The application makes no telemetry or cloud calls. Outbound connections exist only
  for proxied requests the user/clients initiate.
- Project directories are created with 0700 permissions on Unix; configuration, database,
  and log files are set to 0600. Existing group/world-accessible directories are rejected
  instead of silently chmodded.
- Project names cannot escape the projects root; the slug plus UUID directory is created
  with a non-recursive create so collisions fail.
- SQLite uses WAL mode and embedded migrations. A corrupt database returns an error and is
  never overwritten by a failed open.
- Configuration writes are atomic: write a private temporary sibling, `sync_all`, rename.
- Shutdown closes the command channel and joins the core worker. No detached database work
  survives the window.

## Known limitations

- Phase 1 data at rest is protected by filesystem permissions only. SQLite databases are
  not encrypted. Use full-disk encryption and a dedicated OS account for sensitive work.
- The log file is append-only and has no built-in rotation; rotate it externally.
- SQLite WAL and shared-memory sidecar files are created by SQLite with the same 0600 mode
  on Unix; the containing directory remains 0700.
- TLS interception and CA key protection are future phases. The hand-rolled HTTP parser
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
