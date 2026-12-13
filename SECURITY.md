# Security Policy

## Supported versions

| Version | Status |
| --- | --- |
| `0.1.x` (Phase 1) | Supported for security reports |

## Reporting a vulnerability

Do not open a public issue for a security problem. Use GitHub's private vulnerability
reporting on the repository when it is available, or contact the maintainer privately
through the repository profile. Include the affected version, reproduction steps, and the
impact you believe is possible.

## Phase 1 posture

Phase 1 is a local desktop foundation, not a proxy yet.

- No listener is bound and no target traffic is generated. Proxy settings are validated
  configuration only.
- Non-loopback listen addresses are rejected unless `security.allow_remote_bind = true`.
  That flag is not exposed in the UI in Phase 1.
- The application makes no network requests, contains no telemetry, and has no cloud
  dependency.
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
- TLS interception, CA key protection, scope enforcement, request smuggling defenses,
  sandboxing, and the HTTP parser are future-phase work. Do not treat Phase 1 as a network
  security boundary.

## Scope and authorization

RustSec Suite is intended only for systems you own or have explicit written authorization to
test. Out-of-scope or destructive use is not supported.
