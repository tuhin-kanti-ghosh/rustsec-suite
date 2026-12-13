# Phase 8 — WebSocket Relay and Frame Capture Design

Status: draft (autonomous run, user pre-authorized) · Date: 2026-12-14 · Builds on Phase 7 (merged `953d7f4`)

## 1. Goal

Let WebSocket traffic pass through the proxy like HTTP: complete the upgrade
handshake (subject to the same scope checks), relay frames in both
directions, record the handshake exchange, and store per-frame metadata
(direction, opcode, length, masking, FIN) browsable in the detail view.
Frame payloads are **never** stored.

Success: a WS client through the plaintext proxy (or through TLS
interception) completes a 101 handshake, exchanges frames, and the exchange
detail shows status 101 plus the frame log.

## 2. Non-goals

- Frame payload capture, message reassembly, or editing/injecting frames.
- WebSocket sends from the Repeater/Intruder (handshake-only GET templates
  still send and record as today, without frame relay semantics beyond the
  proxy path).
- Non-GET or body-carrying upgrade requests (rejected with the existing 501).
- h2c/WebSocket over HTTP/2.

## 3. Decisions

1. **Detection:** a request is a WebSocket upgrade when the strict parser
   sees `Upgrade: websocket` (case-insensitive), `Connection` containing
   `upgrade`, and a `Sec-WebSocket-Key` header. Other upgrades keep today's
   `501`. Detection lives in the parser (`ParsedRequest.websocket_upgrade`).
2. **Handshake heads are special-cased:** request forwarding preserves
   `Upgrade`, `Connection: Upgrade`, and `Sec-WebSocket-*` headers and does
   not append `Connection: close`; the response path accepts `101` only for
   detected WS requests (`parse_response` gains an explicit allow flag) and
   serializes the 101 head preserving `Upgrade`/`Connection`/
   `Sec-WebSocket-Accept`. The stored `response_head` is the origin's raw
   101 head; status is recorded as 101.
3. **Frame relay:** after the 101 exchange, both directions are relayed by a
   frame-aware loop: read the 2-byte header (+ extended length + mask key),
   record one `ws_frames` row, then stream exactly `payload_len` bytes to
   the peer in 16 KiB chunks (counted as exchange bytes; payloads are not
   buffered or stored). One direction ending half-closes the peer write
   side; the other continues until EOF or cancellation (same semantics as
   the CONNECT copier). Malformed frame headers end that direction.
4. **Storage (migration `0007_websocket.sql`):**
   `ws_frames(id INTEGER PK AUTOINCREMENT, exchange_id FK CASCADE, direction CHECK ('client','server'), opcode INTEGER, payload_len INTEGER, masked INTEGER, fin INTEGER, created_at TEXT)`
   with an index on `(exchange_id, id)`. Inserts run from the connection
   task through a cloned `ProjectStore` carried in `Shared` (WAL pool, same
   pattern as the writer); insert failures increment `storage_errors`.
5. **Exchange record:** handshake exchange like any other
   (`response.status = 101`, empty captured body); `bytes_sent`/
   `bytes_received` count WS payload bytes relayed in each direction.
   Cancellation mid-session finalizes the exchange with error
   `proxy stopped` (existing rule).
6. **UI:** exchange detail for a 101 response shows the note "WebSocket
   session — payloads are not stored" and a frame table (time, direction,
   opcode name for known codes, length, masked) loaded via a new
   `ListWsFrames` op when the detail opens. Common types:
   `WsDirection::{Client, Server}`, `WsFrameSummary { direction, opcode: u8, payload_len: u64, masked: bool, fin: bool, created_at }`.
7. **Intercepted TLS** reuses the same branch over decrypted streams
   (detection is on the decrypted request), so `wss://` through
   interception records frames identically. Opaque CONNECT is unchanged.

## 4. Testing strategy

- **Parser unit:** WS detection matrix (missing key, wrong upgrade value,
  missing Connection token → not WS); 101 accepted only with the allow flag;
  WS head serializers preserve required headers and omit `Connection: close`.
- **Storage:** frame rows round-trip and cascade with the exchange.
- **Proxy integration (raw TCP origin doing a real handshake):** masked
  client text frame → origin echo → client receives it; DB has the 101
  exchange + two frame rows (client masked text, server unmasked text) with
  correct lengths; fragmented message records two frames.
- **Core/UI:** `ListWsFrames` op returns rows; detail state stores them.
- **Manual acceptance:** Python stdlib socket script performs the handshake
  and one masked echo round-trip through the running proxy harness; frames
  inspected in SQLite.

## 5. Risks

- **Frame-header desync** on buggy peers ends that direction; already-recorded
  metadata stays accurate up to the failure point.
- **Large frames** stream unbounded (counted, not buffered) — memory stays
  bounded; row count grows with frame count (documented).
- **Half-close semantics** mirror the CONNECT copier (known Phase 2 trade-off).

## 6. Task outline

1. Common types + migration `0007` + storage frame APIs (+tests).
2. HTTP: WS detection, 101 allowance, WS head serializers (+unit tests).
3. Proxy: WS branch in the connected flow, frame relay loop, `Shared` store (+integration tests).
4. Core/UI: `ListWsFrames` op + detail frames section (+state test).
5. Docs + live acceptance (Python stdlib WS client) + gate.
