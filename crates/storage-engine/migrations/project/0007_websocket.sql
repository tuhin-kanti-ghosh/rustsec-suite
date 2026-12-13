CREATE TABLE ws_frames (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  exchange_id TEXT NOT NULL REFERENCES http_exchanges(id) ON DELETE CASCADE,
  direction TEXT NOT NULL CHECK (direction IN ('client','server')),
  opcode INTEGER NOT NULL,
  payload_len INTEGER NOT NULL,
  masked INTEGER NOT NULL CHECK (masked IN (0,1)),
  fin INTEGER NOT NULL CHECK (fin IN (0,1)),
  created_at TEXT NOT NULL
);
CREATE INDEX idx_ws_frames_exchange ON ws_frames(exchange_id, id);
