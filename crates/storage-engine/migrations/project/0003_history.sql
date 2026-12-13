CREATE TABLE http_exchanges (
  id TEXT PRIMARY KEY NOT NULL,
  started_at TEXT NOT NULL,
  source TEXT NOT NULL,
  scope_status TEXT NOT NULL CHECK (scope_status IN ('in_scope','out_of_scope','unknown')),
  scheme TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  method TEXT NOT NULL,
  target TEXT NOT NULL,
  http_version TEXT NOT NULL,
  status_code INTEGER,
  response_version TEXT,
  request_head BLOB NOT NULL,
  response_head BLOB,
  duration_ms INTEGER NOT NULL,
  connect_ms INTEGER,
  ttfb_ms INTEGER,
  bytes_sent INTEGER NOT NULL DEFAULT 0,
  bytes_received INTEGER NOT NULL DEFAULT 0,
  error TEXT
);
CREATE INDEX idx_http_exchanges_started ON http_exchanges(started_at DESC);
CREATE INDEX idx_http_exchanges_host ON http_exchanges(host, started_at DESC);
CREATE INDEX idx_http_exchanges_status ON http_exchanges(status_code, started_at DESC);

CREATE TABLE http_bodies (
  exchange_id TEXT NOT NULL REFERENCES http_exchanges(id) ON DELETE CASCADE,
  direction TEXT NOT NULL CHECK (direction IN ('request','response')),
  captured BLOB NOT NULL,
  observed_len INTEGER NOT NULL,
  truncated INTEGER NOT NULL CHECK (truncated IN (0,1)),
  sha256 BLOB NOT NULL,
  PRIMARY KEY (exchange_id, direction)
);
