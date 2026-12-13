CREATE TABLE notes (
  id TEXT PRIMARY KEY NOT NULL,
  exchange_id TEXT REFERENCES http_exchanges(id) ON DELETE CASCADE,
  finding_id TEXT REFERENCES findings(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CHECK ((exchange_id IS NOT NULL) <> (finding_id IS NOT NULL))
);
CREATE INDEX idx_notes_exchange ON notes(exchange_id, created_at DESC);
CREATE INDEX idx_notes_finding ON notes(finding_id, created_at DESC);
