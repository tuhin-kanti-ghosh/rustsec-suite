CREATE TABLE intruder_runs (
  id TEXT PRIMARY KEY NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL CHECK (status IN ('running','complete','cancelled','failed')),
  total INTEGER NOT NULL,
  completed INTEGER NOT NULL DEFAULT 0,
  template_scheme TEXT NOT NULL DEFAULT '',
  template_host TEXT NOT NULL DEFAULT '',
  template_port INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_intruder_runs_started ON intruder_runs(started_at DESC);

CREATE TABLE intruder_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL REFERENCES intruder_runs(id) ON DELETE CASCADE,
  exchange_id TEXT REFERENCES http_exchanges(id) ON DELETE CASCADE,
  payload TEXT NOT NULL,
  status_code INTEGER,
  response_length INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  error TEXT
);
CREATE INDEX idx_intruder_results_run ON intruder_results(run_id, id);
