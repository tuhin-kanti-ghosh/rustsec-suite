CREATE TABLE scan_runs (
  id TEXT PRIMARY KEY NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  mode TEXT NOT NULL CHECK (mode IN ('passive','active')),
  status TEXT NOT NULL CHECK (status IN ('running','complete','cancelled','failed')),
  targets_checked INTEGER NOT NULL DEFAULT 0,
  findings_created INTEGER NOT NULL DEFAULT 0,
  error TEXT
);
CREATE INDEX idx_scan_runs_started ON scan_runs(started_at DESC);

CREATE TABLE findings (
  id TEXT PRIMARY KEY NOT NULL,
  check_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info','low','medium','high')),
  status TEXT NOT NULL CHECK (status IN ('open','acknowledged','false_positive')),
  scheme TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  path TEXT NOT NULL,
  exchange_id TEXT REFERENCES http_exchanges(id) ON DELETE SET NULL,
  evidence TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_findings_severity ON findings(severity, created_at DESC);
CREATE INDEX idx_findings_status ON findings(status, created_at DESC);
CREATE INDEX idx_findings_target ON findings(check_id, scheme, host, port, path);
