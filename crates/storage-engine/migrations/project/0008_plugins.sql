CREATE TABLE plugins (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  hook TEXT NOT NULL CHECK (hook IN ('transform_request_headers')),
  filename TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  created_at TEXT NOT NULL,
  UNIQUE (hook, filename)
);
CREATE INDEX idx_plugins_hook ON plugins(hook, created_at ASC);
