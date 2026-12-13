ALTER TABLE project_metadata
  ADD COLUMN allow_private_targets INTEGER NOT NULL DEFAULT 0
  CHECK (allow_private_targets IN (0,1));

CREATE TABLE scope_rules (
  id TEXT PRIMARY KEY NOT NULL,
  pattern TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('include','exclude')),
  host TEXT NOT NULL,
  port INTEGER CHECK (port BETWEEN 1 AND 65535),
  wildcard INTEGER NOT NULL DEFAULT 0 CHECK (wildcard IN (0,1)),
  cidr_prefix INTEGER CHECK (cidr_prefix BETWEEN 0 AND 128),
  created_at TEXT NOT NULL,
  UNIQUE (kind, host, port, wildcard, cidr_prefix)
);
CREATE INDEX idx_scope_rules_kind ON scope_rules(kind);
