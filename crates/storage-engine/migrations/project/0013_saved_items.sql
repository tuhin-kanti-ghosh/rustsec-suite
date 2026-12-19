CREATE TABLE saved_requests (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL UNIQUE,
  scheme TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  method TEXT NOT NULL,
  origin_form TEXT NOT NULL,
  headers_json TEXT NOT NULL,
  body BLOB NOT NULL,
  auth_profile_id TEXT REFERENCES auth_profiles(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE intruder_attacks (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL UNIQUE,
  scheme TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  method TEXT NOT NULL,
  origin_form TEXT NOT NULL,
  headers_json TEXT NOT NULL,
  body BLOB NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('sniper','battering_ram','pitchfork','cluster_bomb')),
  payload_sets_json TEXT NOT NULL,
  auth_profile_id TEXT REFERENCES auth_profiles(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);
