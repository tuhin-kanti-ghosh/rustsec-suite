CREATE TABLE auth_profiles (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL UNIQUE,
  headers_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
