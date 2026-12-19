ALTER TABLE intruder_runs ADD COLUMN mode TEXT NOT NULL DEFAULT 'sniper'
  CHECK (mode IN ('sniper','battering_ram','pitchfork','cluster_bomb'));
ALTER TABLE intruder_results ADD COLUMN payloads TEXT;
