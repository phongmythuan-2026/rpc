CREATE TABLE IF NOT EXISTS machines (
  machine_id TEXT PRIMARY KEY,
  machine_name TEXT NOT NULL,
  desired_state TEXT NOT NULL DEFAULT 'WAKE'
    CHECK (desired_state IN ('WAKE', 'SLEEP', 'HIBERNATE')),
  actual_state TEXT NOT NULL DEFAULT 'ONLINE'
    CHECK (actual_state IN ('ONLINE', 'SLEEPING', 'HIBERNATING', 'WAKING')),
  sleep_delay_sec INTEGER NOT NULL DEFAULT 15
    CHECK (sleep_delay_sec BETWEEN 5 AND 3600),
  last_seen TEXT,
  last_ack TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS command_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  machine_id TEXT NOT NULL,
  source TEXT NOT NULL,
  action TEXT NOT NULL,
  note TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (machine_id) REFERENCES machines(machine_id)
);

CREATE INDEX IF NOT EXISTS idx_command_logs_machine_created
  ON command_logs (machine_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_command_logs_created
  ON command_logs (created_at);

CREATE TABLE IF NOT EXISTS auth_attempts (
  address_hash TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL,
  window_started_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_settings (
  setting_key TEXT PRIMARY KEY,
  setting_value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
  token_hash TEXT PRIMARY KEY,
  expires_at TEXT NOT NULL,
  consumed_at TEXT
);

INSERT OR IGNORE INTO machines (
  machine_id, machine_name, desired_state, actual_state, sleep_delay_sec, updated_at
) VALUES (
  'win11-main', 'Windows 11 Workstation', 'WAKE', 'ONLINE', 15, datetime('now')
);
