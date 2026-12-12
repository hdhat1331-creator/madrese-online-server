PRAGMA foreign_keys = ON;

ALTER TABLE users ADD COLUMN national_id_hash TEXT;
ALTER TABLE users ADD COLUMN optional_password_hash TEXT;
ALTER TABLE users ADD COLUMN optional_password_salt TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_national_id_hash
  ON users(national_id_hash) WHERE national_id_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS device_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  device_name TEXT NOT NULL DEFAULT 'دستگاه ناشناس',
  is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0,1)),
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_sessions_user_active
  ON device_sessions(user_id, revoked_at, expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_one_primary_device_per_user
  ON device_sessions(user_id) WHERE is_primary = 1 AND revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS whiteboards (
  room_id TEXT PRIMARY KEY REFERENCES rooms(id) ON DELETE CASCADE,
  content TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS student_login_attempts (
  national_id_hash TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  window_started_at TEXT NOT NULL,
  locked_until TEXT
);
