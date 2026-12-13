-- Madrese Online migration 0003
-- Adds one separate platform administrator and recoverable student archival.
-- Does NOT add a role to users and does NOT change student national-ID login.

PRAGMA foreign_keys = ON;

ALTER TABLE users ADD COLUMN deleted_at TEXT;
ALTER TABLE users ADD COLUMN deleted_by_platform_admin_id TEXT;

CREATE TABLE IF NOT EXISTS platform_admin_accounts (
  id TEXT PRIMARY KEY,
  account_type TEXT NOT NULL DEFAULT 'platform_admin'
    CHECK (account_type = 'platform_admin'),
  username TEXT NOT NULL COLLATE NOCASE UNIQUE
    CHECK (username = 'PlatformAdmin'),
  display_name TEXT NOT NULL
    CHECK (display_name = 'ادمین اصلی برنامه'),
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
  created_at TEXT NOT NULL,
  last_login_at TEXT
);

-- The constant account_type plus this index guarantees a single platform admin.
CREATE UNIQUE INDEX IF NOT EXISTS idx_single_platform_admin
  ON platform_admin_accounts(account_type);

CREATE TABLE IF NOT EXISTS platform_admin_sessions (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL
    REFERENCES platform_admin_accounts(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  device_name TEXT NOT NULL DEFAULT 'دستگاه ناشناس',
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_platform_admin_sessions_active
  ON platform_admin_sessions(account_id, revoked_at, expires_at);

-- Separate announcement storage keeps the platform account outside users,
-- while preserving the existing school announcement table and its FK rules.
CREATE TABLE IF NOT EXISTS platform_announcements (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  platform_admin_id TEXT NOT NULL
    REFERENCES platform_admin_accounts(id),
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_platform_announcements_created
  ON platform_announcements(created_at);

CREATE INDEX IF NOT EXISTS idx_users_archived_students
  ON users(role, deleted_at, is_active);
