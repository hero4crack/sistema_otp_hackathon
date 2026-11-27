-- ====================================================================
-- Esquema Base de Datos: Sistema TOTP (2FA) - RFC 6238
-- Módulo 1: Base de Datos (libSQL / Turso)
-- ====================================================================

CREATE TABLE IF NOT EXISTS user_totp (
  user_id TEXT PRIMARY KEY,
  encrypted_secret TEXT NOT NULL,
  is_enabled INTEGER NOT NULL DEFAULT 0,
  last_used_step INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS backup_codes (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (user_id) REFERENCES user_totp(user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_backup_codes_user_id ON backup_codes(user_id);
CREATE INDEX IF NOT EXISTS idx_user_totp_enabled ON user_totp(is_enabled);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  user_hash TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  outcome TEXT NOT NULL,
  risk_level TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti TEXT PRIMARY KEY,
  user_hash TEXT NOT NULL,
  reason TEXT NOT NULL,
  revoked_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT
);

CREATE TABLE IF NOT EXISTS revoked_users (
  user_hash TEXT PRIMARY KEY,
  revoked_before_epoch INTEGER NOT NULL,
  reason TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_hash ON audit_logs(user_hash);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_user_hash ON revoked_tokens(user_hash);
