-- ============================================================================
-- Esquema SQL Dual: 100% Compatible con Turso (libSQL/SQLite) y MySQL 8.0+
-- Incluye: Instituciones, Usuarios, TOTP, Códigos de Respaldo, WebAuthn y Sesiones
-- ============================================================================

CREATE TABLE IF NOT EXISTS institutions (
  id VARCHAR(64) PRIMARY KEY,
  rif VARCHAR(32) NOT NULL UNIQUE,
  name VARCHAR(150) NOT NULL,
  rp_id VARCHAR(128) NOT NULL DEFAULT 'localhost',
  api_key_hash VARCHAR(128),
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS users (
  cedula VARCHAR(32) PRIMARY KEY,
  institution_id VARCHAR(64) NOT NULL,
  password_hash TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (institution_id) REFERENCES institutions(id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS user_totp (
  user_id VARCHAR(32) PRIMARY KEY,
  encrypted_secret TEXT NOT NULL,
  is_enabled INTEGER NOT NULL DEFAULT 0,
  last_used_step BIGINT,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(cedula) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS backup_codes (
  id VARCHAR(64) PRIMARY KEY,
  user_id VARCHAR(32) NOT NULL,
  code_hash VARCHAR(255) NOT NULL,
  used_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(cedula) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS biometric_credentials (
  user_id VARCHAR(32) NOT NULL,
  credential_id VARCHAR(255) NOT NULL,
  public_key_pem TEXT NOT NULL,
  type VARCHAR(32) NOT NULL,
  sign_count BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, credential_id),
  FOREIGN KEY (user_id) REFERENCES users(cedula) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS pending_registrations (
  cedula VARCHAR(32) PRIMARY KEY,
  password_hash TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS biometric_challenges (
  challenge_id VARCHAR(128) PRIMARY KEY,
  user_id VARCHAR(32) NOT NULL,
  nonce VARCHAR(255) NOT NULL,
  rp_id VARCHAR(128) NOT NULL,
  user_verification VARCHAR(32) NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  session_id VARCHAR(128) PRIMARY KEY,
  cedula VARCHAR(32) NOT NULL,
  institution_id VARCHAR(64) NOT NULL,
  auth_method VARCHAR(32) NOT NULL DEFAULT 'totp',
  expires_at BIGINT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (cedula) REFERENCES users(cedula) ON DELETE CASCADE,
  FOREIGN KEY (institution_id) REFERENCES institutions(id) ON DELETE CASCADE
);

-- Índices compatibles con ambos motores (ejecutar sobre esquema inicial)
CREATE INDEX idx_users_institution ON users(institution_id);
CREATE INDEX idx_backup_codes_user ON backup_codes(user_id);
CREATE INDEX idx_sessions_cedula ON sessions(cedula);
CREATE INDEX idx_sessions_institution ON sessions(institution_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);
CREATE INDEX idx_biometric_challenges_expires ON biometric_challenges(expires_at);
