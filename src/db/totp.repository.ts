import { createHash, randomBytes } from 'node:crypto';
import type { Client, Transaction } from '@libsql/client';
import { getDbClient } from './client.js';
import type { UserTotpRecord, BackupCodeRecord } from '../types/auth.types.js';
import type {
  BiometricChallenge,
  BiometricCredentialRecord,
  NfcChallenge,
  NfcPhysicalKey,
} from '../../motor-totp/types.js';

export interface AuditLogRecord {
  id: string;
  userHash: string;
  ipHash: string;
  endpoint: string;
  outcome: string;
  riskLevel: string;
  createdAt: string;
}

export interface AdminUserSummary {
  userHash: string;
  userPreview: string;
  isEnabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export class TotpAlreadyEnabledError extends Error {
  constructor(userId: string) {
    super(`El 2FA ya está activo para el usuario ${userId}`);
    this.name = 'TotpAlreadyEnabledError';
  }
}

export class TotpRepository {
  constructor(private db: Client = getDbClient()) {}

  private async withBusyRetry<T>(operation: () => Promise<T>, maxRetries = 12): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      try {
        return await operation();
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('SQLITE_BUSY') && attempt < maxRetries) {
          const baseDelay = Math.min(200, 20 * Math.pow(1.5, attempt));
          const jitter = Math.floor(Math.random() * 25);
          await new Promise((resolve) => setTimeout(resolve, baseDelay + jitter));
          continue;
        }
        throw err;
      }
    }
  }

  private async withWriteTransaction<T>(fn: (tx: Transaction) => Promise<T>): Promise<T> {
    return this.withBusyRetry(async () => {
      const tx = await this.db.transaction('write');
      let committed = false;
      try {
        const result = await fn(tx);
        await tx.commit();
        committed = true;
        return result;
      } catch (err) {
        if (!committed) {
          try {
            await tx.rollback();
          } catch {
            // Ignorar error secundario durante rollback
          }
        }
        throw err;
      } finally {
        try {
          if (!tx.closed) {
            tx.close();
          }
        } catch {
          // Ignorar si la transacción ya fue cerrada
        }
      }
    });
  }

  static hashIdentifier(raw: string): string {
    return createHash('sha256').update(raw.trim().toLowerCase()).digest('hex').slice(0, 12);
  }

  private static maskIdentifier(raw: string): string {
    const trimmed = raw.trim();
    const atIndex = trimmed.indexOf('@');
    if (atIndex > 0) {
      const local = trimmed.slice(0, atIndex);
      const domain = trimmed.slice(atIndex);
      const visible = local.slice(0, Math.min(2, local.length));
      return `${visible}***${domain}`;
    }
    if (trimmed.length <= 4) {
      return `${trimmed[0] ?? '*'}***`;
    }
    return `${trimmed.slice(0, 3)}***${trimmed.slice(-2)}`;
  }

  async saveUserTotp(record: UserTotpRecord): Promise<void> {
    await this.withBusyRetry(() =>
      this.db.execute({
        sql: `INSERT OR REPLACE INTO user_totp 
              (user_id, encrypted_secret, is_enabled, last_used_step, created_at, updated_at)
              VALUES (?, ?, ?, ?, ?, ?)`,
        args: [
          record.userId,
          record.encryptedSecret,
          record.isEnabled ? 1 : 0,
          record.lastUsedStep,
          record.createdAt,
          record.updatedAt,
        ],
      })
    );
  }

  async getUserTotp(userId: string): Promise<UserTotpRecord | null> {
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: 'SELECT user_id, encrypted_secret, is_enabled, last_used_step, created_at, updated_at FROM user_totp WHERE user_id = ?',
        args: [userId],
      })
    );

    if (result.rows.length === 0) {
      return null;
    }

    const row = result.rows[0];
    return {
      userId: String(row.user_id),
      encryptedSecret: String(row.encrypted_secret),
      isEnabled: Boolean(row.is_enabled),
      lastUsedStep: row.last_used_step !== null ? Number(row.last_used_step) : null,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  async enableTotp(userId: string): Promise<boolean> {
    const now = new Date().toISOString();
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: 'UPDATE user_totp SET is_enabled = 1, updated_at = ? WHERE user_id = ?',
        args: [now, userId],
      })
    );
    return result.rowsAffected > 0;
  }

  async disableTotp(userId: string): Promise<boolean> {
    const now = new Date().toISOString();
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: 'UPDATE user_totp SET is_enabled = 0, updated_at = ? WHERE user_id = ?',
        args: [now, userId],
      })
    );
    return result.rowsAffected > 0;
  }

  async updateLastUsedStep(userId: string, step: number): Promise<void> {
    const now = new Date().toISOString();
    await this.withBusyRetry(() =>
      this.db.execute({
        sql: 'UPDATE user_totp SET last_used_step = ?, updated_at = ? WHERE user_id = ?',
        args: [step, now, userId],
      })
    );
  }

  /**
   * Activa el 2FA y registra el paso TOTP inicial en una sola operación atómica anti-replay.
   */
  async activateTotpWithStep(userId: string, verifiedStep?: number): Promise<boolean> {
    const now = new Date().toISOString();
    const result = await this.withBusyRetry(() =>
      verifiedStep !== undefined
        ? this.db.execute({
            sql: `UPDATE user_totp
                  SET is_enabled = 1, last_used_step = ?, updated_at = ?
                  WHERE user_id = ? AND (last_used_step IS NULL OR last_used_step < ?)`,
            args: [verifiedStep, now, userId, verifiedStep],
          })
        : this.db.execute({
            sql: 'UPDATE user_totp SET is_enabled = 1, updated_at = ? WHERE user_id = ? AND is_enabled = 0',
            args: [now, userId],
          })
    );
    return result.rowsAffected > 0;
  }

  /**
   * Avanza atómicamente `last_used_step` solo si el nuevo paso es estrictamente mayor.
   */
  async advanceLastUsedStep(userId: string, newStep: number): Promise<boolean> {
    const now = new Date().toISOString();
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: `UPDATE user_totp
              SET last_used_step = ?, updated_at = ?
              WHERE user_id = ? AND is_enabled = 1 AND (last_used_step IS NULL OR last_used_step < ?)`,
        args: [newStep, now, userId, newStep],
      })
    );
    return result.rowsAffected > 0;
  }

  async saveBackupCodes(codes: BackupCodeRecord[]): Promise<void> {
    await this.withWriteTransaction(async (tx) => {
      for (const code of codes) {
        await tx.execute({
          sql: `INSERT OR REPLACE INTO backup_codes (id, user_id, code_hash, used_at)
                VALUES (?, ?, ?, ?)`,
          args: [code.id, code.userId, code.codeHash, code.usedAt],
        });
      }
    });
  }

  async getBackupCodes(userId: string): Promise<BackupCodeRecord[]> {
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: 'SELECT id, user_id, code_hash, used_at FROM backup_codes WHERE user_id = ?',
        args: [userId],
      })
    );

    return result.rows.map((row) => ({
      id: String(row.id),
      userId: String(row.user_id),
      codeHash: String(row.code_hash),
      usedAt: row.used_at ? String(row.used_at) : null,
    }));
  }

  async consumeBackupCode(userId: string, codeHash: string): Promise<boolean> {
    const now = new Date().toISOString();
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: `UPDATE backup_codes 
              SET used_at = ? 
              WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
        args: [now, userId, codeHash],
      })
    );

    return result.rowsAffected > 0;
  }

  async deleteUserTotp(userId: string): Promise<boolean> {
    // backup_codes se eliminan automáticamente por ON DELETE CASCADE
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: 'DELETE FROM user_totp WHERE user_id = ?',
        args: [userId],
      })
    );
    return result.rowsAffected > 0;
  }

  async saveAuditLog(entry: {
    id?: string;
    userHash: string;
    ipHash: string;
    endpoint: string;
    outcome: string;
    riskLevel: string;
    createdAt?: string;
  }): Promise<AuditLogRecord> {
    const record: AuditLogRecord = {
      id: entry.id || `aud_${randomBytes(8).toString('hex')}`,
      userHash: entry.userHash,
      ipHash: entry.ipHash,
      endpoint: entry.endpoint,
      outcome: entry.outcome,
      riskLevel: entry.riskLevel,
      createdAt: entry.createdAt || new Date().toISOString(),
    };

    await this.withBusyRetry(() =>
      this.db.execute({
        sql: `INSERT INTO audit_logs (id, user_hash, ip_hash, endpoint, outcome, risk_level, created_at)
              VALUES (?, ?, ?, ?, ?, ?, ?)`,
        args: [
          record.id,
          record.userHash,
          record.ipHash,
          record.endpoint,
          record.outcome,
          record.riskLevel,
          record.createdAt,
        ],
      })
    );

    return record;
  }

  async getAuditLogs(limit = 50): Promise<AuditLogRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const result = await this.db.execute({
      sql: `SELECT id, user_hash, ip_hash, endpoint, outcome, risk_level, created_at
            FROM audit_logs
            ORDER BY created_at DESC, rowid DESC
            LIMIT ?`,
      args: [safeLimit],
    });

    return result.rows.map((row) => ({
      id: String(row.id),
      userHash: String(row.user_hash),
      ipHash: String(row.ip_hash),
      endpoint: String(row.endpoint),
      outcome: String(row.outcome),
      riskLevel: String(row.risk_level),
      createdAt: String(row.created_at),
    }));
  }

  async getAuditSummary(): Promise<{
    totalLogs: number;
    revokedTokensCount: number;
    byOutcome: Record<string, number>;
    byRiskLevel: Record<string, number>;
  }> {
    const [countRes, outcomeRes, riskRes, revokedRes] = await Promise.all([
      this.db.execute('SELECT COUNT(*) AS total FROM audit_logs'),
      this.db.execute('SELECT outcome, COUNT(*) AS cnt FROM audit_logs GROUP BY outcome'),
      this.db.execute('SELECT risk_level, COUNT(*) AS cnt FROM audit_logs GROUP BY risk_level'),
      this.db.execute('SELECT COUNT(*) AS total FROM revoked_tokens'),
    ]);

    const byOutcome: Record<string, number> = {};
    for (const row of outcomeRes.rows) {
      byOutcome[String(row.outcome)] = Number(row.cnt);
    }

    const byRiskLevel: Record<string, number> = {};
    for (const row of riskRes.rows) {
      byRiskLevel[String(row.risk_level)] = Number(row.cnt);
    }

    return {
      totalLogs: Number(countRes.rows[0]?.total ?? 0),
      revokedTokensCount: Number(revokedRes.rows[0]?.total ?? 0),
      byOutcome,
      byRiskLevel,
    };
  }

  async listUsersSummary(limit = 50): Promise<AdminUserSummary[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const result = await this.db.execute({
      sql: `SELECT user_id, is_enabled, created_at, updated_at
            FROM user_totp
            ORDER BY updated_at DESC
            LIMIT ?`,
      args: [safeLimit],
    });

    return result.rows.map((row) => {
      const rawUserId = String(row.user_id);
      return {
        userHash: TotpRepository.hashIdentifier(rawUserId),
        userPreview: TotpRepository.maskIdentifier(rawUserId),
        isEnabled: Boolean(row.is_enabled),
        createdAt: String(row.created_at),
        updatedAt: String(row.updated_at),
      };
    });
  }

  async revokeToken(entry: {
    jti: string;
    userHash: string;
    reason?: string;
    expiresAt?: string | null;
  }): Promise<void> {
    const now = new Date().toISOString();
    await this.db.execute({
      sql: `INSERT OR REPLACE INTO revoked_tokens (jti, user_hash, reason, revoked_at, expires_at)
            VALUES (?, ?, ?, ?, ?)`,
      args: [entry.jti, entry.userHash, entry.reason || 'ADMIN_REVOKED', now, entry.expiresAt ?? null],
    });
  }

  async revokeUserSessions(userId: string, reason = 'ADMIN_USER_REVOKED'): Promise<void> {
    const userHash = TotpRepository.hashIdentifier(userId);
    const nowSec = Math.floor(Date.now() / 1000);
    const nowIso = new Date().toISOString();
    await this.db.execute({
      sql: `INSERT OR REPLACE INTO revoked_users (user_hash, revoked_before_epoch, reason, updated_at)
            VALUES (?, ?, ?, ?)`,
      args: [userHash, nowSec, reason, nowIso],
    });
  }

  async isSessionRevoked(jti: string, userId: string, issuedAtEpoch: number): Promise<boolean> {
    const tokenRes = await this.db.execute({
      sql: 'SELECT 1 FROM revoked_tokens WHERE jti = ? LIMIT 1',
      args: [jti],
    });
    if (tokenRes.rows.length > 0) {
      return true;
    }

    const userHash = TotpRepository.hashIdentifier(userId);
    const userRes = await this.db.execute({
      sql: 'SELECT revoked_before_epoch FROM revoked_users WHERE user_hash = ? LIMIT 1',
      args: [userHash],
    });
    if (userRes.rows.length > 0) {
      const revokedBefore = Number(userRes.rows[0].revoked_before_epoch);
      if (issuedAtEpoch <= revokedBefore) {
        return true;
      }
    }

    return false;
  }

  /**
   * Guarda la configuración TOTP y reemplaza los códigos de respaldo en una sola transacción atómica.
   * Rechaza atómicamente si el usuario ya tiene 2FA habilitado (`is_enabled = 1`).
   */
  async saveTotpSetupTransactional(
    record: UserTotpRecord,
    backupCodes: BackupCodeRecord[]
  ): Promise<void> {
    await this.withWriteTransaction(async (tx) => {
      const existing = await tx.execute({
        sql: 'SELECT is_enabled FROM user_totp WHERE user_id = ? LIMIT 1',
        args: [record.userId],
      });
      if (existing.rows.length > 0 && Boolean(existing.rows[0].is_enabled)) {
        throw new TotpAlreadyEnabledError(record.userId);
      }

      await tx.execute({
        sql: `INSERT OR REPLACE INTO user_totp
              (user_id, encrypted_secret, is_enabled, last_used_step, created_at, updated_at)
              VALUES (?, ?, ?, ?, ?, ?)`,
        args: [
          record.userId,
          record.encryptedSecret,
          record.isEnabled ? 1 : 0,
          record.lastUsedStep,
          record.createdAt,
          record.updatedAt,
        ],
      });

      await tx.execute({
        sql: 'DELETE FROM backup_codes WHERE user_id = ?',
        args: [record.userId],
      });

      for (const code of backupCodes) {
        await tx.execute({
          sql: `INSERT INTO backup_codes (id, user_id, code_hash, used_at)
                VALUES (?, ?, ?, ?)`,
          args: [code.id, code.userId, code.codeHash, code.usedAt],
        });
      }
    });
  }

  // ===================== PERSISTENCIA BIOMÉTRICA =====================

  async saveBiometricCredential(record: BiometricCredentialRecord): Promise<void> {
    await this.withBusyRetry(() =>
      this.db.execute({
        sql: `INSERT OR REPLACE INTO biometric_credentials
              (user_id, credential_id, public_key_pem, type, sign_count, created_at)
              VALUES (?, ?, ?, ?, ?, ?)`,
        args: [
          record.userId,
          record.credentialId,
          record.publicKeyPem,
          record.type,
          record.signCount ?? 0,
          record.createdAt,
        ],
      })
    );
  }

  async getBiometricCredentials(userId: string): Promise<BiometricCredentialRecord[]> {
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: `SELECT user_id, credential_id, public_key_pem, type, sign_count, created_at
              FROM biometric_credentials
              WHERE user_id = ?`,
        args: [userId],
      })
    );

    return result.rows.map((row) => ({
      userId: String(row.user_id),
      credentialId: String(row.credential_id),
      publicKeyPem: String(row.public_key_pem),
      type: String(row.type) as BiometricCredentialRecord['type'],
      signCount: row.sign_count !== null && row.sign_count !== undefined ? Number(row.sign_count) : 0,
      createdAt: String(row.created_at),
    }));
  }

  async updateBiometricSignCount(
    userId: string,
    credentialId: string,
    signCount: number
  ): Promise<void> {
    await this.withBusyRetry(() =>
      this.db.execute({
        sql: `UPDATE biometric_credentials
              SET sign_count = ?
              WHERE user_id = ? AND credential_id = ?`,
        args: [signCount, userId, credentialId],
      })
    );
  }

  async saveBiometricChallenge(challenge: BiometricChallenge): Promise<void> {
    await this.withBusyRetry(() =>
      this.db.execute({
        sql: `INSERT OR REPLACE INTO biometric_challenges
              (challenge_id, user_id, nonce, rp_id, user_verification, created_at, expires_at)
              VALUES (?, ?, ?, ?, ?, ?, ?)`,
        args: [
          challenge.challengeId,
          challenge.userId,
          challenge.nonce,
          challenge.rpId,
          challenge.userVerification,
          challenge.createdAt,
          challenge.expiresAt,
        ],
      })
    );
  }

  async consumeBiometricChallenge(challengeId: string): Promise<BiometricChallenge | null> {
    return this.withWriteTransaction(async (tx) => {
      const result = await tx.execute({
        sql: `SELECT challenge_id, user_id, nonce, rp_id, user_verification, created_at, expires_at
              FROM biometric_challenges
              WHERE challenge_id = ?
              LIMIT 1`,
        args: [challengeId],
      });

      if (result.rows.length === 0) {
        return null;
      }

      const row = result.rows[0];
      await tx.execute({
        sql: 'DELETE FROM biometric_challenges WHERE challenge_id = ?',
        args: [challengeId],
      });

      return {
        challengeId: String(row.challenge_id),
        userId: String(row.user_id),
        nonce: String(row.nonce),
        rpId: String(row.rp_id),
        userVerification: 'required',
        createdAt: Number(row.created_at),
        expiresAt: Number(row.expires_at),
      };
    });
  }

  // ===================== PERSISTENCIA DE LLAVES Y RETOS NFC =====================

  async saveNfcKey(key: NfcPhysicalKey): Promise<void> {
    await this.withBusyRetry(() =>
      this.db.execute({
        sql: `INSERT OR REPLACE INTO nfc_keys
              (id, user_id, name, nfc_uid, credential_id, public_key_pem, counter, transports, created_at, last_used_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        args: [
          key.id,
          key.userId,
          key.name,
          key.nfcUid,
          key.credentialId,
          key.publicKeyPem || '',
          key.counter,
          JSON.stringify(key.transports),
          key.createdAt,
          key.lastUsedAt ?? null,
        ],
      })
    );
  }

  private static parseJsonArraySafe<T extends unknown[]>(raw: unknown, fallback: T): T {
    try {
      const parsed = JSON.parse(String(raw));
      return Array.isArray(parsed) ? (parsed as T) : fallback;
    } catch {
      return fallback;
    }
  }

  async getNfcKeys(userId: string): Promise<NfcPhysicalKey[]> {
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: `SELECT id, user_id, name, nfc_uid, credential_id, public_key_pem, counter, transports, created_at, last_used_at
              FROM nfc_keys
              WHERE user_id = ?
              ORDER BY created_at ASC`,
        args: [userId],
      })
    );

    return result.rows.map((row) => ({
      id: String(row.id),
      userId: String(row.user_id),
      name: String(row.name),
      nfcUid: String(row.nfc_uid),
      credentialId: String(row.credential_id),
      publicKeyPem: String(row.public_key_pem),
      counter: Number(row.counter),
      transports: TotpRepository.parseJsonArraySafe<NfcPhysicalKey['transports']>(row.transports, [
        'nfc',
      ]),
      createdAt: String(row.created_at),
      ...(row.last_used_at ? { lastUsedAt: String(row.last_used_at) } : {}),
    }));
  }

  async deleteNfcKey(userId: string, keyId: string): Promise<boolean> {
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: 'DELETE FROM nfc_keys WHERE user_id = ? AND id = ?',
        args: [userId, keyId],
      })
    );
    return result.rowsAffected > 0;
  }

  async saveNfcChallenge(challenge: NfcChallenge): Promise<void> {
    await this.withBusyRetry(() =>
      this.db.execute({
        sql: `INSERT OR REPLACE INTO nfc_challenges
              (challenge_id, user_id, nonce, allow_credential_ids, transports, user_verification, created_at, expires_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        args: [
          challenge.challengeId,
          challenge.userId,
          challenge.nonce,
          JSON.stringify(challenge.allowCredentialIds),
          JSON.stringify(challenge.transports),
          challenge.userVerification,
          challenge.createdAt,
          challenge.expiresAt,
        ],
      })
    );
  }

  async peekNfcChallenge(challengeId: string): Promise<NfcChallenge | null> {
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: `SELECT challenge_id, user_id, nonce, allow_credential_ids, transports, user_verification, created_at, expires_at
              FROM nfc_challenges
              WHERE challenge_id = ?
              LIMIT 1`,
        args: [challengeId],
      })
    );
    if (result.rows.length === 0) return null;
    const row = result.rows[0];
    return {
      challengeId: String(row.challenge_id),
      userId: String(row.user_id),
      nonce: String(row.nonce),
      allowCredentialIds: JSON.parse(String(row.allow_credential_ids)) as string[],
      transports: JSON.parse(String(row.transports)) as NfcChallenge['transports'],
      userVerification: String(row.user_verification) as NfcChallenge['userVerification'],
      createdAt: Number(row.created_at),
      expiresAt: Number(row.expires_at),
    };
  }

  async consumeNfcChallenge(challengeId: string): Promise<NfcChallenge | null> {
    return this.withWriteTransaction(async (tx) => {
      const result = await tx.execute({
        sql: `SELECT challenge_id, user_id, nonce, allow_credential_ids, transports, user_verification, created_at, expires_at
              FROM nfc_challenges
              WHERE challenge_id = ?
              LIMIT 1`,
        args: [challengeId],
      });

      if (result.rows.length === 0) {
        return null;
      }

      const row = result.rows[0];
      await tx.execute({
        sql: 'DELETE FROM nfc_challenges WHERE challenge_id = ?',
        args: [challengeId],
      });

      return {
        challengeId: String(row.challenge_id),
        userId: String(row.user_id),
        nonce: String(row.nonce),
        allowCredentialIds: TotpRepository.parseJsonArraySafe<string[]>(
          row.allow_credential_ids,
          []
        ),
        transports: TotpRepository.parseJsonArraySafe<['nfc']>(row.transports, ['nfc']),
        userVerification: 'required',
        createdAt: Number(row.created_at),
        expiresAt: Number(row.expires_at),
      };
    });
  }

  /**
   * Avanza atómicamente el contador monotónico NFC solo si el nuevo contador es estrictamente mayor.
   */
  async advanceNfcKeyCounter(
    userId: string,
    keyId: string,
    newCounter: number,
    lastUsedAt: string
  ): Promise<boolean> {
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: `UPDATE nfc_keys
              SET counter = ?, last_used_at = ?
              WHERE id = ? AND user_id = ? AND counter < ?`,
        args: [newCounter, lastUsedAt, keyId, userId, newCounter],
      })
    );
    return result.rowsAffected > 0;
  }

  // ===================== USUARIOS (CÉDULA + CONTRASEÑA) Y SESIONES =====================

  async countUsers(): Promise<number> {
    const result = await this.withBusyRetry(() =>
      this.db.execute('SELECT COUNT(*) AS total FROM users')
    );
    return Number(result.rows[0]?.total ?? 0);
  }

  async getUserByCedula(
    cedula: string
  ): Promise<{ cedula: string; passwordHash: string; createdAt: string; updatedAt: string } | null> {
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: `SELECT cedula, password_hash, created_at, updated_at
              FROM users
              WHERE cedula = ?
              LIMIT 1`,
        args: [cedula],
      })
    );
    if (result.rows.length === 0) return null;
    const row = result.rows[0];
    return {
      cedula: String(row.cedula),
      passwordHash: String(row.password_hash),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  async savePendingRegistration(
    cedula: string,
    passwordHash: string,
    expiresAt: number
  ): Promise<void> {
    await this.withBusyRetry(() =>
      this.db.execute({
        sql: `INSERT OR REPLACE INTO pending_registrations (cedula, password_hash, expires_at, created_at)
              VALUES (?, ?, ?, datetime('now'))`,
        args: [cedula, passwordHash, expiresAt],
      })
    );
  }

  async getPendingRegistration(
    cedula: string
  ): Promise<{ cedula: string; passwordHash: string; expiresAt: number } | null> {
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: `SELECT cedula, password_hash, expires_at
              FROM pending_registrations
              WHERE cedula = ?
              LIMIT 1`,
        args: [cedula],
      })
    );
    if (result.rows.length === 0) return null;
    const row = result.rows[0];
    return {
      cedula: String(row.cedula),
      passwordHash: String(row.password_hash),
      expiresAt: Number(row.expires_at),
    };
  }

  async finalizeUserRegistration(cedula: string, passwordHash: string): Promise<void> {
    await this.withWriteTransaction(async (tx) => {
      await tx.execute({
        sql: `INSERT INTO users (cedula, password_hash, created_at, updated_at)
              VALUES (?, ?, datetime('now'), datetime('now'))`,
        args: [cedula, passwordHash],
      });
      await tx.execute({
        sql: `DELETE FROM pending_registrations WHERE cedula = ?`,
        args: [cedula],
      });
    });
  }

  async createSession(cedula: string, ttlSeconds = 3600): Promise<{
    sessionId: string;
    cedula: string;
    expiresAt: number;
  }> {
    const sessionId = randomBytes(32).toString('base64url');
    const expiresAt = Date.now() + ttlSeconds * 1000;
    await this.withBusyRetry(() =>
      this.db.execute({
        sql: `INSERT INTO sessions (session_id, cedula, expires_at, created_at)
              VALUES (?, ?, ?, datetime('now'))`,
        args: [sessionId, cedula, expiresAt],
      })
    );
    return { sessionId, cedula, expiresAt };
  }

  async getSession(sessionId: string): Promise<{
    sessionId: string;
    cedula: string;
    expiresAt: number;
  } | null> {
    const result = await this.withBusyRetry(() =>
      this.db.execute({
        sql: `SELECT session_id, cedula, expires_at
              FROM sessions
              WHERE session_id = ?
              LIMIT 1`,
        args: [sessionId],
      })
    );
    if (result.rows.length === 0) return null;
    const row = result.rows[0];
    const expiresAt = Number(row.expires_at);
    if (Date.now() > expiresAt) {
      await this.deleteSession(sessionId);
      return null;
    }
    return {
      sessionId: String(row.session_id),
      cedula: String(row.cedula),
      expiresAt,
    };
  }

  async deleteSession(sessionId: string): Promise<void> {
    await this.withBusyRetry(() =>
      this.db.execute({
        sql: `DELETE FROM sessions WHERE session_id = ?`,
        args: [sessionId],
      })
    );
  }
}
