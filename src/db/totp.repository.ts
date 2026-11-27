import { createHash, randomBytes } from 'node:crypto';
import type { Client } from '@libsql/client';
import { getDbClient } from './client.js';
import type { UserTotpRecord, BackupCodeRecord } from '../types/auth.types.js';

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

export class TotpRepository {
  constructor(private db: Client = getDbClient()) {}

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
    await this.db.execute({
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
  }

  async getUserTotp(userId: string): Promise<UserTotpRecord | null> {
    const result = await this.db.execute({
      sql: 'SELECT user_id, encrypted_secret, is_enabled, last_used_step, created_at, updated_at FROM user_totp WHERE user_id = ?',
      args: [userId],
    });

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
    const result = await this.db.execute({
      sql: 'UPDATE user_totp SET is_enabled = 1, updated_at = ? WHERE user_id = ?',
      args: [now, userId],
    });
    return result.rowsAffected > 0;
  }

  async disableTotp(userId: string): Promise<boolean> {
    const now = new Date().toISOString();
    const result = await this.db.execute({
      sql: 'UPDATE user_totp SET is_enabled = 0, updated_at = ? WHERE user_id = ?',
      args: [now, userId],
    });
    return result.rowsAffected > 0;
  }

  async updateLastUsedStep(userId: string, step: number): Promise<void> {
    const now = new Date().toISOString();
    await this.db.execute({
      sql: 'UPDATE user_totp SET last_used_step = ?, updated_at = ? WHERE user_id = ?',
      args: [step, now, userId],
    });
  }

  async saveBackupCodes(codes: BackupCodeRecord[]): Promise<void> {
    for (const code of codes) {
      await this.db.execute({
        sql: `INSERT OR REPLACE INTO backup_codes (id, user_id, code_hash, used_at)
              VALUES (?, ?, ?, ?)`,
        args: [code.id, code.userId, code.codeHash, code.usedAt],
      });
    }
  }

  async getBackupCodes(userId: string): Promise<BackupCodeRecord[]> {
    const result = await this.db.execute({
      sql: 'SELECT id, user_id, code_hash, used_at FROM backup_codes WHERE user_id = ?',
      args: [userId],
    });

    return result.rows.map((row) => ({
      id: String(row.id),
      userId: String(row.user_id),
      codeHash: String(row.code_hash),
      usedAt: row.used_at ? String(row.used_at) : null,
    }));
  }

  async consumeBackupCode(userId: string, codeHash: string): Promise<boolean> {
    const now = new Date().toISOString();
    const result = await this.db.execute({
      sql: `UPDATE backup_codes 
            SET used_at = ? 
            WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
      args: [now, userId, codeHash],
    });

    return result.rowsAffected > 0;
  }

  async deleteUserTotp(userId: string): Promise<boolean> {
    // backup_codes se eliminan automáticamente por ON DELETE CASCADE
    const result = await this.db.execute({
      sql: 'DELETE FROM user_totp WHERE user_id = ?',
      args: [userId],
    });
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

    await this.db.execute({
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
    });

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
}
