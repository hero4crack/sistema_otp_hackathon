import type { Client } from '@libsql/client';
import { getDbClient } from '../../db/client.js';
import { RateLimiter } from '../middleware/rate-limit.middleware.js';
import type { AnomalyHeuristicService } from './anomaly-heuristic.service.js';

export interface MaintenanceCleanupResult {
  rateLimiterRemoved: number;
  heuristicEventsRemoved: number;
  heuristicAlertsRemoved: number;
  expiredRevokedTokensRemoved: number;
  executedAt: string;
}

/**
 * Servicio local de mantenimiento y limpieza automática de memoria y registros vencidos.
 */
export class ApiMaintenanceService {
  private static readonly DEFAULT_INTERVAL_MS = 60 * 1000;
  private static readonly MIN_INTERVAL_MS = 50;
  private readonly db: Client;
  private readonly anomalyService?: AnomalyHeuristicService;
  private dbCleanupTimer: ReturnType<typeof setInterval> | null = null;
  private activeIntervalMs: number | null = null;

  constructor(options?: { db?: Client; anomalyService?: AnomalyHeuristicService }) {
    this.db = options?.db ?? getDbClient();
    this.anomalyService = options?.anomalyService;
  }

  /**
   * Resuelve el intervalo de limpieza automática desde parámetro explícito o `API_CLEANUP_INTERVAL_MS`.
   */
  static resolveCleanupIntervalMs(overrideMs?: number): number {
    if (overrideMs !== undefined) {
      if (Number.isFinite(overrideMs) && overrideMs > 0) {
        return Math.max(ApiMaintenanceService.MIN_INTERVAL_MS, Math.floor(overrideMs));
      }
      return ApiMaintenanceService.DEFAULT_INTERVAL_MS;
    }

    const rawEnv = process.env.API_CLEANUP_INTERVAL_MS?.trim();
    if (rawEnv) {
      const parsed = Number(rawEnv);
      if (Number.isFinite(parsed) && parsed > 0) {
        return Math.max(ApiMaintenanceService.MIN_INTERVAL_MS, Math.floor(parsed));
      }
    }

    return ApiMaintenanceService.DEFAULT_INTERVAL_MS;
  }

  private async deleteExpiredByCondition(
    selectSql: string,
    deleteSql: string,
    cutoffArg: string | number
  ): Promise<number> {
    const pendingCheck = await this.db.execute({
      sql: selectSql,
      args: [cutoffArg],
    });
    if (pendingCheck.rows.length === 0) {
      return 0;
    }

    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const result = await this.db.execute({
          sql: deleteSql,
          args: [cutoffArg],
        });
        return Number(result.rowsAffected ?? 0);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('SQLITE_BUSY') && attempt < 2) {
          await new Promise((resolve) => setTimeout(resolve, 30 * (attempt + 1)));
          continue;
        }
        throw err;
      }
    }

    return 0;
  }

  /**
   * Purga de SQLite los tokens revocados y retos biométricos/NFC cuyo tiempo de expiración ya venció.
   * Conserva registros sin fecha de expiración (`expires_at IS NULL`) o vigentes.
   * Verifica primero con lectura WAL para evitar bloqueos de escritura innecesarios.
   */
  async purgeExpiredRevokedTokens(now: Date = new Date()): Promise<number> {
    const nowIso = now.toISOString();
    const nowMs = now.getTime();

    const removedTokens = await this.deleteExpiredByCondition(
      `SELECT 1 FROM revoked_tokens WHERE expires_at IS NOT NULL AND expires_at <= ? LIMIT 1`,
      `DELETE FROM revoked_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?`,
      nowIso
    );

    await this.deleteExpiredByCondition(
      `SELECT 1 FROM biometric_challenges WHERE expires_at <= ? LIMIT 1`,
      `DELETE FROM biometric_challenges WHERE expires_at <= ?`,
      nowMs
    );

    await this.deleteExpiredByCondition(
      `SELECT 1 FROM nfc_challenges WHERE expires_at <= ? LIMIT 1`,
      `DELETE FROM nfc_challenges WHERE expires_at <= ?`,
      nowMs
    );

    return removedTokens;
  }

  /**
   * Ejecuta una pasada completa de limpieza en memoria (RateLimiter + heurística) y BD.
   */
  async runCleanup(now: Date = new Date()): Promise<MaintenanceCleanupResult> {
    const nowMs = now.getTime();
    const rateLimiterRemoved = RateLimiter.cleanup(nowMs);
    const heuristicStats = this.anomalyService?.prune(nowMs) ?? {
      removedEvents: 0,
      removedAlerts: 0,
    };
    const expiredRevokedTokensRemoved = await this.purgeExpiredRevokedTokens(now);

    return {
      rateLimiterRemoved,
      heuristicEventsRemoved: heuristicStats.removedEvents,
      heuristicAlertsRemoved: heuristicStats.removedAlerts,
      expiredRevokedTokensRemoved,
      executedAt: now.toISOString(),
    };
  }

  /**
   * Inicia limpieza periódica no bloqueante (`.unref()`) en memoria y SQLite.
   */
  start(intervalMs?: number): void {
    this.stop();
    const resolvedInterval = ApiMaintenanceService.resolveCleanupIntervalMs(intervalMs);
    this.activeIntervalMs = resolvedInterval;

    RateLimiter.startAutoCleanup(resolvedInterval);
    this.anomalyService?.startAutoCleanup(resolvedInterval);

    this.dbCleanupTimer = setInterval(() => {
      void this.purgeExpiredRevokedTokens().catch((err) => {
        console.error(
          'Error en limpieza periódica de revoked_tokens:',
          err instanceof Error ? err.message : String(err)
        );
      });
    }, resolvedInterval);
    this.dbCleanupTimer.unref?.();
  }

  /**
   * Detiene todos los temporizadores de limpieza automática.
   */
  stop(): void {
    if (this.dbCleanupTimer !== null) {
      clearInterval(this.dbCleanupTimer);
      this.dbCleanupTimer = null;
    }
    this.activeIntervalMs = null;
    RateLimiter.stopAutoCleanup();
    this.anomalyService?.stopAutoCleanup();
  }

  isRunning(): boolean {
    return this.dbCleanupTimer !== null;
  }

  getIntervalMs(): number | null {
    return this.activeIntervalMs;
  }
}
