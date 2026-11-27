import type { IncomingMessage } from 'node:http';

export interface RateLimitEntry {
  attempts: number;
  resetAt: number;
  violations: number;
  staleAfter?: number;
}

export interface RateLimitCheckResult {
  allowed: boolean;
  remaining: number;
  resetAt: number;
  retryAfterSeconds: number;
  penaltyLevel: number;
}

export interface DualRateLimitResult {
  allowed: boolean;
  blockedScope?: 'user' | 'ip';
  remaining: number;
  resetAt: number;
  retryAfterSeconds: number;
  penaltyLevel: number;
}

export class RateLimiter {
  private static readonly MAX_BACKOFF_MS = 15 * 60 * 1000; // Tope de 15 minutos
  private static readonly MAX_ENTRIES = 10_000;
  private static readonly DEFAULT_CLEANUP_INTERVAL_MS = 60_000;
  private static attemptsMap = new Map<string, RateLimitEntry>();
  private static cleanupTimer: ReturnType<typeof setInterval> | null = null;

  /**
   * Extrae y normaliza la IP del cliente desde la petición HTTP.
   * Solo confía en `x-forwarded-for` si `TRUST_PROXY=true` está habilitada explícitamente.
   */
  static extractClientIp(req: IncomingMessage): string {
    const trustProxy = process.env.TRUST_PROXY === 'true';
    let rawIp = '';

    if (trustProxy) {
      const forwarded = req.headers['x-forwarded-for'];
      if (typeof forwarded === 'string' && forwarded.trim()) {
        rawIp = forwarded.split(',')[0].trim();
      } else if (Array.isArray(forwarded) && forwarded.length > 0) {
        rawIp = forwarded[0].trim();
      }
    }

    if (!rawIp) {
      rawIp = req.socket?.remoteAddress || 'unknown';
    }

    return rawIp.replace(/^::ffff:/, '');
  }

  private static evictIfFull(key: string, now: number): void {
    if (this.attemptsMap.has(key) || this.attemptsMap.size < RateLimiter.MAX_ENTRIES) {
      return;
    }

    // 1. Purgar primero todas las entradas totalmente expiradas (superado staleAfter)
    this.cleanup(now);
    if (this.attemptsMap.size < RateLimiter.MAX_ENTRIES) {
      return;
    }

    // 2. Desalojar entradas cuya ventana ya venció (solo en periodo de gracia) sin penalizaciones
    for (const [k, entry] of this.attemptsMap.entries()) {
      if (now > entry.resetAt && entry.violations === 0) {
        this.attemptsMap.delete(k);
        if (this.attemptsMap.size < RateLimiter.MAX_ENTRIES) return;
      }
    }

    // 3. Desalojar otras entradas fuera de ventana activa aunque tuvieran violaciones previas
    for (const [k, entry] of this.attemptsMap.entries()) {
      if (now > entry.resetAt) {
        this.attemptsMap.delete(k);
        if (this.attemptsMap.size < RateLimiter.MAX_ENTRIES) return;
      }
    }

    // 4. Desalojar entradas vigentes sin penalizaciones antes de tocar cuentas penalizadas
    for (const [k, entry] of this.attemptsMap.entries()) {
      if (entry.violations === 0) {
        this.attemptsMap.delete(k);
        if (this.attemptsMap.size < RateLimiter.MAX_ENTRIES) return;
      }
    }

    // 5. Último recurso: expulsar las entradas más antiguas para acotar memoria
    while (this.attemptsMap.size >= RateLimiter.MAX_ENTRIES) {
      const oldestKey = this.attemptsMap.keys().next().value;
      if (oldestKey === undefined) break;
      this.attemptsMap.delete(oldestKey);
    }
  }

  /**
   * Verifica y actualiza el conteo de intentos para una clave dada aplicando backoff progresivo.
   */
  static check(
    key: string,
    maxAttempts = 5,
    windowMs = 60000,
    now: number = Date.now()
  ): RateLimitCheckResult {
    this.evictIfFull(key, now);
    const entry = this.attemptsMap.get(key);

    if (!entry || now > entry.resetAt) {
      const resetAt = now + windowMs;
      const previousViolations = entry && now <= entry.resetAt + windowMs ? entry.violations : 0;
      this.attemptsMap.set(key, {
        attempts: 1,
        resetAt,
        violations: previousViolations,
        staleAfter: resetAt + windowMs,
      });
      return {
        allowed: true,
        remaining: Math.max(0, maxAttempts - 1),
        resetAt,
        retryAfterSeconds: 0,
        penaltyLevel: previousViolations,
      };
    }

    if (entry.attempts >= maxAttempts) {
      entry.violations += 1;
      const penaltyMs = Math.min(
        windowMs * Math.pow(2, entry.violations - 1),
        RateLimiter.MAX_BACKOFF_MS
      );
      entry.resetAt = now + penaltyMs;
      entry.staleAfter = entry.resetAt + windowMs;
      return {
        allowed: false,
        remaining: 0,
        resetAt: entry.resetAt,
        retryAfterSeconds: Math.max(1, Math.ceil(penaltyMs / 1000)),
        penaltyLevel: entry.violations,
      };
    }

    entry.attempts += 1;
    entry.staleAfter = Math.max(entry.staleAfter ?? 0, entry.resetAt + windowMs);
    return {
      allowed: true,
      remaining: Math.max(0, maxAttempts - entry.attempts),
      resetAt: entry.resetAt,
      retryAfterSeconds: 0,
      penaltyLevel: entry.violations,
    };
  }

  /**
   * Evalúa de forma conjunta límites por usuario y por IP de origen.
   */
  static checkRequestLimits(params: {
    scope: string;
    userId: string;
    clientIp: string;
    maxUserAttempts?: number;
    maxIpAttempts?: number;
    windowMs?: number;
  }): DualRateLimitResult {
    const maxUserAttempts = params.maxUserAttempts ?? 5;
    const maxIpAttempts = params.maxIpAttempts ?? 30;
    const windowMs = params.windowMs ?? 60000;

    const userKey = `${params.scope}:${params.userId}`;
    const ipKey = `${params.scope}:ip:${params.clientIp}`;

    const userCheck = this.check(userKey, maxUserAttempts, windowMs);
    if (!userCheck.allowed) {
      return {
        ...userCheck,
        blockedScope: 'user',
      };
    }

    const ipCheck = this.check(ipKey, maxIpAttempts, windowMs);
    if (!ipCheck.allowed) {
      return {
        ...ipCheck,
        blockedScope: 'ip',
      };
    }

    return {
      allowed: true,
      remaining: Math.min(userCheck.remaining, ipCheck.remaining),
      resetAt: Math.max(userCheck.resetAt, ipCheck.resetAt),
      retryAfterSeconds: 0,
      penaltyLevel: Math.max(userCheck.penaltyLevel, ipCheck.penaltyLevel),
    };
  }

  /**
   * Reinicia los intentos para una clave cuando la autenticación es exitosa.
   */
  static reset(key: string): void {
    this.attemptsMap.delete(key);
  }

  static resetRequestLimits(scope: string, userId: string, clientIp?: string): void {
    this.reset(`${scope}:${userId}`);
    if (clientIp) {
      this.reset(`${scope}:ip:${clientIp}`);
    }
  }

  /**
   * Limpia entradas expiradas de memoria y devuelve la cantidad eliminada.
   */
  static cleanup(now: number = Date.now()): number {
    let removed = 0;
    for (const [key, entry] of this.attemptsMap.entries()) {
      const expiry = entry.staleAfter ?? entry.resetAt;
      if (now > expiry) {
        this.attemptsMap.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  /**
   * Inicia limpieza periódica no bloqueante (`.unref()`) de entradas caducadas.
   */
  static startAutoCleanup(intervalMs: number = RateLimiter.DEFAULT_CLEANUP_INTERVAL_MS): void {
    this.stopAutoCleanup();
    const safeInterval = Math.max(50, Math.floor(intervalMs));
    this.cleanupTimer = setInterval(() => {
      RateLimiter.cleanup();
    }, safeInterval);
    this.cleanupTimer.unref?.();
  }

  /**
   * Detiene el temporizador periódico de limpieza (útil en apagado limpio y pruebas).
   */
  static stopAutoCleanup(): void {
    if (this.cleanupTimer !== null) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
  }

  static isAutoCleanupActive(): boolean {
    return this.cleanupTimer !== null;
  }

  static size(): number {
    return this.attemptsMap.size;
  }

  static getMaxEntries(): number {
    return RateLimiter.MAX_ENTRIES;
  }

  static clearAll(): void {
    this.attemptsMap.clear();
  }
}
