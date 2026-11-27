import type { IncomingMessage } from 'node:http';

export interface RateLimitEntry {
  attempts: number;
  resetAt: number;
  violations: number;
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
  private static attemptsMap = new Map<string, RateLimitEntry>();

  /**
   * Extrae y normaliza la IP del cliente desde la petición HTTP.
   */
  static extractClientIp(req: IncomingMessage): string {
    const forwarded = req.headers['x-forwarded-for'];
    let rawIp = '';
    if (typeof forwarded === 'string' && forwarded.trim()) {
      rawIp = forwarded.split(',')[0].trim();
    } else if (Array.isArray(forwarded) && forwarded.length > 0) {
      rawIp = forwarded[0].trim();
    } else {
      rawIp = req.socket?.remoteAddress || 'unknown';
    }
    return rawIp.replace(/^::ffff:/, '');
  }

  /**
   * Verifica y actualiza el conteo de intentos para una clave dada aplicando backoff progresivo.
   */
  static check(
    key: string,
    maxAttempts = 5,
    windowMs = 60000
  ): RateLimitCheckResult {
    const now = Date.now();
    const entry = this.attemptsMap.get(key);

    if (!entry || now > entry.resetAt) {
      const resetAt = now + windowMs;
      const previousViolations = entry && now <= entry.resetAt + windowMs ? entry.violations : 0;
      this.attemptsMap.set(key, {
        attempts: 1,
        resetAt,
        violations: previousViolations,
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
      return {
        allowed: false,
        remaining: 0,
        resetAt: entry.resetAt,
        retryAfterSeconds: Math.max(1, Math.ceil(penaltyMs / 1000)),
        penaltyLevel: entry.violations,
      };
    }

    entry.attempts += 1;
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
   * Limpia entradas expiradas de memoria.
   */
  static cleanup(): void {
    const now = Date.now();
    for (const [key, entry] of this.attemptsMap.entries()) {
      if (now > entry.resetAt) {
        this.attemptsMap.delete(key);
      }
    }
  }

  static clearAll(): void {
    this.attemptsMap.clear();
  }
}
