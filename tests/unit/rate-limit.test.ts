import { describe, it, expect, beforeEach } from 'vitest';
import { RateLimiter } from '../../src/api/middleware/rate-limit.middleware.js';

describe('RateLimiter Middleware (Dual Usuario/IP + Backoff Progresivo)', () => {
  beforeEach(() => {
    RateLimiter.clearAll();
  });

  it('debe permitir intentos dentro del límite y bloquear cuando se exceda', () => {
    const testKey = 'test-client-ip';

    const r1 = RateLimiter.check(testKey, 3, 10000);
    expect(r1.allowed).toBe(true);
    expect(r1.remaining).toBe(2);

    const r2 = RateLimiter.check(testKey, 3, 10000);
    expect(r2.allowed).toBe(true);
    expect(r2.remaining).toBe(1);

    const r3 = RateLimiter.check(testKey, 3, 10000);
    expect(r3.allowed).toBe(true);
    expect(r3.remaining).toBe(0);

    // 4to intento debe ser bloqueado con penaltyLevel 1
    const r4 = RateLimiter.check(testKey, 3, 10000);
    expect(r4.allowed).toBe(false);
    expect(r4.remaining).toBe(0);
    expect(r4.penaltyLevel).toBe(1);
    expect(r4.retryAfterSeconds).toBe(10);

    // 5to intento escala el backoff exponencial (penaltyLevel 2 -> 20s)
    const r5 = RateLimiter.check(testKey, 3, 10000);
    expect(r5.allowed).toBe(false);
    expect(r5.penaltyLevel).toBe(2);
    expect(r5.retryAfterSeconds).toBe(20);
  });

  it('debe reiniciar el límite al llamar a reset()', () => {
    const testKey = 'reset-client';

    RateLimiter.check(testKey, 2, 10000);
    RateLimiter.check(testKey, 2, 10000);
    const blocked = RateLimiter.check(testKey, 2, 10000);
    expect(blocked.allowed).toBe(false);

    RateLimiter.reset(testKey);
    const afterReset = RateLimiter.check(testKey, 2, 10000);
    expect(afterReset.allowed).toBe(true);
  });

  it('debe bloquear por IP ante ataques distribuidos contra múltiples usuarios', () => {
    const attackerIp = '203.0.113.55';
    for (let i = 1; i <= 4; i++) {
      const ok = RateLimiter.checkRequestLimits({
        scope: 'verify',
        userId: `victim_${i}`,
        clientIp: attackerIp,
        maxUserAttempts: 5,
        maxIpAttempts: 4,
        windowMs: 60000,
      });
      expect(ok.allowed).toBe(true);
    }

    const ipBlocked = RateLimiter.checkRequestLimits({
      scope: 'verify',
      userId: 'victim_5',
      clientIp: attackerIp,
      maxUserAttempts: 5,
      maxIpAttempts: 4,
      windowMs: 60000,
    });
    expect(ipBlocked.allowed).toBe(false);
    expect(ipBlocked.blockedScope).toBe('ip');
    expect(ipBlocked.retryAfterSeconds).toBeGreaterThanOrEqual(60);
  });
});
