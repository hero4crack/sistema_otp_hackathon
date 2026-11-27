import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import type { IncomingMessage } from 'node:http';
import { RateLimiter } from '../../src/api/middleware/rate-limit.middleware.js';

describe('RateLimiter Middleware (Dual Usuario/IP + Backoff Progresivo)', () => {
  let prevTrustProxy: string | undefined;

  beforeEach(() => {
    prevTrustProxy = process.env.TRUST_PROXY;
    delete process.env.TRUST_PROXY;
    RateLimiter.clearAll();
  });

  afterEach(() => {
    RateLimiter.stopAutoCleanup();
    if (prevTrustProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = prevTrustProxy;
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

  it('debe ignorar x-forwarded-for por defecto sin TRUST_PROXY=true y usar socket.remoteAddress', () => {
    const fakeReq = {
      headers: { 'x-forwarded-for': '203.0.113.99, 10.0.0.1' },
      socket: { remoteAddress: '::ffff:192.168.1.50' },
    } as unknown as IncomingMessage;

    expect(RateLimiter.extractClientIp(fakeReq)).toBe('192.168.1.50');

    process.env.TRUST_PROXY = 'false';
    expect(RateLimiter.extractClientIp(fakeReq)).toBe('192.168.1.50');
  });

  it('debe leer x-forwarded-for únicamente cuando TRUST_PROXY=true', () => {
    process.env.TRUST_PROXY = 'true';
    const proxiedReq = {
      headers: { 'x-forwarded-for': '198.51.100.77, 10.0.0.1' },
      socket: { remoteAddress: '127.0.0.1' },
    } as unknown as IncomingMessage;

    expect(RateLimiter.extractClientIp(proxiedReq)).toBe('198.51.100.77');

    const directReq = {
      headers: {},
      socket: { remoteAddress: '::ffff:127.0.0.1' },
    } as unknown as IncomingMessage;
    expect(RateLimiter.extractClientIp(directReq)).toBe('127.0.0.1');
  });

  it('debe limpiar entradas expiradas mediante cleanup(now) conservando las vigentes', () => {
    const t0 = 1_700_000_000_000;
    RateLimiter.check('expired_key_1', 5, 1000, t0);
    RateLimiter.check('expired_key_2', 5, 1000, t0);
    RateLimiter.check('active_key', 5, 60_000, t0);

    expect(RateLimiter.size()).toBe(3);

    // Aún en periodo de gracia (staleAfter = resetAt + windowMs = t0 + 2000)
    expect(RateLimiter.cleanup(t0 + 1500)).toBe(0);
    expect(RateLimiter.size()).toBe(3);

    // Superado staleAfter para expired_key_1 y expired_key_2 (t0 + 2500 > t0 + 2000)
    const removed = RateLimiter.cleanup(t0 + 2500);
    expect(removed).toBe(2);
    expect(RateLimiter.size()).toBe(1);
  });

  it('debe iniciar y detener el temporizador periódico de limpieza sin bloquear', async () => {
    expect(RateLimiter.isAutoCleanupActive()).toBe(false);
    RateLimiter.startAutoCleanup(50);
    expect(RateLimiter.isAutoCleanupActive()).toBe(true);

    RateLimiter.check('auto_expire_key', 5, 10, Date.now() - 1000);
    expect(RateLimiter.size()).toBe(1);

    await new Promise((resolve) => setTimeout(resolve, 90));
    expect(RateLimiter.size()).toBe(0);

    RateLimiter.stopAutoCleanup();
    expect(RateLimiter.isAutoCleanupActive()).toBe(false);
  });

  it('debe priorizar la limpieza de entradas expiradas y no penalizadas antes de desalojar entradas activas', () => {
    const maxEntries = RateLimiter.getMaxEntries();
    const t0 = 1_700_000_000_000;

    // 1. Crear una entrada activamente penalizada (violations = 1)
    for (let i = 0; i < 6; i++) {
      RateLimiter.check('penalized_attacker', 5, 60_000, t0);
    }

    // 2. Llenar con entradas expiradas (window=1000ms -> staleAfter=t0+2000) hasta alcanzar MAX_ENTRIES
    for (let i = 0; i < maxEntries - 2; i++) {
      RateLimiter.check(`old_entry_${i}`, 5, 1000, t0);
    }

    // 3. Agregar una entrada vigente no penalizada
    RateLimiter.check('fresh_user', 5, 60_000, t0 + 10_000);
    expect(RateLimiter.size()).toBe(maxEntries);

    // 4. Al insertar una nueva clave en t0 + 10_000, debe purgar primero las expiradas y preservar la penalizada
    RateLimiter.check('new_user_after_evict', 5, 60_000, t0 + 10_000);
    expect(RateLimiter.size()).toBe(3);

    // La entrada penalizada sigue bloqueada
    const stillPenalized = RateLimiter.check('penalized_attacker', 5, 60_000, t0 + 10_000);
    expect(stillPenalized.allowed).toBe(false);
    expect(stillPenalized.penaltyLevel).toBeGreaterThanOrEqual(2);

    // Ahora probar desalojo cuando NO hay entradas totalmente expiradas (solo periodo de gracia vs penalizada)
    RateLimiter.clearAll();
    for (let i = 0; i < 6; i++) {
      RateLimiter.check('penalized_keep', 5, 60_000, t0);
    }
    // Entradas en periodo de gracia (resetAt = t0 + 1000, staleAfter = t0 + 2000; evaluamos en t0 + 1500)
    for (let i = 0; i < maxEntries - 1; i++) {
      RateLimiter.check(`grace_entry_${i}`, 5, 1000, t0);
    }
    expect(RateLimiter.size()).toBe(maxEntries);

    // Insertar otra entrada en t0 + 1500 -> desaloja grace_entry_* sin tocar penalized_keep
    RateLimiter.check('overflow_trigger', 5, 60_000, t0 + 1500);
    expect(RateLimiter.size()).toBe(maxEntries);
    const keepCheck = RateLimiter.check('penalized_keep', 5, 60_000, t0 + 1500);
    expect(keepCheck.allowed).toBe(false);
  });
});
