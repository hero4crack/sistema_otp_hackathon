import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { createHash, createHmac } from 'node:crypto';
import { AnomalyHeuristicService } from '../../src/api/services/anomaly-heuristic.service.js';

describe('AnomalyHeuristicService — Detección Local de Anomalías (Soberana)', () => {
  let service: AnomalyHeuristicService;

  beforeEach(() => {
    service = new AnomalyHeuristicService();
  });

  afterEach(() => {
    service.stopAutoCleanup();
  });

  it('debe detectar ráfaga de fallos (BURST_FAILURES) y elevar el puntaje de riesgo', () => {
    const base = Date.now();
    service.analyzeAndRecord({ userId: 'alice', clientIp: '10.0.0.1', endpoint: '/verify', outcome: 'INVALID_TOKEN', timestamp: base });
    service.analyzeAndRecord({ userId: 'alice', clientIp: '10.0.0.1', endpoint: '/verify', outcome: 'INVALID_TOKEN', timestamp: base + 100 });
    const third = service.analyzeAndRecord({ userId: 'alice', clientIp: '10.0.0.1', endpoint: '/verify', outcome: 'INVALID_TOKEN', timestamp: base + 200 });

    expect(third.signals).toContain('BURST_FAILURES');
    expect(third.riskScore).toBeGreaterThanOrEqual(24);
  });

  it('debe detectar fuerza bruta distribuida desde múltiples IPs contra el mismo usuario', () => {
    const res1 = service.analyzeAndRecord({ userId: 'target@gob.ve', clientIp: '198.51.100.1', endpoint: '/verify', outcome: 'INVALID_TOKEN' });
    expect(res1.riskLevel).toBe('LOW');

    service.analyzeAndRecord({ userId: 'target@gob.ve', clientIp: '198.51.100.2', endpoint: '/verify', outcome: 'INVALID_TOKEN' });
    const res3 = service.analyzeAndRecord({ userId: 'target@gob.ve', clientIp: '198.51.100.3', endpoint: '/verify', outcome: 'INVALID_TOKEN' });

    expect(res3.signals).toContain('DISTRIBUTED_BRUTE_FORCE');
    expect(res3.signals).toContain('BURST_FAILURES');
    expect(['HIGH', 'CRITICAL']).toContain(res3.riskLevel);
  });

  it('debe detectar spray de usuarios desde una misma IP y patrón de Replay Attack', () => {
    const sprayIp = '192.0.2.99';
    for (let i = 1; i <= 4; i++) {
      service.analyzeAndRecord({
        userId: `user_${i}@gob.ve`,
        clientIp: sprayIp,
        endpoint: '/verify',
        outcome: 'INVALID_TOKEN',
      });
    }

    const sprayEval = service.evaluateActor('user_4@gob.ve', sprayIp);
    expect(sprayEval.signals).toContain('IP_USER_SPRAY');

    const replayEval = service.analyzeAndRecord({
      userId: 'user_4@gob.ve',
      clientIp: sprayIp,
      endpoint: '/verify',
      outcome: 'REPLAY_DETECTED',
    });
    expect(replayEval.signals).toContain('REPLAY_ATTACK_PATTERN');
    expect(replayEval.riskLevel).toBe('HIGH');

    // Dos fallos adicionales sobre el mismo usuario combinan BURST_FAILURES + HIGH_FAILURE_RATIO -> CRITICAL
    service.analyzeAndRecord({ userId: 'user_4@gob.ve', clientIp: sprayIp, endpoint: '/verify', outcome: 'INVALID_TOKEN' });
    const criticalEval = service.analyzeAndRecord({ userId: 'user_4@gob.ve', clientIp: sprayIp, endpoint: '/verify', outcome: 'RATE_LIMITED' });
    expect(criticalEval.signals).toContain('BURST_FAILURES');
    expect(criticalEval.signals).toContain('HIGH_FAILURE_RATIO');
    expect(criticalEval.riskLevel).toBe('CRITICAL');
  });

  it('debe anonimizar userId e IP en alertas y métricas de telemetría (Cero PII en texto claro)', () => {
    const sensitiveUser = 'ciudadano.secreto@mincyt.gob.ve';
    for (let i = 0; i < 4; i++) {
      service.analyzeAndRecord({
        userId: sensitiveUser,
        clientIp: `172.16.0.${i + 1}`,
        endpoint: '/verify',
        outcome: 'REPLAY_DETECTED',
      });
    }

    const summary = service.getTelemetrySummary();
    expect(summary.totalEvents).toBe(4);
    expect(summary.replayCount).toBe(4);
    expect(summary.recentAlerts.length).toBeGreaterThan(0);

    const serialized = JSON.stringify(summary);
    expect(serialized).not.toContain(sensitiveUser);
    expect(serialized).not.toContain('172.16.0.');
    expect(summary.recentAlerts[0].userHash).toHaveLength(12);
  });

  it('debe elevar alerta NFC_CLONE_RISK cuando se detecta clonación de llave física NFC', () => {
    const res = service.analyzeAndRecord({
      userId: 'nfc.user@gob.ve',
      clientIp: '10.10.10.5',
      endpoint: '/auth/2fa/nfc/verify',
      outcome: 'NFC_CLONE_DETECTED',
    });

    expect(res.signals).toContain('NFC_CLONE_RISK');
    expect(res.riskScore).toBeGreaterThanOrEqual(35);
    expect(['MEDIUM', 'HIGH', 'CRITICAL']).toContain(res.riskLevel);
  });

  it('debe podar eventos y alertas fuera de la ventana temporal y acotar la memoria máxima', () => {
    const bounded = new AnomalyHeuristicService({
      windowMs: 60_000,
      maxEvents: 5,
      maxAlerts: 2,
    });
    const t0 = 1_700_000_000_000;

    // Generar alertas altas con eventos antiguos (incluyendo uno fuera de orden)
    for (let i = 0; i < 6; i++) {
      bounded.analyzeAndRecord({
        userId: `old_user_${i % 2}`,
        clientIp: `10.0.0.${i + 1}`,
        endpoint: '/auth/2fa/verify',
        outcome: 'REPLAY_DETECTED',
        timestamp: t0 + (i === 5 ? 50 : i * 100),
      });
    }

    // Límite estricto de maxEvents y maxAlerts respetado en memoria
    let stats = bounded.getStats();
    expect(stats.eventsCount).toBeLessThanOrEqual(5);
    expect(stats.alertsCount).toBeLessThanOrEqual(2);

    // Avanzar más allá de windowMs (60_000ms) y ejecutar prune()
    const pruned = bounded.prune(t0 + 120_000);
    expect(pruned.removedEvents).toBeGreaterThan(0);
    expect(pruned.removedAlerts).toBeGreaterThan(0);

    stats = bounded.getStats();
    expect(stats.eventsCount).toBe(0);
    expect(stats.alertsCount).toBe(0);

    bounded.startAutoCleanup(50);
    expect(bounded.isAutoCleanupActive()).toBe(true);
    bounded.stopAutoCleanup();
    expect(bounded.isAutoCleanupActive()).toBe(false);
  });

  it('debe anonimizar con HMAC-SHA256 usando clave de entorno y fallar fuera de test sin AUDIT_LOG_HMAC_KEY', () => {
    const prevNodeEnv = process.env.NODE_ENV;
    const prevVitest = process.env.VITEST;
    const prevHmacKey = process.env.AUDIT_LOG_HMAC_KEY;

    try {
      process.env.AUDIT_LOG_HMAC_KEY = 'clave-secreta-auditoria-2026';
      const hmacHash = AnomalyHeuristicService.anonymizeIdentifier('Alice@Example.com');
      const plainSha = createHash('sha256').update('alice@example.com').digest('hex').slice(0, 12);
      const expectedHmac = createHmac('sha256', 'clave-secreta-auditoria-2026')
        .update('alice@example.com')
        .digest('hex')
        .slice(0, 12);

      expect(hmacHash).toBe(expectedHmac);
      expect(hmacHash).not.toBe(plainSha);

      process.env.AUDIT_LOG_HMAC_KEY = 'otra-clave-distinta-2026';
      expect(AnomalyHeuristicService.anonymizeIdentifier('Alice@Example.com')).not.toBe(hmacHash);

      delete process.env.AUDIT_LOG_HMAC_KEY;
      delete process.env.VITEST;
      process.env.NODE_ENV = 'production';
      expect(() => AnomalyHeuristicService.validateAuditHmacKey()).toThrow(/AUDIT_LOG_HMAC_KEY/);
      expect(() => AnomalyHeuristicService.anonymizeIdentifier('alice')).toThrow(
        /AUDIT_LOG_HMAC_KEY/
      );
      expect(() => new AnomalyHeuristicService()).toThrow(/AUDIT_LOG_HMAC_KEY/);
    } finally {
      if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prevNodeEnv;

      if (prevVitest === undefined) delete process.env.VITEST;
      else process.env.VITEST = prevVitest;

      if (prevHmacKey === undefined) delete process.env.AUDIT_LOG_HMAC_KEY;
      else process.env.AUDIT_LOG_HMAC_KEY = prevHmacKey;
    }
  });
});
