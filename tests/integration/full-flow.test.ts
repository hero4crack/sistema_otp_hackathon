import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createTotpServer } from '../../src/api/server.js';
import { TotpRepository } from '../../src/db/totp.repository.js';
import { CryptoService } from '../../src/core/crypto.service.js';
import { TotpService } from '../../src/core/totp.service.js';
import { TotpEngine } from '../../motor-totp/index.js';
import { RateLimiter } from '../../src/api/middleware/rate-limit.middleware.js';

describe('Flujo de Integración Completo (Setup -> Activación -> Verificación -> Anti-Replay -> Backup)', () => {
  let server: Server;
  let baseUrl: string;
  let repository: TotpRepository;
  const testUserId = `integration_tester_${Date.now()}`;
  let capturedSecret: string;
  let backupCodes: string[];

  beforeAll(async () => {
    server = await createTotpServer();
    await new Promise<void>((resolve) => {
      server.listen(0, () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
    repository = new TotpRepository();
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  });

  it('1. Debe inicializar setup (/auth/2fa/setup) y generar QR y códigos de respaldo', async () => {
    const res = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, issuer: 'InnovaTestApp' }),
    });

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.success).toBe(true);
    expect(data.data.otpauthUrl).toContain('otpauth://totp/InnovaTestApp');
    expect(data.data.qrCodeDataUrl).toMatch(/^data:image\/png;base64,/);
    expect(data.data.backupCodes.length).toBe(8);

    capturedSecret = data.data.manualEntryKey;
    backupCodes = data.data.backupCodes;
  });

  it('2. Debe garantizar que el secreto en base de datos esté CIFRADO (Cero secretos en texto plano)', async () => {
    const record = await repository.getUserTotp(testUserId);
    expect(record).not.toBeNull();
    expect(record?.isEnabled).toBe(false);

    // El secreto almacenado NO debe ser igual a la clave en texto plano
    expect(record?.encryptedSecret).not.toBe(capturedSecret);
    expect(record?.encryptedSecret.split(':').length).toBe(3);

    // Descifrado verificado
    const decrypted = CryptoService.decrypt(record!.encryptedSecret);
    expect(decrypted).toBe(capturedSecret);
  });

  it('3. Debe rechazar verificación si el 2FA aún no ha sido activado', async () => {
    const token = TotpService.generateToken(capturedSecret);
    const res = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, token }),
    });

    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.valid).toBe(false);
    expect(data.reason).toBe('NOT_CONFIGURED');
  });

  it('4. Debe activar el 2FA al confirmar con un token válido (/auth/2fa/verify-setup) e impedir su reuso', async () => {
    const setupToken = TotpEngine.generateToken(capturedSecret, {
      step: TotpEngine.getCurrentStep() - 1,
    });
    const res = await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, token: setupToken }),
    });

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.success).toBe(true);

    const record = await repository.getUserTotp(testUserId);
    expect(record?.isEnabled).toBe(true);
    expect(record?.lastUsedStep).not.toBeNull();

    // Intentar reutilizar el mismo código de /verify-setup en /verify debe rechazarse por replay
    const reuseRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, token: setupToken }),
    });
    expect(reuseRes.status).toBe(400);
    const reuseData = await reuseRes.json();
    expect(reuseData.valid).toBe(false);
    expect(reuseData.reason).toBe('REPLAY_DETECTED');
  });

  it('5. Debe verificar con éxito el token en un inicio de sesión normal (/auth/2fa/verify)', async () => {
    const token = TotpService.generateToken(capturedSecret);
    const res = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, token }),
    });

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.valid).toBe(true);
  });

  it('6. Debe rechazar de inmediato un ataque de repetición (Replay Attack) con el mismo código', async () => {
    // Reutilizar el mismo token ya validado en el paso anterior dentro de la misma ventana
    const token = TotpService.generateToken(capturedSecret);
    const res = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, token }),
    });
    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.valid).toBe(false);
    expect(data.reason).toBe('REPLAY_DETECTED');
  });

  it('7. Debe permitir autenticación mediante código de respaldo de un solo uso', async () => {
    const codeToUse = backupCodes[0];

    const res1 = await fetch(`${baseUrl}/auth/2fa/verify-backup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, code: codeToUse }),
    });
    expect(res1.status).toBe(200);
    const data1 = await res1.json();
    expect(data1.valid).toBe(true);

    // Intentar reusar el mismo código de respaldo -> Rechazado
    const res2 = await fetch(`${baseUrl}/auth/2fa/verify-backup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, code: codeToUse }),
    });
    expect(res2.status).toBe(400);
    const data2 = await res2.json();
    expect(data2.valid).toBe(false);
    expect(data2.reason).toBe('INVALID_CODE');

    // Retrocompatibilidad: verificar consumo de código legacy SHA-256 de 64 hex sin salt
    const legacyCode = 'DEAF-BEEF';
    const { createHash } = await import('node:crypto');
    const legacyHash = createHash('sha256').update('deafbeef').digest('hex');
    await repository.saveBackupCodes([
      {
        id: `bc_legacy_${Date.now()}`,
        userId: testUserId,
        codeHash: legacyHash,
        usedAt: null,
      },
    ]);

    const legacyRes = await fetch(`${baseUrl}/auth/2fa/verify-backup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, code: legacyCode }),
    });
    expect(legacyRes.status).toBe(200);
    expect((await legacyRes.json()).valid).toBe(true);
  });

  it('8. Debe aplicar rate limiting ante múltiples intentos fallidos', async () => {
    const spamUserId = `spam_user_${Date.now()}`;
    await repository.saveUserTotp({
      userId: spamUserId,
      encryptedSecret: CryptoService.encrypt(TotpService.generateSecret()),
      isEnabled: true,
      lastUsedStep: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    // 5 intentos fallidos
    for (let i = 0; i < 5; i++) {
      await fetch(`${baseUrl}/auth/2fa/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: spamUserId, token: '000000' }),
      });
    }

    // 6to intento debe recibir 429 RATE_LIMITED
    const blockedRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: spamUserId, token: '000000' }),
    });
    expect(blockedRes.status).toBe(429);
    expect(Number(blockedRes.headers.get('retry-after'))).toBeGreaterThanOrEqual(60);
    const blockedData = await blockedRes.json();
    expect(blockedData.reason).toBe('RATE_LIMITED');
    expect(blockedData.penaltyLevel).toBe(1);
    expect(blockedData.blockedScope).toBe('user');
  });

  it('9. Debe exponer countdown TOTP del motor y cabeceras de seguridad HTTP', async () => {
    const countdownRes = await fetch(`${baseUrl}/auth/2fa/countdown`);
    expect(countdownRes.status).toBe(200);
    expect(countdownRes.headers.get('cache-control')).toBe('no-store');
    expect(countdownRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(countdownRes.headers.get('x-frame-options')).toBe('DENY');

    const countdown = await countdownRes.json();
    expect(countdown.period).toBe(30);
    expect(countdown.remainingSeconds).toBeGreaterThanOrEqual(1);
    expect(countdown.remainingSeconds).toBeLessThanOrEqual(30);

    const statusRes = await fetch(`${baseUrl}/auth/2fa/status?userId=${encodeURIComponent(testUserId)}`);
    expect(statusRes.status).toBe(200);
    const statusData = await statusRes.json();
    expect(statusData.isEnabled).toBe(true);
    expect(statusData.availableBackupCodes).toBe(7);
    expect(statusData.countdown.period).toBe(30);
  });

  it('10. Debe rechazar JSON malformado y entradas inválidas con HTTP 400', async () => {
    const badJsonRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{bad json',
    });
    expect(badJsonRes.status).toBe(400);
    const badJsonData = await badJsonRes.json();
    expect(badJsonData.error).toBe('INVALID_JSON');

    const missingFieldsRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: '   ', token: '' }),
    });
    expect(missingFieldsRes.status).toBe(400);
    const missingData = await missingFieldsRes.json();
    expect(missingData.error).toBe('INVALID_INPUT');
  });

  it('11. Debe rechazar payloads sobredimensionados (>128 KB) con HTTP 413', async () => {
    const oversizedUserId = 'a'.repeat(140 * 1024);
    const res = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: oversizedUserId }),
    });
    expect(res.status).toBe(413);
    const data = await res.json();
    expect(data.error).toBe('PAYLOAD_TOO_LARGE');
  });

  it('12. Debe servir la página adicional /api-key con HTML válido', async () => {
    const res = await fetch(`${baseUrl}/api-key`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/html');
    const html = await res.text();
    expect(html).toContain('API Key');
    expect(html).toContain('/auth/2fa/biometric/challenge');
  });

  it('13. Debe exponer telemetría anonimizada y puntaje de riesgo heurístico (protegido con x-admin-key)', async () => {
    const prevAdminKey = process.env.ADMIN_API_KEY;
    const testAdminKey = 'full-flow-admin-key-2026';
    process.env.ADMIN_API_KEY = testAdminKey;

    try {
      const deniedTelemetry = await fetch(`${baseUrl}/auth/2fa/security/telemetry`);
      expect(deniedTelemetry.status).toBe(403);

      const telemetryRes = await fetch(`${baseUrl}/auth/2fa/security/telemetry`, {
        headers: { 'x-admin-key': testAdminKey },
      });
      expect(telemetryRes.status).toBe(200);
      const telemetry = await telemetryRes.json();

      expect(telemetry.totalEvents).toBeGreaterThan(0);
      expect(telemetry.replayCount).toBeGreaterThanOrEqual(1);
      expect(telemetry.rateLimitedCount).toBeGreaterThanOrEqual(1);

      const riskRes = await fetch(
        `${baseUrl}/auth/2fa/security/risk?userId=${encodeURIComponent(testUserId)}`,
        {
          headers: { 'x-admin-key': testAdminKey },
        }
      );
      expect(riskRes.status).toBe(200);
      const riskData = await riskRes.json();
      expect(riskData.userHash).toHaveLength(12);
      expect(riskData.signals).toContain('REPLAY_ATTACK_PATTERN');
    } finally {
      if (prevAdminKey === undefined) {
        delete process.env.ADMIN_API_KEY;
      } else {
        process.env.ADMIN_API_KEY = prevAdminKey;
      }
    }
  });

  it('14. Debe rechazar con 409 TOTP_ALREADY_ENABLED si /auth/2fa/setup intenta sobrescribir cuenta activa', async () => {
    const beforeRecord = await repository.getUserTotp(testUserId);
    expect(beforeRecord?.isEnabled).toBe(true);

    const overwriteRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, issuer: 'AttackerApp' }),
    });

    expect(overwriteRes.status).toBe(409);
    const overwriteData = await overwriteRes.json();
    expect(overwriteData.success).toBe(false);
    expect(overwriteData.error).toBe('TOTP_ALREADY_ENABLED');

    const afterRecord = await repository.getUserTotp(testUserId);
    expect(afterRecord?.encryptedSecret).toBe(beforeRecord?.encryptedSecret);
  });

  it(
    '15. Debe aplicar rate limit a /setup y /verify-setup e ignorar x-forwarded-for sin TRUST_PROXY=true',
    { timeout: 15000 },
    async () => {
    const prevTrustProxy = process.env.TRUST_PROXY;
    delete process.env.TRUST_PROXY;
    RateLimiter.clearAll();

    try {
      const setupRateUser = `setup_rl_user_${Date.now()}`;
      for (let i = 0; i < 5; i++) {
        const res = await fetch(`${baseUrl}/auth/2fa/setup`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-forwarded-for': `198.51.100.${i + 1}`,
          },
          body: JSON.stringify({ userId: setupRateUser }),
        });
        expect(res.status).toBe(200);
      }

      const setupBlocked = await fetch(`${baseUrl}/auth/2fa/setup`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-forwarded-for': '203.0.113.250',
        },
        body: JSON.stringify({ userId: setupRateUser }),
      });
      expect(setupBlocked.status).toBe(429);
      const setupBlockedData = await setupBlocked.json();
      expect(setupBlockedData.reason).toBe('RATE_LIMITED');

      // También ignorar x-forwarded-for falso para evitar evasión del límite por IP (30 intentos/min)
      RateLimiter.clearAll();
      for (let i = 0; i < 30; i++) {
        const res = await fetch(`${baseUrl}/auth/2fa/setup`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-forwarded-for': `10.20.${Math.floor(i / 250)}.${(i % 250) + 1}`,
          },
          body: JSON.stringify({ userId: `ip_spray_user_${Date.now()}_${i}` }),
        });
        expect(res.status).toBe(200);
      }

      const ipBlocked = await fetch(`${baseUrl}/auth/2fa/setup`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-forwarded-for': '192.0.2.99',
        },
        body: JSON.stringify({ userId: `ip_spray_user_${Date.now()}_31` }),
      });
      expect(ipBlocked.status).toBe(429);
      const ipBlockedData = await ipBlocked.json();
      expect(ipBlockedData.reason).toBe('RATE_LIMITED');
      expect(ipBlockedData.blockedScope).toBe('ip');

      // Rate limit en /auth/2fa/verify-setup
      RateLimiter.clearAll();
      const verifySetupUser = `verify_setup_rl_${Date.now()}`;
      await fetch(`${baseUrl}/auth/2fa/setup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: verifySetupUser }),
      });

      for (let i = 0; i < 5; i++) {
        const res = await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId: verifySetupUser, token: '000000' }),
        });
        expect(res.status).toBe(400);
      }

      const verifySetupBlocked = await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: verifySetupUser, token: '000000' }),
      });
      expect(verifySetupBlocked.status).toBe(429);
      expect((await verifySetupBlocked.json()).reason).toBe('RATE_LIMITED');
    } finally {
      if (prevTrustProxy === undefined) delete process.env.TRUST_PROXY;
      else process.env.TRUST_PROXY = prevTrustProxy;
      RateLimiter.clearAll();
    }
  });

  it('16. Debe garantizar atomicidad en /auth/2fa/setup sin códigos de respaldo huérfanos al re-inicializar pendiente', async () => {
    const pendingUser = `pending_atomic_${Date.now()}`;

    const firstSetup = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: pendingUser }),
    });
    expect(firstSetup.status).toBe(200);
    const firstBackupCode = (await firstSetup.json()).data.backupCodes[0];

    // Re-inicializar setup mientras sigue pendiente reemplaza atómicamente los backup codes
    const secondSetup = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: pendingUser }),
    });
    expect(secondSetup.status).toBe(200);
    const secondData = await secondSetup.json();

    const storedCodes = await repository.getBackupCodes(pendingUser);
    expect(storedCodes).toHaveLength(8);
    expect(CryptoService.verifyBackupCode(firstBackupCode, storedCodes[0].codeHash)).toBe(false);
    expect(
      storedCodes.some((c) => CryptoService.verifyBackupCode(secondData.data.backupCodes[0], c.codeHash))
    ).toBe(true);
  });

  it('17. Debe exponer GET /health ligero con estado ok, uptimeSeconds entero y no-store', async () => {
    const res = await fetch(`${baseUrl}/health`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
    expect(res.headers.get('cache-control')).toBe('no-store');

    const data = await res.json();
    expect(data.status).toBe('ok');
    expect(Number.isInteger(data.uptimeSeconds)).toBe(true);
    expect(data.uptimeSeconds).toBeGreaterThanOrEqual(0);
  });

  it('18. Debe rechazar con 415 UNSUPPORTED_MEDIA_TYPE cuerpos POST sin application/json y aceptar vacíos o charset', async () => {
    // Cuerpo con text/plain debe devolver 415
    const textPlainRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: JSON.stringify({ userId: 'test_415' }),
    });
    expect(textPlainRes.status).toBe(415);
    expect(await textPlainRes.json()).toEqual({
      success: false,
      error: 'UNSUPPORTED_MEDIA_TYPE',
      message: 'Content-Type debe ser application/json',
    });

    // /scan-qr con form-urlencoded debe devolver 415
    const formScanQr = await fetch(`${baseUrl}/auth/2fa/scan-qr`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'imageDataUrl=data:image/png;base64,AA==',
    });
    expect(formScanQr.status).toBe(415);
    expect((await formScanQr.json()).error).toBe('UNSUPPORTED_MEDIA_TYPE');

    // /scan-ocr con application/json; charset=utf-8 debe operar normalmente
    const validOcr = await fetch(`${baseUrl}/auth/2fa/scan-ocr`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      body: JSON.stringify({ text: 'sin datos otp' }),
    });
    expect(validOcr.status).toBe(200);

    // Cuerpo vacío sin Content-Type NO debe devolver 415 (llega a validación de campos 400 INVALID_INPUT)
    const emptyBodyRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
    });
    expect(emptyBodyRes.status).toBe(400);
    expect((await emptyBodyRes.json()).error).toBe('INVALID_INPUT');
  });

  it('19. Debe prevenir carreras concurrentes anti-replay con el mismo código TOTP en /auth/2fa/verify', async () => {
    const raceUser = `race_verify_${Date.now()}`;
    const setupRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: raceUser }),
    });
    const secret = (await setupRes.json()).data.manualEntryKey;

    const setupToken = TotpEngine.generateToken(secret, {
      step: TotpEngine.getCurrentStep() - 1,
    });
    const actRes = await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: raceUser, token: setupToken }),
    });
    expect(actRes.status).toBe(200);

    const loginToken = TotpEngine.generateToken(secret);
    const [r1, r2] = await Promise.all([
      fetch(`${baseUrl}/auth/2fa/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: raceUser, token: loginToken }),
      }),
      fetch(`${baseUrl}/auth/2fa/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: raceUser, token: loginToken }),
      }),
    ]);

    const statuses = [r1.status, r2.status].sort();
    expect(statuses).toEqual([200, 400]);

    const bodies = await Promise.all([r1.json(), r2.json()]);
    const failed = bodies.find((b) => !b.valid);
    expect(failed?.reason).toBe('REPLAY_DETECTED');
  });
});
