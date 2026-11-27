import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createTotpServer } from '../../src/api/server.js';
import { TotpRepository } from '../../src/db/totp.repository.js';
import { CryptoService } from '../../src/core/crypto.service.js';
import { TotpService } from '../../src/core/totp.service.js';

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

  it('4. Debe activar el 2FA al confirmar con un token válido (/auth/2fa/verify-setup)', async () => {
    const token = TotpService.generateToken(capturedSecret);
    const res = await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, token }),
    });

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.success).toBe(true);

    const record = await repository.getUserTotp(testUserId);
    expect(record?.isEnabled).toBe(true);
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

  it('13. Debe exponer telemetría anonimizada y puntaje de riesgo heurístico', async () => {
    const telemetryRes = await fetch(`${baseUrl}/auth/2fa/security/telemetry`);
    expect(telemetryRes.status).toBe(200);
    const telemetry = await telemetryRes.json();

    expect(telemetry.totalEvents).toBeGreaterThan(0);
    expect(telemetry.replayCount).toBeGreaterThanOrEqual(1);
    expect(telemetry.rateLimitedCount).toBeGreaterThanOrEqual(1);

    const riskRes = await fetch(`${baseUrl}/auth/2fa/security/risk?userId=${encodeURIComponent(testUserId)}`);
    expect(riskRes.status).toBe(200);
    const riskData = await riskRes.json();
    expect(riskData.userHash).toHaveLength(12);
    expect(riskData.signals).toContain('REPLAY_ATTACK_PATTERN');
  });
});
