import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createTotpServer } from '../../src/api/server.js';
import { TotpEngine } from '../../motor-totp/index.js';
import { RateLimiter } from '../../src/api/middleware/rate-limit.middleware.js';

describe('Pruebas de Integración: Auditoría Persistente SQLite y Revocación Administrativa', () => {
  let server: Server;
  let baseUrl: string;
  const adminUserId = `audit.user.${Date.now()}@mincyt.gob.ve`;
  let userSecret = '';
  let sessionJwt = '';

  beforeAll(async () => {
    server = await createTotpServer();
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address() as AddressInfo;
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    delete process.env.ADMIN_API_KEY;
    RateLimiter.clearAll();
    if (server) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('1. Debe registrar eventos anonimizados en SQLite (audit_logs) tras autenticación fallida y exitosa', async () => {
    const setupRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, issuer: 'SoberaniaAudit' }),
    });
    const setupData = await setupRes.json();
    userSecret = setupData.data.manualEntryKey;

    const firstToken = TotpEngine.generateToken(userSecret);
    await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, token: firstToken }),
    });

    // Generar evento fallido y luego verificación válida con paso distinto
    await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, token: '000000' }),
    });

    // Verificación válida con firstToken y luego replay del mismo token -> REPLAY_DETECTED (400)
    const okVerifyRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, token: firstToken }),
    });
    expect(okVerifyRes.status).toBe(200);

    const replayRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, token: firstToken }),
    });
    expect(replayRes.status).toBe(400);

    const auditRes = await fetch(`${baseUrl}/auth/2fa/admin/audit-logs?limit=20`);
    expect(auditRes.status).toBe(200);
    const auditData = await auditRes.json();
    expect(auditData.success).toBe(true);
    expect(auditData.summary.totalLogs).toBeGreaterThanOrEqual(2);
    expect(auditData.logs.length).toBeGreaterThanOrEqual(2);

    // Verificar cero PII en los logs persistidos
    const serialized = JSON.stringify(auditData.logs);
    expect(serialized).not.toContain(adminUserId);
    expect(auditData.logs[0].userHash).toHaveLength(12);
    expect(auditData.logs[0].ipHash).toHaveLength(12);
  });

  it('2. Debe listar cuentas con identificador enmascarado en /admin/users', async () => {
    const usersRes = await fetch(`${baseUrl}/auth/2fa/admin/users?limit=20`);
    expect(usersRes.status).toBe(200);
    const usersData = await usersRes.json();
    expect(usersData.success).toBe(true);
    expect(usersData.total).toBeGreaterThanOrEqual(1);

    const serialized = JSON.stringify(usersData.users);
    expect(serialized).not.toContain(adminUserId);
    expect(usersData.users.some((u: { userPreview: string }) => u.userPreview.includes('***'))).toBe(
      true
    );
  });

  it('3. Debe revocar un JWT específico por jti (/admin/revoke-token) e invalidarlo en /token/verify', async () => {
    const setupRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, issuer: 'SoberaniaAudit' }),
    });
    const setupData = await setupRes.json();
    userSecret = setupData.data.manualEntryKey;
    const backupCode = setupData.data.backupCodes[0];
    const activateToken = TotpEngine.generateToken(userSecret);

    await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, token: activateToken }),
    });

    const loginRes = await fetch(`${baseUrl}/auth/2fa/verify-backup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, code: backupCode }),
    });
    expect(loginRes.status).toBe(200);
    const loginData = await loginRes.json();
    sessionJwt = loginData.sessionToken;

    const beforeRevoke = await fetch(`${baseUrl}/auth/2fa/token/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: sessionJwt }),
    });
    expect(beforeRevoke.status).toBe(200);

    const revokeRes = await fetch(`${baseUrl}/auth/2fa/admin/revoke-token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: sessionJwt, reason: 'TEST_REVOKE' }),
    });
    expect(revokeRes.status).toBe(200);

    const afterRevoke = await fetch(`${baseUrl}/auth/2fa/token/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: sessionJwt }),
    });
    expect(afterRevoke.status).toBe(401);
    const afterData = await afterRevoke.json();
    expect(afterData.valid).toBe(false);
    expect(afterData.reason).toBe('TOKEN_REVOKED');
  });

  it('4. Debe revocar usuario (/admin/revoke-user), desactivar su 2FA e invalidar sus JWT previos', async () => {
    const setupRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, issuer: 'SoberaniaAudit' }),
    });
    const setupData = await setupRes.json();
    const secret = setupData.data.manualEntryKey;
    await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, token: TotpEngine.generateToken(secret) }),
    });

    const loginRes = await fetch(`${baseUrl}/auth/2fa/verify-backup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, code: setupData.data.backupCodes[1] }),
    });
    const { sessionToken } = await loginRes.json();

    const revokeUserRes = await fetch(`${baseUrl}/auth/2fa/admin/revoke-user`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId }),
    });
    expect(revokeUserRes.status).toBe(200);
    const revokeData = await revokeUserRes.json();
    expect(revokeData.disabled).toBe(true);
    expect(revokeData.sessionsRevoked).toBe(true);

    const statusRes = await fetch(`${baseUrl}/auth/2fa/status?userId=${encodeURIComponent(adminUserId)}`);
    const statusData = await statusRes.json();
    expect(statusData.isEnabled).toBe(false);

    const verifyTokenRes = await fetch(`${baseUrl}/auth/2fa/token/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: sessionToken }),
    });
    expect(verifyTokenRes.status).toBe(401);
    expect((await verifyTokenRes.json()).reason).toBe('TOKEN_REVOKED');
  });

  it('5. Debe exigir cabecera x-admin-key cuando ADMIN_API_KEY está definida en el entorno', async () => {
    process.env.ADMIN_API_KEY = 'clave-secreta-admin-2026';

    const denied = await fetch(`${baseUrl}/auth/2fa/admin/audit-logs`);
    expect(denied.status).toBe(403);

    const allowed = await fetch(`${baseUrl}/auth/2fa/admin/audit-logs`, {
      headers: { 'x-admin-key': 'clave-secreta-admin-2026' },
    });
    expect(allowed.status).toBe(200);
  });
});
