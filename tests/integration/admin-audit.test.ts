import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createTotpServer } from '../../src/api/server.js';
import { TotpEngine } from '../../motor-totp/index.js';
import { RateLimiter } from '../../src/api/middleware/rate-limit.middleware.js';
import { TotpRepository } from '../../src/db/totp.repository.js';
import { getDbClient } from '../../src/db/client.js';
import { ApiMaintenanceService } from '../../src/api/services/maintenance.service.js';

describe('Pruebas de Integración: Auditoría Persistente SQLite, Seguridad Admin y CORS', () => {
  let server: Server;
  let baseUrl: string;
  const adminApiKey = 'clave-secreta-admin-2026';
  const adminUserId = `audit.user.${Date.now()}@mincyt.gob.ve`;
  let userSecret = '';
  let sessionJwt = '';
  let prevAdminKey: string | undefined;
  let prevAllowInsecureAdmin: string | undefined;
  let prevCorsAllowedOrigins: string | undefined;

  beforeAll(async () => {
    prevAdminKey = process.env.ADMIN_API_KEY;
    prevAllowInsecureAdmin = process.env.ALLOW_INSECURE_ADMIN;
    prevCorsAllowedOrigins = process.env.CORS_ALLOWED_ORIGINS;
    process.env.ADMIN_API_KEY = adminApiKey;
    delete process.env.ALLOW_INSECURE_ADMIN;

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
    if (prevAdminKey === undefined) delete process.env.ADMIN_API_KEY;
    else process.env.ADMIN_API_KEY = prevAdminKey;

    if (prevAllowInsecureAdmin === undefined) delete process.env.ALLOW_INSECURE_ADMIN;
    else process.env.ALLOW_INSECURE_ADMIN = prevAllowInsecureAdmin;

    if (prevCorsAllowedOrigins === undefined) delete process.env.CORS_ALLOWED_ORIGINS;
    else process.env.CORS_ALLOWED_ORIGINS = prevCorsAllowedOrigins;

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

    const firstToken = TotpEngine.generateToken(userSecret, {
      step: TotpEngine.getCurrentStep() - 1,
    });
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

    const loginToken = TotpEngine.generateToken(userSecret);
    // Verificación válida con loginToken y luego replay del mismo token -> REPLAY_DETECTED (400)
    const okVerifyRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, token: loginToken }),
    });
    expect(okVerifyRes.status).toBe(200);

    const replayRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminUserId, token: loginToken }),
    });
    expect(replayRes.status).toBe(400);

    const auditRes = await fetch(`${baseUrl}/auth/2fa/admin/audit-logs?limit=20`, {
      headers: { 'x-admin-key': adminApiKey },
    });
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
    const usersRes = await fetch(`${baseUrl}/auth/2fa/admin/users?limit=20`, {
      headers: { 'x-admin-key': adminApiKey },
    });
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
    const revokeTokenUserId = `audit.revoke.jwt.${Date.now()}@mincyt.gob.ve`;
    const setupRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: revokeTokenUserId, issuer: 'SoberaniaAudit' }),
    });
    const setupData = await setupRes.json();
    userSecret = setupData.data.manualEntryKey;
    const backupCode = setupData.data.backupCodes[0];
    const activateToken = TotpEngine.generateToken(userSecret, {
      step: TotpEngine.getCurrentStep() - 1,
    });

    await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: revokeTokenUserId, token: activateToken }),
    });

    const loginRes = await fetch(`${baseUrl}/auth/2fa/verify-backup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: revokeTokenUserId, code: backupCode }),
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
      headers: {
        'Content-Type': 'application/json',
        'x-admin-key': adminApiKey,
      },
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
    const revokeUserTargetId = `audit.revoke.user.${Date.now()}@mincyt.gob.ve`;
    const setupRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: revokeUserTargetId, issuer: 'SoberaniaAudit' }),
    });
    const setupData = await setupRes.json();
    const secret = setupData.data.manualEntryKey;
    await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: revokeUserTargetId,
        token: TotpEngine.generateToken(secret, { step: TotpEngine.getCurrentStep() - 1 }),
      }),
    });

    const loginRes = await fetch(`${baseUrl}/auth/2fa/verify-backup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: revokeUserTargetId, code: setupData.data.backupCodes[1] }),
    });
    const { sessionToken } = await loginRes.json();

    const revokeUserRes = await fetch(`${baseUrl}/auth/2fa/admin/revoke-user`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-admin-key': adminApiKey,
      },
      body: JSON.stringify({ userId: revokeUserTargetId }),
    });
    expect(revokeUserRes.status).toBe(200);
    const revokeData = await revokeUserRes.json();
    expect(revokeData.disabled).toBe(true);
    expect(revokeData.sessionsRevoked).toBe(true);

    const statusRes = await fetch(
      `${baseUrl}/auth/2fa/status?userId=${encodeURIComponent(revokeUserTargetId)}`
    );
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

  it('5. Debe rechazar con 403 ADMIN_UNAUTHORIZED cuando ADMIN_API_KEY no está configurada o está vacía', async () => {
    delete process.env.ADMIN_API_KEY;
    delete process.env.ALLOW_INSECURE_ADMIN;

    try {
      const protectedEndpoints: Array<{ path: string; method: 'GET' | 'POST'; body?: string }> = [
        { path: '/auth/2fa/admin/audit-logs', method: 'GET' },
        { path: '/auth/2fa/admin/users', method: 'GET' },
        {
          path: '/auth/2fa/admin/revoke-token',
          method: 'POST',
          body: JSON.stringify({ jti: 'fake-jti' }),
        },
        {
          path: '/auth/2fa/admin/revoke-user',
          method: 'POST',
          body: JSON.stringify({ userId: adminUserId }),
        },
        { path: '/auth/2fa/security/telemetry', method: 'GET' },
        {
          path: `/auth/2fa/security/risk?userId=${encodeURIComponent(adminUserId)}`,
          method: 'GET',
        },
      ];

      for (const endpoint of protectedEndpoints) {
        const res = await fetch(`${baseUrl}${endpoint.path}`, {
          method: endpoint.method,
          headers: endpoint.body ? { 'Content-Type': 'application/json' } : undefined,
          body: endpoint.body,
        });
        expect(res.status).toBe(403);
        const data = await res.json();
        expect(data.success).toBe(false);
        expect(data.error).toBe('ADMIN_UNAUTHORIZED');
      }

      process.env.ADMIN_API_KEY = '   ';
      const emptyKeyRes = await fetch(`${baseUrl}/auth/2fa/security/telemetry`);
      expect(emptyKeyRes.status).toBe(403);
      expect((await emptyKeyRes.json()).error).toBe('ADMIN_UNAUTHORIZED');
    } finally {
      process.env.ADMIN_API_KEY = adminApiKey;
    }
  });

  it('6. Debe rechazar clave incorrecta (403) y permitir clave válida (200) en /admin/* y /security/*', async () => {
    process.env.ADMIN_API_KEY = adminApiKey;

    const endpoints = [
      '/auth/2fa/admin/audit-logs',
      '/auth/2fa/admin/users',
      '/auth/2fa/security/telemetry',
      `/auth/2fa/security/risk?userId=${encodeURIComponent(adminUserId)}`,
    ];

    const sameLengthWrongKey = 'x'.repeat(adminApiKey.length);

    for (const path of endpoints) {
      const missingHeader = await fetch(`${baseUrl}${path}`);
      expect(missingHeader.status).toBe(403);

      const wrongLen = await fetch(`${baseUrl}${path}`, {
        headers: { 'x-admin-key': 'corta' },
      });
      expect(wrongLen.status).toBe(403);

      const wrongSameLen = await fetch(`${baseUrl}${path}`, {
        headers: { 'x-admin-key': sameLengthWrongKey },
      });
      expect(wrongSameLen.status).toBe(403);

      const allowed = await fetch(`${baseUrl}${path}`, {
        headers: { 'x-admin-key': adminApiKey },
      });
      expect(allowed.status).toBe(200);
    }
  });

  it('7. Debe restringir CORS sin wildcard * y reflejar solo orígenes permitidos en CORS_ALLOWED_ORIGINS con Vary: Origin', async () => {
    delete process.env.CORS_ALLOWED_ORIGINS;

    try {
      // Sin CORS_ALLOWED_ORIGINS: restringe por defecto a http://localhost:3000 (no *)
      const defaultAllowed = await fetch(`${baseUrl}/auth/2fa/countdown`, {
        headers: { Origin: 'http://localhost:3000' },
      });
      expect(defaultAllowed.status).toBe(200);
      expect(defaultAllowed.headers.get('access-control-allow-origin')).toBe('http://localhost:3000');
      expect(defaultAllowed.headers.get('vary')).toBe('Origin');

      const defaultDenied = await fetch(`${baseUrl}/auth/2fa/countdown`, {
        headers: { Origin: 'https://evil.example.com' },
      });
      expect(defaultDenied.status).toBe(200);
      expect(defaultDenied.headers.get('access-control-allow-origin')).toBeNull();
      expect(defaultDenied.headers.get('vary')).toBe('Origin');

      // Con CORS_ALLOWED_ORIGINS configurado (incluyendo intento de * que debe ignorarse)
      process.env.CORS_ALLOWED_ORIGINS = 'https://app.soberana.gob.ve, https://panel.soberana.gob.ve, *';

      const allowedRes = await fetch(`${baseUrl}/auth/2fa/countdown`, {
        headers: { Origin: 'https://panel.soberana.gob.ve' },
      });
      expect(allowedRes.status).toBe(200);
      expect(allowedRes.headers.get('access-control-allow-origin')).toBe('https://panel.soberana.gob.ve');
      expect(allowedRes.headers.get('vary')).toBe('Origin');

      const preflightAllowed = await fetch(`${baseUrl}/auth/2fa/verify`, {
        method: 'OPTIONS',
        headers: { Origin: 'https://app.soberana.gob.ve' },
      });
      expect(preflightAllowed.status).toBe(204);
      expect(preflightAllowed.headers.get('access-control-allow-origin')).toBe('https://app.soberana.gob.ve');
      expect(preflightAllowed.headers.get('vary')).toBe('Origin');

      const disallowedRes = await fetch(`${baseUrl}/auth/2fa/countdown`, {
        headers: { Origin: 'https://evil.example.com' },
      });
      expect(disallowedRes.status).toBe(200);
      expect(disallowedRes.headers.get('access-control-allow-origin')).toBeNull();
      expect(disallowedRes.headers.get('vary')).toBe('Origin');
    } finally {
      if (prevCorsAllowedOrigins === undefined) delete process.env.CORS_ALLOWED_ORIGINS;
      else process.env.CORS_ALLOWED_ORIGINS = prevCorsAllowedOrigins;
    }
  });

  it('8. Debe purgar tokens revocados vencidos en revoked_tokens preservando los vigentes y sin expiración', async () => {
    process.env.ADMIN_API_KEY = adminApiKey;
    const repo = new TotpRepository();
    const db = getDbClient();

    const suffix = Date.now();
    const expiredJti = `expired_jti_${suffix}`;
    const activeJti = `active_jti_${suffix}`;
    const noExpJti = `no_exp_jti_${suffix}`;

    await repo.revokeToken({
      jti: expiredJti,
      userHash: 'hash_expired',
      reason: 'TEST_EXPIRED',
      expiresAt: new Date(Date.now() - 120_000).toISOString(),
    });
    await repo.revokeToken({
      jti: activeJti,
      userHash: 'hash_active',
      reason: 'TEST_ACTIVE',
      expiresAt: new Date(Date.now() + 600_000).toISOString(),
    });
    await repo.revokeToken({
      jti: noExpJti,
      userHash: 'hash_no_exp',
      reason: 'TEST_NO_EXP',
      expiresAt: null,
    });

    // GET /auth/2fa/admin/audit-logs NO debe ejecutar purgas síncronas en cada lectura
    const auditBeforeCleanup = await fetch(`${baseUrl}/auth/2fa/admin/audit-logs?limit=5`, {
      headers: { 'x-admin-key': adminApiKey },
    });
    expect(auditBeforeCleanup.status).toBe(200);
    const beforeRows = await db.execute({
      sql: 'SELECT jti FROM revoked_tokens WHERE jti = ?',
      args: [expiredJti],
    });
    expect(beforeRows.rows).toHaveLength(1);

    const unauthCleanup = await fetch(`${baseUrl}/auth/2fa/admin/cleanup`, {
      method: 'POST',
    });
    expect(unauthCleanup.status).toBe(403);

    const cleanupRes = await fetch(`${baseUrl}/auth/2fa/admin/cleanup`, {
      method: 'POST',
      headers: { 'x-admin-key': adminApiKey },
    });
    expect(cleanupRes.status).toBe(200);
    const cleanupData = await cleanupRes.json();
    expect(cleanupData.success).toBe(true);
    expect(cleanupData.expiredRevokedTokensRemoved).toBeGreaterThanOrEqual(1);

    const remainingRes = await db.execute({
      sql: 'SELECT jti FROM revoked_tokens WHERE jti IN (?, ?, ?)',
      args: [expiredJti, activeJti, noExpJti],
    });
    const remainingJtis = remainingRes.rows.map((r) => String(r.jti));
    expect(remainingJtis).not.toContain(expiredJti);
    expect(remainingJtis).toContain(activeJti);
    expect(remainingJtis).toContain(noExpJti);
  });

  it('9. Debe respetar API_CLEANUP_INTERVAL_MS para el mantenimiento periódico', () => {
    const prevInterval = process.env.API_CLEANUP_INTERVAL_MS;
    const maintenance = new ApiMaintenanceService();

    try {
      delete process.env.API_CLEANUP_INTERVAL_MS;
      expect(ApiMaintenanceService.resolveCleanupIntervalMs()).toBe(60_000);

      process.env.API_CLEANUP_INTERVAL_MS = 'invalido';
      expect(ApiMaintenanceService.resolveCleanupIntervalMs()).toBe(60_000);

      process.env.API_CLEANUP_INTERVAL_MS = '120000';
      expect(ApiMaintenanceService.resolveCleanupIntervalMs()).toBe(120_000);

      maintenance.start();
      expect(maintenance.isRunning()).toBe(true);
      expect(maintenance.getIntervalMs()).toBe(120_000);
      maintenance.stop();
      expect(maintenance.isRunning()).toBe(false);
      expect(maintenance.getIntervalMs()).toBeNull();
    } finally {
      maintenance.stop();
      if (prevInterval === undefined) delete process.env.API_CLEANUP_INTERVAL_MS;
      else process.env.API_CLEANUP_INTERVAL_MS = prevInterval;
    }
  });
});
