import { describe, it, expect } from 'vitest';
import { Readable } from 'node:stream';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { TwoFactorRoutes } from '../../src/api/routes/two-factor.routes.js';
import { handleTotpRoutes } from '../../src/api/routes/totp.routes.js';
import { handleBiometricRoutes } from '../../src/api/routes/biometric.routes.js';
import { handleNfcRoutes } from '../../src/api/routes/nfc.routes.js';
import { handleTokenRoutes } from '../../src/api/routes/token.routes.js';
import { handleAdminRoutes } from '../../src/api/routes/admin.routes.js';
import {
  MAX_BODY_BYTES,
  type RouteContext,
  type RouteRequestInfo,
} from '../../src/api/routes/route-context.js';
import { TotpEngine } from '../../motor-totp/index.js';
import { JwtService } from '../../src/api/services/jwt.service.js';
import { AnomalyHeuristicService } from '../../src/api/services/anomaly-heuristic.service.js';

function createMockReqRes(
  method: string,
  path: string,
  headers: Record<string, string> = {},
  rawBody?: string
) {
  const req = Readable.from(rawBody !== undefined ? [Buffer.from(rawBody, 'utf8')] : []) as unknown as IncomingMessage;
  req.method = method;
  req.url = path;
  req.headers = { host: 'localhost:3000', ...headers };

  const resHeaders = new Map<string, string>();
  let body = '';
  const res = {
    statusCode: 200,
    setHeader(name: string, value: string) {
      resHeaders.set(name.toLowerCase(), String(value));
    },
    removeHeader(name: string) {
      resHeaders.delete(name.toLowerCase());
    },
    end(chunk?: string) {
      if (chunk) body += chunk;
    },
  } as unknown as ServerResponse;

  return {
    req,
    res,
    getStatus: () => res.statusCode,
    getHeader: (k: string) => resHeaders.get(k.toLowerCase()),
    getJson: () => (body ? JSON.parse(body) : null),
  };
}

function makeInfo(
  method: string,
  path: string,
  headers: Record<string, string> = {},
  rawBody?: string
) {
  const call = createMockReqRes(method, path, headers, rawBody);
  const info: RouteRequestInfo = {
    req: call.req,
    res: call.res,
    url: new URL(path, 'http://localhost:3000'),
    pathname: path.split('?')[0],
    method,
  };
  return { ...call, info };
}

describe('Enrutador Modular por Dominio (TwoFactorRoutes)', () => {
  it('debe despachar /health (con o sin trailing slash), OPTIONS y rechazar rutas fuera del dominio API', async () => {
    const routes = new TwoFactorRoutes();

    const healthCall = createMockReqRes('GET', '/health');
    expect(await routes.handleRequest(healthCall.req, healthCall.res)).toBe(true);
    expect(healthCall.getStatus()).toBe(200);
    expect(healthCall.getJson().status).toBe('ok');
    expect(healthCall.getHeader('cache-control')).toBe('no-store');

    const healthSlashCall = createMockReqRes('GET', '/health/');
    expect(await routes.handleRequest(healthSlashCall.req, healthSlashCall.res)).toBe(true);
    expect(healthSlashCall.getStatus()).toBe(200);
    expect(healthSlashCall.getJson().status).toBe('ok');

    const countdownSlashCall = createMockReqRes('GET', '/auth/2fa/countdown/');
    expect(await routes.handleRequest(countdownSlashCall.req, countdownSlashCall.res)).toBe(true);
    expect(countdownSlashCall.getStatus()).toBe(200);

    const optionsCall = createMockReqRes('OPTIONS', '/auth/2fa/verify', {
      origin: 'http://localhost:3000',
    });
    expect(await routes.handleRequest(optionsCall.req, optionsCall.res)).toBe(true);
    expect(optionsCall.getStatus()).toBe(204);
    expect(optionsCall.getHeader('access-control-allow-origin')).toBe('http://localhost:3000');

    const unknownCall = createMockReqRes('GET', '/ruta-inexistente');
    expect(await routes.handleRequest(unknownCall.req, unknownCall.res)).toBe(false);

    // Ruta inexistente bajo /auth/2fa/ no debe quedar enmascarada con 415 aunque traiga text/plain
    const unknownApiPost = createMockReqRes(
      'POST',
      '/auth/2fa/no-existe',
      { 'content-type': 'text/plain', 'content-length': '4' },
      'hola'
    );
    expect(await routes.handleRequest(unknownApiPost.req, unknownApiPost.res)).toBe(false);
  });

  it('debe aislar cada dominio sin solapamiento en rutas con nombres similares', async () => {
    const engine = new TotpEngine({ issuer: 'DomainTest' });
    const jwtService = new JwtService();
    const anomalyService = new AnomalyHeuristicService();
    const mockCtx = {
      engine,
      jwtService,
      anomalyService,
      totpRepo: {
        getUserTotp: async () => null,
      },
      enforceRateLimit: async () => true,
      recordSecurityEvent: async () => ({ riskScore: 0, riskLevel: 'low' }),
      hydrateUserBiometrics: async () => [],
      hydrateUserNfcKeys: async () => [],
      prepareBiometricChallenge: async () => undefined,
      prepareNfcChallenge: async () => undefined,
    } as unknown as RouteContext;

    // Verificación de propiedad exclusiva de rutas con prefijos o sufijos similares (/verify, /challenge)
    const ownershipMatrix: Array<{
      method: string;
      path: string;
      owner: 'totp' | 'biometric' | 'nfc' | 'token' | 'admin';
      body?: string;
    }> = [
      { method: 'GET', path: '/auth/2fa/countdown', owner: 'totp' },
      { method: 'POST', path: '/auth/2fa/verify', owner: 'totp', body: '{"userId":"u1","token":"123456"}' },
      { method: 'POST', path: '/auth/2fa/verify-setup', owner: 'totp', body: '{"userId":"u1","token":"123456"}' },
      { method: 'POST', path: '/auth/2fa/verify-backup', owner: 'totp', body: '{"userId":"u1","code":"ABCD-1234"}' },
      { method: 'POST', path: '/auth/2fa/biometric/challenge', owner: 'biometric', body: '{"userId":"u1"}' },
      { method: 'POST', path: '/auth/2fa/biometrics/challenge', owner: 'biometric', body: '{"userId":"u1"}' },
      { method: 'POST', path: '/auth/2fa/biometric/verify', owner: 'biometric', body: '{"userId":"u1"}' },
      { method: 'POST', path: '/auth/2fa/biometrics/verify', owner: 'biometric', body: '{"userId":"u1"}' },
      { method: 'POST', path: '/auth/2fa/nfc/challenge', owner: 'nfc', body: '{"userId":"u1"}' },
      { method: 'POST', path: '/auth/2fa/nfc/verify', owner: 'nfc', body: '{"userId":"u1"}' },
      { method: 'GET', path: '/auth/2fa/public-key', owner: 'token' },
      { method: 'POST', path: '/auth/2fa/token/verify', owner: 'token', body: '{"token":"bad"}' },
      { method: 'GET', path: '/auth/2fa/security/telemetry', owner: 'admin' },
    ];

    const handlers = [
      { name: 'totp', fn: handleTotpRoutes },
      { name: 'biometric', fn: handleBiometricRoutes },
      { name: 'nfc', fn: handleNfcRoutes },
      { name: 'token', fn: handleTokenRoutes },
      { name: 'admin', fn: handleAdminRoutes },
    ] as const;

    for (const item of ownershipMatrix) {
      for (const handler of handlers) {
        const headers: Record<string, string> =
          item.method === 'POST'
            ? {
                'content-type': 'application/json',
                'content-length': String(Buffer.byteLength(item.body || '{}')),
              }
            : {};
        const { info } = makeInfo(item.method, item.path, headers, item.body);
        const handled = await handler.fn(info, mockCtx);
        expect(handled, `${handler.name} on ${item.method} ${item.path}`).toBe(
          handler.name === item.owner
        );
      }
    }
  });

  it('debe unificar el formato de error { success: false, error } para 400, 409, 413 y 415', async () => {
    const engine = new TotpEngine({ issuer: 'ErrorFormatTest' });
    const jwtService = new JwtService();
    const anomalyService = new AnomalyHeuristicService();
    const mockCtx = {
      engine,
      jwtService,
      anomalyService,
      totpRepo: {
        getUserTotp: async (userId: string) =>
          userId === 'enabled-user'
            ? {
                userId,
                encryptedSecret: 'enc',
                isEnabled: true,
                lastUsedStep: 1,
                createdAt: new Date().toISOString(),
                updatedAt: new Date().toISOString(),
              }
            : null,
      },
      enforceRateLimit: async () => true,
      recordSecurityEvent: async () => ({ riskScore: 10, riskLevel: 'low' }),
      maintenanceService: {
        runCleanup: async () => ({
          revokedTokensPurged: 0,
          securityEventsPurged: 0,
          rateLimiterEntriesRemoved: 0,
        }),
      },
    } as unknown as RouteContext;

    // 400 INVALID_INPUT por cabecera Content-Length inválida
    const badContentLength = makeInfo(
      'POST',
      '/auth/2fa/verify',
      { 'content-type': 'application/json', 'content-length': '-5' },
      '{}'
    );
    expect(await handleTotpRoutes(badContentLength.info, mockCtx)).toBe(true);
    expect(badContentLength.getStatus()).toBe(400);
    expect(badContentLength.getJson()).toMatchObject({
      success: false,
      error: 'INVALID_INPUT',
    });

    // 400 INVALID_JSON por JSON malformado en dominio NFC
    const badJson = makeInfo(
      'POST',
      '/auth/2fa/nfc/verify',
      { 'content-type': 'application/json', 'content-length': '6' },
      '{malo:'
    );
    expect(await handleNfcRoutes(badJson.info, mockCtx)).toBe(true);
    expect(badJson.getStatus()).toBe(400);
    expect(badJson.getJson()).toMatchObject({
      success: false,
      error: 'INVALID_JSON',
    });

    // 409 TOTP_ALREADY_ENABLED en POST /auth/2fa/setup
    const conflictSetup = makeInfo(
      'POST',
      '/auth/2fa/setup',
      { 'content-type': 'application/json', 'content-length': '25' },
      JSON.stringify({ userId: 'enabled-user' })
    );
    expect(await handleTotpRoutes(conflictSetup.info, mockCtx)).toBe(true);
    expect(conflictSetup.getStatus()).toBe(409);
    expect(conflictSetup.getJson()).toMatchObject({
      success: false,
      error: 'TOTP_ALREADY_ENABLED',
    });

    // 413 PAYLOAD_TOO_LARGE por exceder MAX_BODY_BYTES
    const tooLarge = makeInfo(
      'POST',
      '/auth/2fa/token/verify',
      {
        'content-type': 'application/json',
        'content-length': String(MAX_BODY_BYTES + 1),
      },
      '{"token":"x"}'
    );
    expect(await handleTokenRoutes(tooLarge.info, mockCtx)).toBe(true);
    expect(tooLarge.getStatus()).toBe(413);
    expect(tooLarge.getJson()).toMatchObject({
      success: false,
      error: 'PAYLOAD_TOO_LARGE',
    });

    // 415 UNSUPPORTED_MEDIA_TYPE en ruta estándar con cuerpo text/plain
    const wrongMediaVerify = makeInfo(
      'POST',
      '/auth/2fa/biometric/verify',
      { 'content-type': 'text/plain', 'content-length': '12' },
      'userId=alice'
    );
    expect(await handleBiometricRoutes(wrongMediaVerify.info, mockCtx)).toBe(true);
    expect(wrongMediaVerify.getStatus()).toBe(415);
    expect(wrongMediaVerify.getJson()).toMatchObject({
      success: false,
      error: 'UNSUPPORTED_MEDIA_TYPE',
    });

    // 415 UNSUPPORTED_MEDIA_TYPE también en POST /auth/2fa/admin/cleanup cuando envía cuerpo no JSON
    const prevAdminKey = process.env.ADMIN_API_KEY;
    process.env.ADMIN_API_KEY = 'test-admin-key-123';
    try {
      const wrongMediaCleanup = makeInfo(
        'POST',
        '/auth/2fa/admin/cleanup',
        {
          'x-admin-key': 'test-admin-key-123',
          'content-type': 'text/plain',
          'content-length': '4',
        },
        'body'
      );
      expect(await handleAdminRoutes(wrongMediaCleanup.info, mockCtx)).toBe(true);
      expect(wrongMediaCleanup.getStatus()).toBe(415);
      expect(wrongMediaCleanup.getJson()).toMatchObject({
        success: false,
        error: 'UNSUPPORTED_MEDIA_TYPE',
      });
    } finally {
      if (prevAdminKey === undefined) {
        delete process.env.ADMIN_API_KEY;
      } else {
        process.env.ADMIN_API_KEY = prevAdminKey;
      }
    }
  });
});
