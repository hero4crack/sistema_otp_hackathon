import { describe, it, expect } from 'vitest';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import http from 'node:http';
import { Readable } from 'node:stream';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  HTML_CONTENT_SECURITY_POLICY,
  HTTP_SERVER_TIMEOUTS,
  createTotpServer,
  registerGracefulShutdown,
} from '../../src/api/server.js';
import { TwoFactorRoutes } from '../../src/api/routes/two-factor.routes.js';
import { handleTotpRoutes } from '../../src/api/routes/totp.routes.js';
import { handleBiometricRoutes } from '../../src/api/routes/biometric.routes.js';
import { handleNfcRoutes } from '../../src/api/routes/nfc.routes.js';
import { handleTokenRoutes } from '../../src/api/routes/token.routes.js';
import { handleAdminRoutes } from '../../src/api/routes/admin.routes.js';
import { RateLimiter } from '../../src/api/middleware/rate-limit.middleware.js';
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
        saveBiometricChallenge: async () => undefined,
        saveNfcChallenge: async () => undefined,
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

  it('debe exigir autorización de propietario del userId o x-service-key en endpoints sensibles', async () => {
    const engine = new TotpEngine({ issuer: 'OwnerAuthTest' });
    const jwtService = new JwtService();
    const anomalyService = new AnomalyHeuristicService();
    const aliceToken = jwtService.signSessionToken({ userId: 'alice', method: 'totp' }).token;
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

    let revokedJtis = new Set<string>();
    const mockCtx = {
      engine,
      jwtService,
      anomalyService,
      totpRepo: {
        getUserTotp: async () => null,
        getBackupCodes: async () => [],
        getBiometricCredentials: async () => [],
        getNfcKeys: async () => [],
        saveBiometricCredential: async () => undefined,
        saveNfcKey: async () => undefined,
        deleteNfcKey: async () => true,
        isSessionRevoked: async (jti: string) => revokedJtis.has(jti),
      },
      enforceRateLimit: async () => true,
      recordSecurityEvent: async () => ({ riskScore: 0, riskLevel: 'LOW' }),
      hydrateUserBiometrics: async () => [],
      hydrateUserNfcKeys: async () => [],
    } as unknown as RouteContext;

    const prevRequireUserAuth = process.env.REQUIRE_USER_AUTH;
    const prevServiceKey = process.env.INTERNAL_SERVICE_KEY;
    process.env.REQUIRE_USER_AUTH = 'true';
    process.env.INTERNAL_SERVICE_KEY = 'internal-svc-secret-2026';

    try {
      // 1. Sin autorización -> 401 UNAUTHORIZED en los 5 endpoints sensibles
      const unauthGetStatus = makeInfo('GET', '/auth/2fa/status?userId=alice');
      await handleTotpRoutes(unauthGetStatus.info, mockCtx);
      expect(unauthGetStatus.getStatus()).toBe(401);
      expect(unauthGetStatus.getJson().error).toBe('UNAUTHORIZED');

      const unauthNfcKeys = makeInfo('GET', '/auth/2fa/nfc/keys?userId=alice');
      await handleNfcRoutes(unauthNfcKeys.info, mockCtx);
      expect(unauthNfcKeys.getStatus()).toBe(401);

      const bioBody = JSON.stringify({
        userId: 'alice',
        credentialId: 'cred-1',
        publicKeyPem,
        type: 'platform',
      });
      const unauthBioReg = makeInfo(
        'POST',
        '/auth/2fa/biometrics/register',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(bioBody)),
        },
        bioBody
      );
      await handleBiometricRoutes(unauthBioReg.info, mockCtx);
      expect(unauthBioReg.getStatus()).toBe(401);

      const nfcRegBody = JSON.stringify({
        userId: 'alice',
        name: 'Llave Alice',
        nfcUid: '04:A2:3F:8B:C1:12:90',
        publicKeyPem,
      });
      const unauthNfcReg = makeInfo(
        'POST',
        '/auth/2fa/nfc/register',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(nfcRegBody)),
        },
        nfcRegBody
      );
      await handleNfcRoutes(unauthNfcReg.info, mockCtx);
      expect(unauthNfcReg.getStatus()).toBe(401);

      const removeBody = JSON.stringify({ userId: 'alice', keyId: 'key-1' });
      const unauthNfcRemove = makeInfo(
        'POST',
        '/auth/2fa/nfc/remove',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(removeBody)),
        },
        removeBody
      );
      await handleNfcRoutes(unauthNfcRemove.info, mockCtx);
      expect(unauthNfcRemove.getStatus()).toBe(401);

      // 2. Token de alice intentando operar sobre bob -> 403 USER_MISMATCH
      const mismatchStatus = makeInfo('GET', '/auth/2fa/status?userId=bob', {
        authorization: `Bearer ${aliceToken}`,
      });
      await handleTotpRoutes(mismatchStatus.info, mockCtx);
      expect(mismatchStatus.getStatus()).toBe(403);
      expect(mismatchStatus.getJson().error).toBe('USER_MISMATCH');

      const mismatchRemoveBody = JSON.stringify({ userId: 'bob', keyId: 'key-1' });
      const mismatchNfcRemove = makeInfo(
        'POST',
        '/auth/2fa/nfc/remove',
        {
          authorization: `Bearer ${aliceToken}`,
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(mismatchRemoveBody)),
        },
        mismatchRemoveBody
      );
      await handleNfcRoutes(mismatchNfcRemove.info, mockCtx);
      expect(mismatchNfcRemove.getStatus()).toBe(403);
      expect(mismatchNfcRemove.getJson().error).toBe('USER_MISMATCH');

      // 3. Token revocado -> 401 TOKEN_REVOKED
      const verifiedAlice = jwtService.verifySessionToken(aliceToken);
      revokedJtis.add(verifiedAlice.payload!.jti);
      const revokedStatus = makeInfo('GET', '/auth/2fa/status?userId=alice', {
        authorization: `Bearer ${aliceToken}`,
      });
      await handleTotpRoutes(revokedStatus.info, mockCtx);
      expect(revokedStatus.getStatus()).toBe(401);
      expect(revokedStatus.getJson().error).toBe('TOKEN_REVOKED');
      revokedJtis.clear();

      // 4. Token válido del propietario alice -> 200 OK
      const ownerStatus = makeInfo('GET', '/auth/2fa/status?userId=alice', {
        authorization: `Bearer ${aliceToken}`,
      });
      await handleTotpRoutes(ownerStatus.info, mockCtx);
      expect(ownerStatus.getStatus()).toBe(200);

      const ownerBioReg = makeInfo(
        'POST',
        '/auth/2fa/biometrics/register',
        {
          authorization: `Bearer ${aliceToken}`,
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(bioBody)),
        },
        bioBody
      );
      await handleBiometricRoutes(ownerBioReg.info, mockCtx);
      expect(ownerBioReg.getStatus()).toBe(200);

      // 5. Credencial interna x-service-key inválida -> 403 UNAUTHORIZED_SERVICE; válida -> 200 OK
      const badSvcNfcKeys = makeInfo('GET', '/auth/2fa/nfc/keys?userId=bob', {
        'x-service-key': 'wrong-key',
      });
      await handleNfcRoutes(badSvcNfcKeys.info, mockCtx);
      expect(badSvcNfcKeys.getStatus()).toBe(403);
      expect(badSvcNfcKeys.getJson().error).toBe('UNAUTHORIZED_SERVICE');

      const goodSvcNfcKeys = makeInfo('GET', '/auth/2fa/nfc/keys?userId=bob', {
        'x-service-key': 'internal-svc-secret-2026',
      });
      await handleNfcRoutes(goodSvcNfcKeys.info, mockCtx);
      expect(goodSvcNfcKeys.getStatus()).toBe(200);

      const goodSvcNfcRemove = makeInfo(
        'POST',
        '/auth/2fa/nfc/remove',
        {
          'x-service-key': 'internal-svc-secret-2026',
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(removeBody)),
        },
        removeBody
      );
      await handleNfcRoutes(goodSvcNfcRemove.info, mockCtx);
      expect(goodSvcNfcRemove.getStatus()).toBe(200);
    } finally {
      if (prevRequireUserAuth === undefined) delete process.env.REQUIRE_USER_AUTH;
      else process.env.REQUIRE_USER_AUTH = prevRequireUserAuth;

      if (prevServiceKey === undefined) delete process.env.INTERNAL_SERVICE_KEY;
      else process.env.INTERNAL_SERVICE_KEY = prevServiceKey;
    }
  });

  it('debe aplicar rate limiting con scopes dedicados en retos, webauthn verify, status, registro/borrado NFC y token/verify', async () => {
    RateLimiter.clearAll();
    const engine = new TotpEngine({ issuer: 'RateLimitDomainTest' });
    const jwtService = new JwtService();
    const anomalyService = new AnomalyHeuristicService();
    const mockRepo = {
      getUserTotp: async () => null,
      getBackupCodes: async () => [],
      getBiometricCredentials: async () => [],
      getNfcKeys: async () => [],
      saveBiometricChallenge: async () => undefined,
      saveNfcChallenge: async () => undefined,
      consumeBiometricChallenge: async () => null,
      consumeNfcChallenge: async () => null,
      saveAuditLog: async () => undefined,
      deleteNfcKey: async () => false,
      isSessionRevoked: async () => false,
    };

    const routes = new TwoFactorRoutes(mockRepo as never, engine, jwtService, anomalyService);

    try {
      // 1. Retos (scope 'challenge', 15 por usuario): 15 permitidos, 16 -> 429 RATE_LIMITED
      const chBody = JSON.stringify({ userId: 'rl-challenge-user' });
      for (let i = 0; i < 15; i++) {
        const res = createMockReqRes(
          'POST',
          '/auth/2fa/biometric/challenge',
          {
            'content-type': 'application/json',
            'content-length': String(Buffer.byteLength(chBody)),
          },
          chBody
        );
        await routes.handleRequest(res.req, res.res);
        expect(res.getStatus()).toBe(200);
      }
      const chBlocked = createMockReqRes(
        'POST',
        '/auth/2fa/nfc/challenge',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(chBody)),
        },
        chBody
      );
      await routes.handleRequest(chBlocked.req, chBlocked.res);
      expect(chBlocked.getStatus()).toBe(429);
      expect(chBlocked.getJson()).toMatchObject({ success: false, error: 'RATE_LIMITED' });

      // 2. WebAuthn verify (scope 'bio-webauthn', 5 intentos): 6 -> 429
      const bioVerifyBody = JSON.stringify({
        challengeId: 'ch-1',
        userId: 'rl-bio-user',
        credentialId: 'cred-1',
        authenticatorDataB64: 'AAAA',
        clientDataJsonB64: 'AAAA',
        signatureB64: 'AAAA',
      });
      for (let i = 0; i < 5; i++) {
        const res = createMockReqRes(
          'POST',
          '/auth/2fa/biometrics/verify',
          {
            'content-type': 'application/json',
            'content-length': String(Buffer.byteLength(bioVerifyBody)),
          },
          bioVerifyBody
        );
        await routes.handleRequest(res.req, res.res);
        expect(res.getStatus()).toBe(401);
      }
      const bioBlocked = createMockReqRes(
        'POST',
        '/auth/2fa/biometrics/verify',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(bioVerifyBody)),
        },
        bioVerifyBody
      );
      await routes.handleRequest(bioBlocked.req, bioBlocked.res);
      expect(bioBlocked.getStatus()).toBe(429);

      // 3. GET /auth/2fa/status (scope 'status', 15 intentos): 16 -> 429
      for (let i = 0; i < 15; i++) {
        const res = createMockReqRes('GET', '/auth/2fa/status?userId=rl-status-user');
        await routes.handleRequest(res.req, res.res);
        expect(res.getStatus()).toBe(200);
      }
      const statusBlocked = createMockReqRes('GET', '/auth/2fa/status?userId=rl-status-user');
      await routes.handleRequest(statusBlocked.req, statusBlocked.res);
      expect(statusBlocked.getStatus()).toBe(429);

      // 4. POST /auth/2fa/nfc/remove (scope 'nfc-remove', 10 intentos): 11 -> 429
      const rmBody = JSON.stringify({ userId: 'rl-nfc-user', keyId: 'k-missing' });
      for (let i = 0; i < 10; i++) {
        const res = createMockReqRes(
          'POST',
          '/auth/2fa/nfc/remove',
          {
            'content-type': 'application/json',
            'content-length': String(Buffer.byteLength(rmBody)),
          },
          rmBody
        );
        await routes.handleRequest(res.req, res.res);
        expect(res.getStatus()).toBe(404);
      }
      const rmBlocked = createMockReqRes(
        'POST',
        '/auth/2fa/nfc/remove',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(rmBody)),
        },
        rmBody
      );
      await routes.handleRequest(rmBlocked.req, rmBlocked.res);
      expect(rmBlocked.getStatus()).toBe(429);

      // 5. POST /auth/2fa/token/verify (scope 'token-verify', 30 intentos): 31 -> 429
      const tokBody = JSON.stringify({ token: 'invalid.jwt.token' });
      for (let i = 0; i < 30; i++) {
        const res = createMockReqRes(
          'POST',
          '/auth/2fa/token/verify',
          {
            'content-type': 'application/json',
            'content-length': String(Buffer.byteLength(tokBody)),
          },
          tokBody
        );
        await routes.handleRequest(res.req, res.res);
        expect(res.getStatus()).toBe(401);
      }
      const tokBlocked = createMockReqRes(
        'POST',
        '/auth/2fa/token/verify',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(tokBody)),
        },
        tokBody
      );
      await routes.handleRequest(tokBlocked.req, tokBlocked.res);
      expect(tokBlocked.getStatus()).toBe(429);
    } finally {
      RateLimiter.clearAll();
      routes.getMaintenanceService().stop();
    }
  });

  it('debe tolerar cabecera Host malformada sin provocar 500 y rechazar req.url inválido con 400', async () => {
    const routes = new TwoFactorRoutes();
    try {
      const badHostHealth = createMockReqRes('GET', '/health', { host: 'bad host:999' });
      expect(await routes.handleRequest(badHostHealth.req, badHostHealth.res)).toBe(true);
      expect(badHostHealth.getStatus()).toBe(200);
      expect(badHostHealth.getJson().status).toBe('ok');

      const badUrlCall = createMockReqRes('GET', 'http://[invalid-ipv6');
      expect(await routes.handleRequest(badUrlCall.req, badUrlCall.res)).toBe(true);
      expect(badUrlCall.getStatus()).toBe(400);
      expect(badUrlCall.getJson()).toMatchObject({
        success: false,
        error: 'INVALID_INPUT',
      });
    } finally {
      routes.getMaintenanceService().stop();
    }

    // Verificar también en el servidor HTTP completo (src/api/server.ts)
    const server = await createTotpServer();
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    try {
      const addr = server.address() as AddressInfo;
      const status = await new Promise<number>((resolve, reject) => {
        const clientReq = http.request(
          {
            hostname: '127.0.0.1',
            port: addr.port,
            path: '/ruta-inexistente-host-malo',
            method: 'GET',
            headers: { Host: 'bad host:999' },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          }
        );
        clientReq.on('error', reject);
        clientReq.end();
      });
      expect(status).toBe(404);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('debe auditar fallos y éxitos en POST /auth/2fa/biometrics/verify y no filtrar errores internos en register', async () => {
    RateLimiter.clearAll();
    const engine = new TotpEngine({ issuer: 'WebAuthnAuditTest' });
    const jwtService = new JwtService();
    const anomalyService = new AnomalyHeuristicService();
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

    const recordedOutcomes: Array<{ endpoint: string; outcome: string }> = [];
    const challenges = new Map<string, ReturnType<TotpEngine['createBiometricChallenge']>>();
    const mockRepo = {
      getUserTotp: async () => null,
      getBackupCodes: async () => [],
      getBiometricCredentials: async () => [],
      getNfcKeys: async () => [],
      saveBiometricChallenge: async (ch: ReturnType<TotpEngine['createBiometricChallenge']>) => {
        challenges.set(ch.challengeId, ch);
      },
      consumeBiometricChallenge: async (id: string) => {
        const ch = challenges.get(id) ?? null;
        challenges.delete(id);
        return ch;
      },
      saveBiometricCredential: async () => {
        throw new Error('SQLITE_CANTOPEN: /var/lib/secret/internal.db');
      },
      saveNfcKey: async () => {
        throw new Error('SQLITE_BUSY: /var/lib/secret/internal.db');
      },
      saveAuditLog: async (entry: { endpoint: string; outcome: string }) => {
        recordedOutcomes.push({ endpoint: entry.endpoint, outcome: entry.outcome });
      },
      isSessionRevoked: async () => false,
    };

    const routes = new TwoFactorRoutes(mockRepo as never, engine, jwtService, anomalyService);
    try {
      // 1. Fallo interno en persistencia en /biometrics/register -> 500 sin exponer err.message ni rutas
      const bioRegBody = JSON.stringify({
        userId: 'webauthn-user',
        credentialId: 'cred-w-1',
        publicKeyPem,
        type: 'webauthn',
      });
      const bioDbErr = createMockReqRes(
        'POST',
        '/auth/2fa/biometrics/register',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(bioRegBody)),
        },
        bioRegBody
      );
      await routes.handleRequest(bioDbErr.req, bioDbErr.res);
      expect(bioDbErr.getStatus()).toBe(500);
      expect(bioDbErr.getJson()).toMatchObject({
        success: false,
        error: 'INTERNAL_SERVER_ERROR',
      });
      expect(JSON.stringify(bioDbErr.getJson())).not.toContain('SQLITE_CANTOPEN');
      expect(JSON.stringify(bioDbErr.getJson())).not.toContain('/var/lib/secret');

      // 2. Fallo interno en persistencia en /nfc/register -> 500 sin exponer err.message ni rutas
      const nfcRegBody = JSON.stringify({
        userId: 'webauthn-user',
        name: 'NFC Key',
        nfcUid: '04:A2:3F:8B:C1:12:90',
        publicKeyPem,
      });
      const nfcDbErr = createMockReqRes(
        'POST',
        '/auth/2fa/nfc/register',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(nfcRegBody)),
        },
        nfcRegBody
      );
      await routes.handleRequest(nfcDbErr.req, nfcDbErr.res);
      expect(nfcDbErr.getStatus()).toBe(500);
      expect(nfcDbErr.getJson()).toMatchObject({
        success: false,
        error: 'INTERNAL_SERVER_ERROR',
      });
      expect(JSON.stringify(nfcDbErr.getJson())).not.toContain('SQLITE_BUSY');

      // 3. POST /auth/2fa/biometrics/verify: fallo y éxito quedan auditados
      engine.registerBiometricCredential({
        userId: 'webauthn-user',
        credentialId: 'cred-w-1',
        publicKeyPem,
        type: 'webauthn',
      });

      const failVerifyBody = JSON.stringify({
        challengeId: 'missing-ch',
        userId: 'webauthn-user',
        credentialId: 'cred-w-1',
        authenticatorDataB64: 'AAAA',
        clientDataJsonB64: 'AAAA',
        signatureB64: 'AAAA',
      });
      const failVerify = createMockReqRes(
        'POST',
        '/auth/2fa/biometrics/verify',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(failVerifyBody)),
        },
        failVerifyBody
      );
      await routes.handleRequest(failVerify.req, failVerify.res);
      expect(failVerify.getStatus()).toBe(401);

      const challenge = engine.createBiometricChallenge('webauthn-user');
      await mockRepo.saveBiometricChallenge(challenge);
      const authData = Buffer.alloc(37);
      createHash('sha256').update('localhost').digest().copy(authData, 0);
      authData[32] = 0x05; // UP + UV
      const clientDataBuf = Buffer.from(
        JSON.stringify({ type: 'webauthn.get', challenge: challenge.nonce }),
        'utf8'
      );
      const signedPayload = Buffer.concat([
        authData,
        createHash('sha256').update(clientDataBuf).digest(),
      ]);
      const okVerifyBody = JSON.stringify({
        challengeId: challenge.challengeId,
        userId: 'webauthn-user',
        credentialId: 'cred-w-1',
        authenticatorDataB64: authData.toString('base64url'),
        clientDataJsonB64: clientDataBuf.toString('base64url'),
        signatureB64: cryptoSign('sha256', signedPayload, privateKey).toString('base64url'),
      });
      const okVerify = createMockReqRes(
        'POST',
        '/auth/2fa/biometrics/verify',
        {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(okVerifyBody)),
        },
        okVerifyBody
      );
      await routes.handleRequest(okVerify.req, okVerify.res);
      expect(okVerify.getStatus()).toBe(200);
      expect(recordedOutcomes).toEqual([
        { endpoint: '/auth/2fa/biometrics/verify', outcome: 'BIOMETRIC_FAILED' },
        { endpoint: '/auth/2fa/biometrics/verify', outcome: 'SUCCESS' },
      ]);
      expect(anomalyService.getTelemetrySummary().totalEvents).toBe(2);
    } finally {
      RateLimiter.clearAll();
      routes.getMaintenanceService().stop();
    }
  });

  it('debe responder 405 Method Not Allowed con Allow en rutas existentes y mantener 404 en inexistentes', async () => {
    const routes = new TwoFactorRoutes();
    try {
      const getVerify = createMockReqRes('GET', '/auth/2fa/verify');
      expect(await routes.handleRequest(getVerify.req, getVerify.res)).toBe(true);
      expect(getVerify.getStatus()).toBe(405);
      expect(getVerify.getHeader('allow')).toBe('POST, OPTIONS');
      expect(getVerify.getJson()).toMatchObject({
        success: false,
        error: 'METHOD_NOT_ALLOWED',
      });

      const postStatus = createMockReqRes('POST', '/auth/2fa/status?userId=alice');
      expect(await routes.handleRequest(postStatus.req, postStatus.res)).toBe(true);
      expect(postStatus.getStatus()).toBe(405);
      expect(postStatus.getHeader('allow')).toBe('GET, OPTIONS');

      const postHealth = createMockReqRes('POST', '/health');
      expect(await routes.handleRequest(postHealth.req, postHealth.res)).toBe(true);
      expect(postHealth.getStatus()).toBe(405);
      expect(postHealth.getHeader('allow')).toBe('GET, OPTIONS');

      const missingRoute = createMockReqRes('GET', '/auth/2fa/no-existe');
      expect(await routes.handleRequest(missingRoute.req, missingRoute.res)).toBe(false);
    } finally {
      routes.getMaintenanceService().stop();
    }
  });

  it('debe configurar timeouts HTTP, errores globales estructurados, CSP en HTML y apagado elegante en server.ts', async () => {
    const server = await createTotpServer();
    expect(server.requestTimeout).toBe(HTTP_SERVER_TIMEOUTS.requestTimeoutMs);
    expect(server.headersTimeout).toBe(HTTP_SERVER_TIMEOUTS.headersTimeoutMs);
    expect(server.keepAliveTimeout).toBe(HTTP_SERVER_TIMEOUTS.keepAliveTimeoutMs);

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    let closedCode: number | null = null;
    let shutdownStarted = false;
    const detachShutdown = registerGracefulShutdown(server, {
      onShutdownStart: () => {
        shutdownStarted = true;
      },
      onExit: (code) => {
        closedCode = code;
      },
    });

    try {
      // 1. Vista HTML servida con Content-Security-Policy compatible y no-store
      const htmlRes = await fetch(`${baseUrl}/api-key`);
      expect(htmlRes.status).toBe(200);
      expect(htmlRes.headers.get('content-security-policy')).toBe(HTML_CONTENT_SECURITY_POLICY);
      expect(htmlRes.headers.get('cache-control')).toBe('no-store');
      expect(htmlRes.headers.get('x-frame-options')).toBe('DENY');

      // 2. Método no permitido sobre vista estática -> 405 + Allow
      const postHtmlRes = await fetch(`${baseUrl}/api-key`, { method: 'POST' });
      expect(postHtmlRes.status).toBe(405);
      expect(postHtmlRes.headers.get('allow')).toBe('GET, HEAD, OPTIONS');
      expect(await postHtmlRes.json()).toMatchObject({
        success: false,
        error: 'METHOD_NOT_ALLOWED',
      });

      // 3. 404 global estructurado
      const notFoundRes = await fetch(`${baseUrl}/no-existe-esta-ruta`);
      expect(notFoundRes.status).toBe(404);
      expect(await notFoundRes.json()).toMatchObject({
        success: false,
        error: 'NOT_FOUND',
      });

      // 4. Apagado elegante ante SIGTERM cierra servidor limpiamente
      process.emit('SIGTERM');
      await new Promise<void>((resolve) => setTimeout(resolve, 50));
      expect(shutdownStarted).toBe(true);
      expect(closedCode).toBe(0);
      expect(server.listening).toBe(false);
    } finally {
      detachShutdown();
      if (server.listening) {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    }
  });
});
