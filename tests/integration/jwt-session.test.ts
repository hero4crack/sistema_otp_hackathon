import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createTotpServer } from '../../src/api/server.js';
import { JwtService } from '../../src/api/services/jwt.service.js';
import { TotpEngine } from '../../motor-totp/index.js';

describe('Tokens de Sesión JWT Asimétricos (Ed25519 / EdDSA)', () => {
  let server: Server;
  let baseUrl: string;
  const userId = `jwt_user_${Date.now()}`;
  let secret: string;
  let backupCode: string;
  let issuedJwt: string;

  beforeAll(async () => {
    server = await createTotpServer();
    await new Promise<void>((resolve) => {
      server.listen(0, () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const setupRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, issuer: 'JwtTestApp' }),
    });
    const setupJson = await setupRes.json();
    secret = setupJson.data.manualEntryKey;
    backupCode = setupJson.data.backupCodes[0];

    const firstToken = TotpEngine.generateToken(secret, { step: TotpEngine.getCurrentStep() - 1 });
    await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, token: firstToken }),
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  });

  it('1. Debe emitir sessionToken JWT firmado tras superar POST /auth/2fa/verify', async () => {
    const token = TotpEngine.generateToken(secret);
    const res = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, token }),
    });

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.valid).toBe(true);
    expect(data.tokenType).toBe('Bearer');
    expect(data.expiresIn).toBe(900);
    expect(typeof data.sessionToken).toBe('string');
    expect(data.sessionToken.split('.').length).toBe(3);

    issuedJwt = data.sessionToken;
  });

  it('2. Debe exponer la clave pública Ed25519 en GET /auth/2fa/public-key y validar el JWT externamente', async () => {
    const pubRes = await fetch(`${baseUrl}/auth/2fa/public-key`);
    expect(pubRes.status).toBe(200);
    const pubData = await pubRes.json();

    expect(pubData.algorithm).toBe('Ed25519');
    expect(pubData.alg).toBe('EdDSA');
    expect(pubData.publicKeyPem).toContain('BEGIN PUBLIC KEY');
    expect(pubData.jwk.kty).toBe('OKP');
    expect(pubData.jwk.crv).toBe('Ed25519');

    // Verificación criptográfica independiente sin tocar el servidor usando la clave pública PEM
    const [h, p, s] = issuedJwt.split('.');
    const signatureValid = cryptoVerify(
      null,
      Buffer.from(`${h}.${p}`, 'utf8'),
      pubData.publicKeyPem,
      Buffer.from(s, 'base64url')
    );
    expect(signatureValid).toBe(true);
  });

  it('3. Debe validar el token vía POST /auth/2fa/token/verify (body y Bearer header)', async () => {
    const resBody = await fetch(`${baseUrl}/auth/2fa/token/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: issuedJwt }),
    });
    expect(resBody.status).toBe(200);
    const dataBody = await resBody.json();
    expect(dataBody.valid).toBe(true);
    expect(dataBody.payload.sub).toBe(userId);
    expect(dataBody.payload.mfa).toBe(true);
    expect(dataBody.payload.method).toBe('totp');

    const resHeader = await fetch(`${baseUrl}/auth/2fa/token/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${issuedJwt}` },
    });
    expect(resHeader.status).toBe(200);
    const dataHeader = await resHeader.json();
    expect(dataHeader.valid).toBe(true);
  });

  it('4. Debe emitir sessionToken JWT al canjear un código de respaldo (/auth/2fa/verify-backup)', async () => {
    const res = await fetch(`${baseUrl}/auth/2fa/verify-backup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, code: backupCode }),
    });

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.valid).toBe(true);
    expect(typeof data.sessionToken).toBe('string');

    const verifyRes = await fetch(`${baseUrl}/auth/2fa/token/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: data.sessionToken }),
    });
    const verifyData = await verifyRes.json();
    expect(verifyData.valid).toBe(true);
    expect(verifyData.payload.method).toBe('backup_code');
  });

  it('5. Debe RECHAZAR JWT manipulado, algoritmo "none" y tokens expirados (HTTP 401)', async () => {
    // 5a. Payload manipulado
    const [header, , sig] = issuedJwt.split('.');
    const forgedPayload = Buffer.from(JSON.stringify({ sub: 'admin', mfa: true, exp: 9999999999 })).toString('base64url');
    const tamperedJwt = `${header}.${forgedPayload}.${sig}`;

    const tamperedRes = await fetch(`${baseUrl}/auth/2fa/token/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: tamperedJwt }),
    });
    expect(tamperedRes.status).toBe(401);
    const tamperedData = await tamperedRes.json();
    expect(tamperedData.valid).toBe(false);
    expect(tamperedData.reason).toBe('INVALID_SIGNATURE');

    // 5b. Ataque alg: none
    const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const noneJwt = `${noneHeader}.${forgedPayload}.fake`;
    const noneRes = await fetch(`${baseUrl}/auth/2fa/token/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: noneJwt }),
    });
    expect(noneRes.status).toBe(401);
    const noneData = await noneRes.json();
    expect(noneData.reason).toBe('INVALID_ALGORITHM');

    // 5c. Token expirado
    const jwtSvc = new JwtService();
    const expired = jwtSvc.signSessionToken({ userId: 'exp_user', method: 'totp', ttlSeconds: 0 });
    const expCheck = jwtSvc.verifySessionToken(expired.token);
    expect(expCheck.valid).toBe(false);
    expect(expCheck.reason).toBe('TOKEN_EXPIRED');
  });

  it('6. Debe rechazar JwtService si faltan claves Ed25519 fuera de test salvo ALLOW_EPHEMERAL_JWT_KEYS=true', () => {
    const prevNodeEnv = process.env.NODE_ENV;
    const prevVitest = process.env.VITEST;
    const prevPriv = process.env.JWT_PRIVATE_KEY_PEM;
    const prevPub = process.env.JWT_PUBLIC_KEY_PEM;
    const prevAllowEphemeral = process.env.ALLOW_EPHEMERAL_JWT_KEYS;

    try {
      delete process.env.VITEST;
      delete process.env.JWT_PRIVATE_KEY_PEM;
      delete process.env.JWT_PUBLIC_KEY_PEM;
      delete process.env.ALLOW_EPHEMERAL_JWT_KEYS;
      process.env.NODE_ENV = 'production';

      expect(() => new JwtService()).toThrow(/JWT_PRIVATE_KEY_PEM/);

      process.env.ALLOW_EPHEMERAL_JWT_KEYS = 'true';
      expect(() => new JwtService()).not.toThrow();
    } finally {
      if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prevNodeEnv;

      if (prevVitest === undefined) delete process.env.VITEST;
      else process.env.VITEST = prevVitest;

      if (prevPriv === undefined) delete process.env.JWT_PRIVATE_KEY_PEM;
      else process.env.JWT_PRIVATE_KEY_PEM = prevPriv;

      if (prevPub === undefined) delete process.env.JWT_PUBLIC_KEY_PEM;
      else process.env.JWT_PUBLIC_KEY_PEM = prevPub;

      if (prevAllowEphemeral === undefined) delete process.env.ALLOW_EPHEMERAL_JWT_KEYS;
      else process.env.ALLOW_EPHEMERAL_JWT_KEYS = prevAllowEphemeral;
    }
  });

  it('7. Debe validar estrictamente iss, sub, jti y mfa en verifySessionToken', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

    const jwtSvc = new JwtService({
      privateKeyPem,
      publicKeyPem,
      issuer: 'ExpectedIssuer',
    });

    const signCustom = (payload: Record<string, unknown>) => {
      const h = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const sig = cryptoSign(null, Buffer.from(`${h}.${p}`, 'utf8'), privateKey).toString(
        'base64url'
      );
      return `${h}.${p}.${sig}`;
    };

    const futureExp = Math.floor(Date.now() / 1000) + 300;

    // 7a. Issuer diferente -> INVALID_ISSUER
    const wrongIssToken = signCustom({
      sub: 'user-1',
      iss: 'OtherIssuer',
      mfa: true,
      method: 'totp',
      jti: 'jti-1',
      iat: futureExp - 300,
      exp: futureExp,
    });
    expect(jwtSvc.verifySessionToken(wrongIssToken)).toEqual({
      valid: false,
      reason: 'INVALID_ISSUER',
    });

    // 7b. sub vacío -> INVALID_CLAIMS
    const emptySubToken = signCustom({
      sub: '   ',
      iss: 'ExpectedIssuer',
      mfa: true,
      method: 'totp',
      jti: 'jti-2',
      iat: futureExp - 300,
      exp: futureExp,
    });
    expect(jwtSvc.verifySessionToken(emptySubToken)).toEqual({
      valid: false,
      reason: 'INVALID_CLAIMS',
    });

    // 7c. jti ausente/vacío -> INVALID_CLAIMS
    const missingJtiToken = signCustom({
      sub: 'user-1',
      iss: 'ExpectedIssuer',
      mfa: true,
      method: 'totp',
      iat: futureExp - 300,
      exp: futureExp,
    });
    expect(jwtSvc.verifySessionToken(missingJtiToken)).toEqual({
      valid: false,
      reason: 'INVALID_CLAIMS',
    });
  });

  it('8. Debe emitir sessionToken con mfa: true en /verify y autorizar rutas protegidas bajo REQUIRE_USER_AUTH=true', async () => {
    const [, payloadB64] = issuedJwt.split('.');
    const decoded = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      sub?: string;
      mfa?: boolean;
      jti?: string;
      iss?: string;
    };
    expect(decoded.mfa).toBe(true);
    expect(decoded.sub).toBe(userId);
    expect(typeof decoded.jti).toBe('string');

    const prevRequireUserAuth = process.env.REQUIRE_USER_AUTH;
    process.env.REQUIRE_USER_AUTH = 'true';

    try {
      // Sin token -> 401 UNAUTHORIZED
      const noAuthStatus = await fetch(
        `${baseUrl}/auth/2fa/status?userId=${encodeURIComponent(userId)}`
      );
      expect(noAuthStatus.status).toBe(401);

      const noAuthKeys = await fetch(
        `${baseUrl}/auth/2fa/nfc/keys?userId=${encodeURIComponent(userId)}`
      );
      expect(noAuthKeys.status).toBe(401);

      // Token emitido por /verify contra otro userId -> 403 USER_MISMATCH
      const wrongUserStatus = await fetch(
        `${baseUrl}/auth/2fa/status?userId=${encodeURIComponent('otro_usuario_distinto')}`,
        { headers: { Authorization: `Bearer ${issuedJwt}` } }
      );
      expect(wrongUserStatus.status).toBe(403);
      expect((await wrongUserStatus.json()).error).toBe('USER_MISMATCH');

      // Token emitido por /verify contra el propietario -> 200 OK en status y nfc/keys
      const authStatus = await fetch(
        `${baseUrl}/auth/2fa/status?userId=${encodeURIComponent(userId)}`,
        { headers: { Authorization: `Bearer ${issuedJwt}` } }
      );
      expect(authStatus.status).toBe(200);
      const authStatusJson = await authStatus.json();
      expect(authStatusJson.isEnabled).toBe(true);

      const authKeys = await fetch(
        `${baseUrl}/auth/2fa/nfc/keys?userId=${encodeURIComponent(userId)}`,
        { headers: { Authorization: `Bearer ${issuedJwt}` } }
      );
      expect(authKeys.status).toBe(200);
      expect(Array.isArray((await authKeys.json()).keys)).toBe(true);
    } finally {
      if (prevRequireUserAuth === undefined) delete process.env.REQUIRE_USER_AUTH;
      else process.env.REQUIRE_USER_AUTH = prevRequireUserAuth;
    }
  });
});
