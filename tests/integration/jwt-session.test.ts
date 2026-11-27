import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { verify as cryptoVerify } from 'node:crypto';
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
});
