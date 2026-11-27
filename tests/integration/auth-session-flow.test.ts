import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createTotpServer } from '../../src/api/server.js';
import { TotpEngine } from '../../motor-totp/index.js';

function buildAuthenticatorData(rpId: string, flags: number, signCount: number): Buffer {
  const rpIdHash = createHash('sha256').update(rpId).digest();
  const flagsBuf = Buffer.from([flags]);
  const signCountBuf = Buffer.alloc(4);
  signCountBuf.writeUInt32BE(signCount, 0);
  return Buffer.concat([rpIdHash, flagsBuf, signCountBuf]);
}

function extractSidCookie(res: Response): string {
  const setCookie = res.headers.get('set-cookie') || '';
  const match = setCookie.match(/sid=([^;]+)/);
  return match ? match[1] : '';
}

describe('Flujo Soberano de Autenticación (Cédula + Contraseña + TOTP + WebAuthn + Cookie HttpOnly)', () => {
  let server: Server;
  let baseUrl: string;
  const cedula = `V-${Math.floor(10000000 + Math.random() * 89999999)}`;
  const password = 'ClaveSegura2026!';
  let totpSecret = '';

  beforeAll(async () => {
    server = await createTotpServer();
    await new Promise<void>((resolve) => {
      server.listen(0, () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  });

  it('0. Registra usuario de forma simple (Cédula + Contraseña sin TOTP) en /auth/register', async () => {
    const simpleCedula = `V-${Math.floor(10000000 + Math.random() * 89999999)}`;
    const regRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cedula: simpleCedula, password }),
    });
    expect(regRes.status).toBe(200);
    const sid = extractSidCookie(regRes);
    expect(sid.length).toBeGreaterThan(16);

    const sessionRes = await fetch(`${baseUrl}/auth/session`, {
      headers: { Cookie: `sid=${sid}` },
    });
    expect(sessionRes.status).toBe(200);
    const sessionJson = await sessionRes.json();
    expect(sessionJson.authenticated).toBe(true);
    expect(sessionJson.cedula).toBe(simpleCedula);
  });

  it('1. Registra usuario con Cédula, Contraseña y confirmación TOTP emitiendo cookie HttpOnly', async () => {
    const initRes = await fetch(`${baseUrl}/auth/register/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cedula, password }),
    });
    expect(initRes.status).toBe(200);
    const initJson = await initRes.json();
    expect(initJson.success).toBe(true);
    expect(initJson.data.otpauthUrl).toContain('otpauth://totp/');
    totpSecret = initJson.data.manualEntryKey;

    const firstToken = TotpEngine.generateToken(totpSecret, {
      step: TotpEngine.getCurrentStep() - 1,
    });
    const confirmRes = await fetch(`${baseUrl}/auth/register/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cedula, token: firstToken }),
    });
    expect(confirmRes.status).toBe(200);
    const setCookie = confirmRes.headers.get('set-cookie') || '';
    expect(setCookie).toContain('sid=');
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('SameSite=Lax');

    const sid = extractSidCookie(confirmRes);
    const sessionRes = await fetch(`${baseUrl}/auth/session`, {
      headers: { Cookie: `sid=${sid}` },
    });
    expect(sessionRes.status).toBe(200);
    const sessionJson = await sessionRes.json();
    expect(sessionJson.authenticated).toBe(true);
    expect(sessionJson.cedula).toBe(cedula);

    // Registro duplicado debe rechazarse con 409
    const dupRes = await fetch(`${baseUrl}/auth/register/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cedula, password }),
    });
    expect(dupRes.status).toBe(409);
  });

  it('2. Valida /auth/login con Cédula + Contraseña + TOTP, bloquea replay y permite logout', async () => {
    const noUserRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        cedula: 'V-00000001',
        password,
      }),
    });
    expect(noUserRes.status).toBe(404);
    expect((await noUserRes.json()).error).toBe('USER_NOT_FOUND');

    const badPassRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        cedula,
        password: 'IncorrectaPassword',
        token: TotpEngine.generateToken(totpSecret),
      }),
    });
    expect(badPassRes.status).toBe(401);

    const token = TotpEngine.generateToken(totpSecret);
    const loginRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cedula, password, token }),
    });
    expect(loginRes.status).toBe(200);
    const sid = extractSidCookie(loginRes);
    expect(sid.length).toBeGreaterThan(16);

    // Login posterior solo con Cédula + Contraseña (sin TOTP en el formulario) también funciona
    const passOnlyLogin = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cedula, password }),
    });
    expect(passOnlyLogin.status).toBe(200);
    expect(extractSidCookie(passOnlyLogin).length).toBeGreaterThan(16);

    // Replay del mismo código TOTP debe ser rechazado
    const replayRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cedula, password, token }),
    });
    expect(replayRes.status).toBe(401);
    const replayJson = await replayRes.json();
    expect(replayJson.error).toBe('REPLAY_DETECTED');

    // Logout invalida la cookie de sesión
    const logoutRes = await fetch(`${baseUrl}/auth/logout`, {
      method: 'POST',
      headers: { Cookie: `sid=${sid}` },
    });
    expect(logoutRes.status).toBe(200);

    const afterLogout = await fetch(`${baseUrl}/auth/session`, {
      headers: { Cookie: `sid=${sid}` },
    });
    expect(afterLogout.status).toBe(401);
  });

  it('3. Verifica WebAuthn estricto (rpIdHash, origin, UV, firma y signCount anti-clonación)', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const spkiBase64 = Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).toString(
      'base64url'
    );
    const credentialId = `cred_webauthn_${Date.now()}`;

    const regRes = await fetch(`${baseUrl}/auth/2fa/biometrics/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: cedula, credentialId, spkiBase64, type: 'platform' }),
    });
    expect(regRes.status).toBe(200);

    const signAssertion = async (opts: {
      rpId: string;
      origin: string;
      flags: number;
      signCount: number;
    }) => {
      const chRes = await fetch(`${baseUrl}/auth/2fa/biometrics/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: cedula }),
      });
      const { challenge } = await chRes.json();

      const clientDataBuf = Buffer.from(
        JSON.stringify({
          type: 'webauthn.get',
          challenge: challenge.nonce,
          origin: opts.origin,
        }),
        'utf8'
      );
      const authData = buildAuthenticatorData(opts.rpId, opts.flags, opts.signCount);
      const clientDataHash = createHash('sha256').update(clientDataBuf).digest();
      const signature = cryptoSign(
        'sha256',
        Buffer.concat([authData, clientDataHash]),
        privateKey
      ).toString('base64url');

      return fetch(`${baseUrl}/auth/webauthn/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          cedula,
          challengeId: challenge.challengeId,
          credentialId,
          authenticatorDataB64: authData.toString('base64url'),
          clientDataJsonB64: clientDataBuf.toString('base64url'),
          signatureB64: signature,
        }),
      });
    };

    // a) rpIdHash incorrecto -> RP_ID_MISMATCH
    const badRp = await signAssertion({
      rpId: 'evil.com',
      origin: baseUrl,
      flags: 0x05,
      signCount: 1,
    });
    expect(badRp.status).toBe(401);
    expect((await badRp.json()).error).toBe('RP_ID_MISMATCH');

    // b) origin incorrecto -> ORIGIN_MISMATCH
    const badOrigin = await signAssertion({
      rpId: 'localhost',
      origin: 'https://evil.com',
      flags: 0x05,
      signCount: 1,
    });
    expect(badOrigin.status).toBe(401);
    expect((await badOrigin.json()).error).toBe('ORIGIN_MISMATCH');

    // c) Login válido con signCount = 1 -> 200 + HttpOnly cookie
    const okLogin = await signAssertion({
      rpId: 'localhost',
      origin: baseUrl,
      flags: 0x05,
      signCount: 1,
    });
    expect(okLogin.status).toBe(200);
    const okJson = await okLogin.json();
    expect(okJson.success).toBe(true);
    expect(okJson.signCount).toBe(1);
    expect(extractSidCookie(okLogin).length).toBeGreaterThan(16);

    // d) Reuso con signCount <= 1 -> CLONE_DETECTED
    const cloneAttempt = await signAssertion({
      rpId: 'localhost',
      origin: baseUrl,
      flags: 0x05,
      signCount: 1,
    });
    expect(cloneAttempt.status).toBe(401);
    expect((await cloneAttempt.json()).error).toBe('CLONE_DETECTED');
  });
});
