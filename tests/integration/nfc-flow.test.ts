import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { createTotpServer } from '../../src/api/server.js';
import { TotpEngine } from '../../motor-totp/index.js';
import { RateLimiter } from '../../src/api/middleware/rate-limit.middleware.js';

describe('Pruebas de Integración: Flujo de Llaves Físicas NFC (ISO 14443 + Anti-Clonación)', () => {
  let server: Server;
  let baseUrl: string;
  let publicKeyPem: string;
  let privateKeyPem: string;
  const testUserId = `nfc.usuario.${Date.now()}@mincyt.gob.ve`;
  const testUid = '04:a2:3f:8b:c1:12:90';
  let registeredKeyId = '';
  let sharedSecret = '';

  const signChallenge = (challengeId: string, nonce: string, counter: number): string => {
    const payload = Buffer.from(`${challengeId}:${nonce}:${counter}`, 'utf8');
    return cryptoSign('sha256', payload, privateKeyPem).toString('base64url');
  };

  beforeAll(async () => {
    const kp = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    publicKeyPem = kp.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    privateKeyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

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
    RateLimiter.clearAll();
    if (server) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('1. Debe rechazar UID NFC inválido y registrar una llave física válida', async () => {
    const badRes = await fetch(`${baseUrl}/auth/2fa/nfc/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: testUserId,
        name: 'Llave Mala',
        nfcUid: 'INVALIDO',
        publicKeyPem,
      }),
    });
    expect(badRes.status).toBe(400);

    const regRes = await fetch(`${baseUrl}/auth/2fa/nfc/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: testUserId,
        name: 'YubiKey Soberana NFC',
        nfcUid: testUid,
        publicKeyPem,
      }),
    });
    expect(regRes.status).toBe(200);
    const regData = await regRes.json();
    expect(regData.success).toBe(true);
    expect(regData.key.nfcUid).toBe('04:A2:3F:8B:C1:12:90');
    registeredKeyId = regData.key.id;

    const listRes = await fetch(`${baseUrl}/auth/2fa/nfc/keys?userId=${encodeURIComponent(testUserId)}`);
    expect(listRes.status).toBe(200);
    const listData = await listRes.json();
    expect(listData.keys).toHaveLength(1);
    expect(listData.keys[0].id).toBe(registeredKeyId);
    expect(listData.keys[0].counter).toBe(0);
  });

  it('2. Debe emitir reto NFC, verificar firma válida y actualizar contador monotónico', async () => {
    const chRes = await fetch(`${baseUrl}/auth/2fa/nfc/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId }),
    });
    expect(chRes.status).toBe(200);
    const { challenge } = await chRes.json();
    expect(challenge.challengeId).toMatch(/^nfc_ch_/);

    const verifyRes = await fetch(`${baseUrl}/auth/2fa/nfc/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: testUserId,
        nfcAssertion: {
          challengeId: challenge.challengeId,
          keyId: registeredKeyId,
          nfcUid: testUid,
          signature: signChallenge(challenge.challengeId, challenge.nonce, 1),
          counter: 1,
        },
      }),
    });
    expect(verifyRes.status).toBe(200);
    const verifyData = await verifyRes.json();
    expect(verifyData.valid).toBe(true);
    expect(verifyData.newCounter).toBe(1);

    // Reutilizar el mismo reto consumido debe fallar
    const replayRes = await fetch(`${baseUrl}/auth/2fa/nfc/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: testUserId,
        nfcAssertion: {
          challengeId: challenge.challengeId,
          keyId: registeredKeyId,
          signature: signChallenge(challenge.challengeId, challenge.nonce, 2),
          counter: 2,
        },
      }),
    });
    expect(replayRes.status).toBe(400);
    const replayData = await replayRes.json();
    expect(replayData.reason).toBe('NFC_CHALLENGE_EXPIRED');
  });

  it('3. Debe detectar clonación NFC si el contador no avanza y elevar señal NFC_CLONE_RISK', async () => {
    const chRes = await fetch(`${baseUrl}/auth/2fa/nfc/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId }),
    });
    const { challenge } = await chRes.json();

    const cloneRes = await fetch(`${baseUrl}/auth/2fa/nfc/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: testUserId,
        nfcAssertion: {
          challengeId: challenge.challengeId,
          keyId: registeredKeyId,
          nfcUid: testUid,
          signature: signChallenge(challenge.challengeId, challenge.nonce, 1),
          counter: 1,
        },
      }),
    });
    expect(cloneRes.status).toBe(400);
    const cloneData = await cloneRes.json();
    expect(cloneData.valid).toBe(false);
    expect(cloneData.reason).toBe('NFC_CLONE_DETECTED');

    const prevAdminKey = process.env.ADMIN_API_KEY;
    const testAdminKey = 'nfc-flow-admin-key-2026';
    process.env.ADMIN_API_KEY = testAdminKey;
    try {
      const riskRes = await fetch(
        `${baseUrl}/auth/2fa/security/risk?userId=${encodeURIComponent(testUserId)}`,
        {
          headers: { 'x-admin-key': testAdminKey },
        }
      );
      expect(riskRes.status).toBe(200);
      const riskData = await riskRes.json();
      expect(riskData.signals).toContain('NFC_CLONE_RISK');
    } finally {
      if (prevAdminKey === undefined) {
        delete process.env.ADMIN_API_KEY;
      } else {
        process.env.ADMIN_API_KEY = prevAdminKey;
      }
    }
  });

  it('4. Debe exigir NFC en POST /auth/2fa/verify cuando requireNfcKey=true y certificar nfcValid en JWT', async () => {
    const setupRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, issuer: 'SoberaniaNFC' }),
    });
    const setupData = await setupRes.json();
    sharedSecret = setupData.data.manualEntryKey;

    const firstToken = TotpEngine.generateToken(sharedSecret, { step: TotpEngine.getCurrentStep() - 1 });
    await fetch(`${baseUrl}/auth/2fa/verify-setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, token: firstToken }),
    });

    const missingNfcRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: testUserId,
        token: TotpEngine.generateToken(sharedSecret),
        requireNfcKey: true,
      }),
    });
    expect(missingNfcRes.status).toBe(400);
    const missingNfcData = await missingNfcRes.json();
    expect(missingNfcData.reason).toBe('NFC_REQUIRED');
    expect(missingNfcData.nfcValid).toBe(false);

    const chRes = await fetch(`${baseUrl}/auth/2fa/nfc/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId }),
    });
    const { challenge } = await chRes.json();

    const okRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: testUserId,
        token: TotpEngine.generateToken(sharedSecret),
        requireNfcKey: true,
        nfcAssertion: {
          challengeId: challenge.challengeId,
          keyId: registeredKeyId,
          nfcUid: testUid,
          signature: signChallenge(challenge.challengeId, challenge.nonce, 2),
          counter: 2,
        },
      }),
    });
    expect(okRes.status).toBe(200);
    const okData = await okRes.json();
    expect(okData.valid).toBe(true);
    expect(okData.nfcValid).toBe(true);
    expect(okData.sessionToken).toBeTruthy();

    const jwtRes = await fetch(`${baseUrl}/auth/2fa/token/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: okData.sessionToken }),
    });
    expect(jwtRes.status).toBe(200);
    const jwtData = await jwtRes.json();
    expect(jwtData.valid).toBe(true);
    expect(jwtData.payload.nfcValid).toBe(true);
  });

  it('5. Debe parsear payloads NDEF otpauth:// y permitir eliminar llaves NFC registradas', async () => {
    const ndefRes = await fetch(`${baseUrl}/auth/2fa/nfc/parse-ndef`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        payload: 'otpauth://totp/Soberania:nfc%40gob.ve?secret=JBSWY3DPEHPK3PXP&issuer=Soberania',
      }),
    });
    expect(ndefRes.status).toBe(200);
    const ndefData = await ndefRes.json();
    expect(ndefData.parsed.account).toBe('nfc@gob.ve');
    expect(ndefData.parsed.issuer).toBe('Soberania');

    const statusBefore = await (
      await fetch(`${baseUrl}/auth/2fa/status?userId=${encodeURIComponent(testUserId)}`)
    ).json();
    expect(statusBefore.nfcKeysCount).toBe(1);

    const removeRes = await fetch(`${baseUrl}/auth/2fa/nfc/remove`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, keyId: registeredKeyId }),
    });
    expect(removeRes.status).toBe(200);

    const notFoundRes = await fetch(`${baseUrl}/auth/2fa/nfc/remove`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: testUserId, keyId: registeredKeyId }),
    });
    expect(notFoundRes.status).toBe(404);
  });

  it('6. Debe persistir llaves NFC, retos y contador anti-clonación en SQLite tras reiniciar el servidor', async () => {
    const persistUser = `nfc.restart.${Date.now()}@mincyt.gob.ve`;
    const regRes = await fetch(`${baseUrl}/auth/2fa/nfc/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: persistUser,
        name: 'Llave Persistente NFC',
        nfcUid: testUid,
        publicKeyPem,
        initialCounter: 5,
      }),
    });
    expect(regRes.status).toBe(200);
    const { key } = await regRes.json();

    const ch1Res = await fetch(`${baseUrl}/auth/2fa/nfc/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: persistUser }),
    });
    const { challenge: ch1 } = await ch1Res.json();

    // Simular reinicio completo del servidor
    await new Promise<void>((resolve) => server.close(() => resolve()));
    server = await createTotpServer();
    await new Promise<void>((resolve) => {
      server.listen(0, () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;

    // La llave sigue listada con su contador persistido
    const keysAfterRestart = await (
      await fetch(`${baseUrl}/auth/2fa/nfc/keys?userId=${encodeURIComponent(persistUser)}`)
    ).json();
    expect(keysAfterRestart.keys).toHaveLength(1);
    expect(keysAfterRestart.keys[0].id).toBe(key.id);
    expect(keysAfterRestart.keys[0].counter).toBe(5);

    // El reto emitido antes del reinicio sigue siendo válido y avanza el contador a 6
    const verifyOk = await fetch(`${baseUrl}/auth/2fa/nfc/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: persistUser,
        nfcAssertion: {
          challengeId: ch1.challengeId,
          keyId: key.id,
          nfcUid: testUid,
          signature: signChallenge(ch1.challengeId, ch1.nonce, 6),
          counter: 6,
        },
      }),
    });
    expect(verifyOk.status).toBe(200);
    expect((await verifyOk.json()).newCounter).toBe(6);

    // Tras otro reinicio, intentar reutilizar contador <= 6 debe detectarse como clonación
    await new Promise<void>((resolve) => server.close(() => resolve()));
    server = await createTotpServer();
    await new Promise<void>((resolve) => {
      server.listen(0, () => resolve());
    });
    const addr2 = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr2.port}`;

    const ch2Res = await fetch(`${baseUrl}/auth/2fa/nfc/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: persistUser }),
    });
    const { challenge: ch2 } = await ch2Res.json();

    const cloneAttempt = await fetch(`${baseUrl}/auth/2fa/nfc/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId: persistUser,
        nfcAssertion: {
          challengeId: ch2.challengeId,
          keyId: key.id,
          nfcUid: testUid,
          signature: signChallenge(ch2.challengeId, ch2.nonce, 6),
          counter: 6,
        },
      }),
    });
    expect(cloneAttempt.status).toBe(400);
    expect((await cloneAttempt.json()).reason).toBe('NFC_CLONE_DETECTED');
  });
});
