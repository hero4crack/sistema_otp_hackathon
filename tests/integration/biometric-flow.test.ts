import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createTotpServer } from '../../src/api/server.js';
import { TotpEngine } from '../../motor-totp/index.js';

describe('API Biometría Obligatoria — POST /auth/2fa/biometric* y /verify', () => {
  let server: Server;
  let baseUrl: string;
  const userId = `bio_api_user_${Date.now()}`;
  let secret: string;

  beforeAll(async () => {
    server = await createTotpServer();
    await new Promise<void>((resolve) => {
      server.listen(0, () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;

    // Registrar y activar 2FA base para el usuario de prueba
    const setupRes = await fetch(`${baseUrl}/auth/2fa/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, issuer: 'BiometricTest' }),
    });
    const setupJson = await setupRes.json();
    secret = setupJson.data.manualEntryKey;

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

  it('1. Debe emitir un reto biométrico criptográfico vía POST /auth/2fa/biometric/challenge', async () => {
    const res = await fetch(`${baseUrl}/auth/2fa/biometric/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, ttlMs: 60000 }),
    });

    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const data = await res.json();
    expect(data.success).toBe(true);
    expect(data.challenge.userId).toBe(userId);
    expect(data.challenge.userVerification).toBe('required');
    expect(data.challenge.challengeId).toMatch(/^bio_/);
    expect(data.challenge.nonce.length).toBeGreaterThan(16);
  });

  it('2. Debe rechazar /auth/2fa/verify con BIOMETRICS_REQUIRED si requireBiometrics=true y falta biometricProof', async () => {
    const token = TotpEngine.generateToken(secret);
    const res = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, token, requireBiometrics: true }),
    });

    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.valid).toBe(false);
    expect(data.reason).toBe('BIOMETRICS_REQUIRED');
    expect(data.biometricValid).toBe(false);
  });

  it('3. Debe rechazar credencial no registrada y aprobar tras registrarla con firma ECDSA real', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

    // 3a. Sin registro previo -> CREDENTIAL_NOT_REGISTERED
    const chUnregRes = await fetch(`${baseUrl}/auth/2fa/biometric/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId }),
    });
    const { challenge: chUnreg } = await chUnregRes.json();

    const unregVerifyRes = await fetch(`${baseUrl}/auth/2fa/biometric/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        biometricProof: {
          challengeId: chUnreg.challengeId,
          userId,
          credentialId: 'cred_no_registrada',
          signature: 'ZmFrZV9zaWduYXR1cmU',
          type: 'fingerprint',
        },
      }),
    });
    expect(unregVerifyRes.status).toBe(400);
    const unregData = await unregVerifyRes.json();
    expect(unregData.success).toBe(false);
    expect(unregData.error).toBe('CREDENTIAL_NOT_REGISTERED');
    expect(unregData.reason).toBe('CREDENTIAL_NOT_REGISTERED');

    // 3a-bis. Rechazo consistente INVALID_BIOMETRIC_KEY si la clave pública no es válida
    const badKeyRegRes = await fetch(`${baseUrl}/auth/2fa/biometrics/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        credentialId: 'cred_invalida',
        publicKeyPem: 'NO_ES_UN_PEM_VALIDO',
        type: 'platform',
      }),
    });
    expect(badKeyRegRes.status).toBe(400);
    const badKeyData = await badKeyRegRes.json();
    expect(badKeyData.success).toBe(false);
    expect(badKeyData.error).toBe('INVALID_BIOMETRIC_KEY');

    // 3b. Registrar clave pública real vía POST /auth/2fa/biometrics/register
    const regRes = await fetch(`${baseUrl}/auth/2fa/biometrics/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        credentialId: 'cred_bio_api_1',
        publicKeyPem,
        type: 'fingerprint',
      }),
    });
    expect(regRes.status).toBe(200);
    const regData = await regRes.json();
    expect(regData.success).toBe(true);

    // 3c. Emitir reto y verificar /auth/2fa/verify con firma ECDSA real
    const chRes = await fetch(`${baseUrl}/auth/2fa/biometric/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId }),
    });
    const { challenge } = await chRes.json();

    const payload = Buffer.from(`${challenge.challengeId}:${userId}:${challenge.nonce}`, 'utf8');
    const signature = cryptoSign('sha256', payload, privateKey).toString('base64url');

    const proof = {
      challengeId: challenge.challengeId,
      userId,
      credentialId: 'cred_bio_api_1',
      signature,
      type: 'fingerprint',
    };

    const token = TotpEngine.generateToken(secret);
    const verifyRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        token,
        requireBiometrics: true,
        biometricProof: proof,
      }),
    });

    expect(verifyRes.status).toBe(200);
    const verifyData = await verifyRes.json();
    expect(verifyData.valid).toBe(true);
    expect(verifyData.biometricValid).toBe(true);

    // 3d. Reintentar con el mismo reto biométrico -> CHALLENGE_NOT_FOUND
    const replayRes = await fetch(`${baseUrl}/auth/2fa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        token,
        requireBiometrics: true,
        biometricProof: proof,
      }),
    });
    expect(replayRes.status).toBe(400);
    const replayData = await replayRes.json();
    expect(replayData.valid).toBe(false);
    expect(replayData.reason).toBe('CHALLENGE_NOT_FOUND');
  });

  it('4. Debe validar pruebas biométricas en POST /auth/2fa/biometric/verify y rechazar firmas falsas', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

    await fetch(`${baseUrl}/auth/2fa/biometrics/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        credentialId: 'cred_bio_standalone',
        publicKeyPem,
        type: 'webauthn',
      }),
    });

    const chRes = await fetch(`${baseUrl}/auth/2fa/biometric/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId }),
    });
    const { challenge } = await chRes.json();

    const payload = Buffer.from(`${challenge.challengeId}:${userId}:${challenge.nonce}`, 'utf8');
    const validSignature = cryptoSign('sha256', payload, privateKey).toString('base64url');

    const okRes = await fetch(`${baseUrl}/auth/2fa/biometric/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        biometricProof: {
          challengeId: challenge.challengeId,
          userId,
          credentialId: 'cred_bio_standalone',
          signature: validSignature,
          type: 'webauthn',
        },
      }),
    });
    expect(okRes.status).toBe(200);
    const okData = await okRes.json();
    expect(okData.valid).toBe(true);
    expect(okData.credentialId).toBe('cred_bio_standalone');

    // Probar firma inválida contra nuevo reto
    const chRes2 = await fetch(`${baseUrl}/auth/2fa/biometric/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId }),
    });
    const { challenge: ch2 } = await chRes2.json();

    const badRes = await fetch(`${baseUrl}/auth/2fa/biometric/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        biometricProof: {
          challengeId: ch2.challengeId,
          userId,
          credentialId: 'cred_bio_standalone',
          signature: 'ZmFrZV9zaWduYXR1cmVfMTIzNA',
          type: 'webauthn',
        },
      }),
    });
    expect(badRes.status).toBe(400);
    const badData = await badRes.json();
    expect(badData.valid).toBe(false);
    expect(badData.reason).toBe('INVALID_BIOMETRIC_PROOF');
  });

  it('5. Debe conservar credenciales y retos biométricos en SQLite tras reiniciar el servidor', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

    const regRes = await fetch(`${baseUrl}/auth/2fa/biometrics/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        credentialId: 'cred_persist_restart',
        publicKeyPem,
        type: 'platform',
      }),
    });
    expect(regRes.status).toBe(200);

    const chRes = await fetch(`${baseUrl}/auth/2fa/biometric/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId }),
    });
    expect(chRes.status).toBe(200);
    const { challenge } = await chRes.json();

    // Simular reinicio completo cerrando el servidor actual y levantando una nueva instancia
    await new Promise<void>((resolve) => server.close(() => resolve()));
    server = await createTotpServer();
    await new Promise<void>((resolve) => {
      server.listen(0, () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const statusRes = await fetch(`${baseUrl}/auth/2fa/status?userId=${encodeURIComponent(userId)}`);
    expect(statusRes.status).toBe(200);
    const statusData = await statusRes.json();
    expect(statusData.biometricCredentialsCount).toBeGreaterThanOrEqual(1);

    const payload = Buffer.from(`${challenge.challengeId}:${userId}:${challenge.nonce}`, 'utf8');
    const signature = cryptoSign('sha256', payload, privateKey).toString('base64url');

    const verifyAfterRestart = await fetch(`${baseUrl}/auth/2fa/biometric/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        biometricProof: {
          challengeId: challenge.challengeId,
          userId,
          credentialId: 'cred_persist_restart',
          signature,
          type: 'platform',
        },
      }),
    });
    expect(verifyAfterRestart.status).toBe(200);
    const verifyData = await verifyAfterRestart.json();
    expect(verifyData.valid).toBe(true);
    expect(verifyData.credentialId).toBe('cred_persist_restart');
  });
});
