/**
 * Protección Biométrica Obligatoria (FIDO2 / WebAuthn User Verification)
 * Exige registro de credencial con clave pública real y verificación criptográfica estricta.
 */

import {
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import type {
  BiometricChallenge,
  BiometricCredentialRecord,
  BiometricProof,
  BiometricVerifyResult,
} from './types.js';

export interface RegisterBiometricCredentialInput {
  userId: string;
  credentialId: string;
  publicKeyPem: string;
  type?: 'fingerprint' | 'face' | 'webauthn' | 'platform';
  signCount?: number;
}

export class BiometricGuard {
  private static readonly DEFAULT_TTL_MS = 120_000; // 2 minutos
  private readonly challenges = new Map<string, BiometricChallenge>();
  private readonly credentials = new Map<string, BiometricCredentialRecord>();
  private readonly rpId: string;
  private readonly expectedOrigin?: string;

  constructor(
    rpId = process.env.WEBAUTHN_RP_ID?.trim() || 'localhost',
    expectedOrigin = process.env.WEBAUTHN_ORIGIN?.trim() || undefined
  ) {
    this.rpId = rpId;
    this.expectedOrigin = expectedOrigin;
  }

  getRpId(): string {
    return this.rpId;
  }

  /**
   * Registra una credencial biométrica con su clave pública PEM real (ECDSA/Ed25519/RSA)
   */
  registerCredential(input: RegisterBiometricCredentialInput): BiometricCredentialRecord {
    const userId = input.userId?.trim();
    const credentialId = input.credentialId?.trim();
    if (!userId) throw new Error('userId es obligatorio para registrar una credencial biométrica.');
    if (!credentialId) throw new Error('credentialId es obligatorio.');
    if (!input.publicKeyPem?.trim()) {
      throw new Error('publicKeyPem es obligatorio: no se permiten credenciales sin clave pública real.');
    }

    // Validar que el PEM sea una clave pública criptográfica real
    createPublicKey(input.publicKeyPem);

    const record: BiometricCredentialRecord = {
      userId,
      credentialId,
      publicKeyPem: input.publicKeyPem,
      type: input.type ?? 'webauthn',
      signCount: input.signCount ?? 0,
      createdAt: new Date().toISOString(),
    };

    this.credentials.set(`${userId}:${credentialId}`, record);
    return record;
  }

  /**
   * Registra una credencial WebAuthn real a partir de su clave pública SPKI en Base64/Base64URL
   */
  registerSpkiCredential(input: {
    userId: string;
    credentialId: string;
    spkiBase64: string;
    type?: 'fingerprint' | 'face' | 'webauthn' | 'platform';
  }): BiometricCredentialRecord {
    const spkiBuf = Buffer.from(input.spkiBase64, 'base64url');
    const keyObj = createPublicKey({ key: spkiBuf, format: 'der', type: 'spki' });
    const publicKeyPem = keyObj.export({ type: 'spki', format: 'pem' }).toString();
    return this.registerCredential({
      userId: input.userId,
      credentialId: input.credentialId,
      publicKeyPem,
      type: input.type ?? 'webauthn',
    });
  }

  /**
   * Verifica una aserción real de WebAuthn (authenticatorData + clientDataJSON + signature)
   * exigiendo rpIdHash, origin, flags UP/UV, firma sobre bytes crudos y signCount anti-clonación.
   */
  verifyWebAuthnAssertion(input: {
    challengeId: string;
    userId: string;
    credentialId: string;
    authenticatorDataB64: string;
    clientDataJsonB64: string;
    signatureB64: string;
    expectedOrigin?: string;
  }): BiometricVerifyResult {
    const challenge = this.challenges.get(input.challengeId);
    if (!challenge) {
      return { valid: false, reason: 'CHALLENGE_NOT_FOUND' };
    }
    this.challenges.delete(input.challengeId);

    if (Date.now() > challenge.expiresAt) {
      return { valid: false, reason: 'CHALLENGE_EXPIRED' };
    }
    if (input.userId !== challenge.userId) {
      return { valid: false, reason: 'USER_MISMATCH' };
    }

    const registered = this.credentials.get(`${input.userId}:${input.credentialId}`);
    if (!registered) {
      return { valid: false, reason: 'CREDENTIAL_NOT_REGISTERED' };
    }

    try {
      // Hashear sobre los bytes crudos decodificados sin reformatear el JSON
      const clientDataBuf = Buffer.from(input.clientDataJsonB64, 'base64url');
      const clientData = JSON.parse(clientDataBuf.toString('utf8')) as {
        type?: string;
        challenge?: string;
        origin?: string;
      };
      if (clientData.type !== 'webauthn.get' || clientData.challenge !== challenge.nonce) {
        return { valid: false, reason: 'INVALID_BIOMETRIC_PROOF' };
      }

      const expectedOrigin = input.expectedOrigin ?? this.expectedOrigin;
      if (expectedOrigin) {
        if (clientData.origin !== expectedOrigin) {
          return { valid: false, reason: 'ORIGIN_MISMATCH' };
        }
      } else if (clientData.origin) {
        const originUrl = new URL(clientData.origin);
        const targetRpId = challenge.rpId || this.rpId;
        const validLocalAlias = targetRpId === 'localhost' && originUrl.hostname === '127.0.0.1';
        if (originUrl.hostname !== targetRpId && !validLocalAlias) {
          return { valid: false, reason: 'ORIGIN_MISMATCH' };
        }
      }

      const authData = Buffer.from(input.authenticatorDataB64, 'base64url');
      if (authData.length < 37) {
        return { valid: false, reason: 'INVALID_BIOMETRIC_PROOF' };
      }

      // Primeros 32 bytes: SHA-256(rpId)
      const expectedRpIdHash = createHash('sha256')
        .update(challenge.rpId || this.rpId)
        .digest();
      if (!timingSafeEqual(authData.subarray(0, 32), expectedRpIdHash)) {
        return { valid: false, reason: 'RP_ID_MISMATCH' };
      }

      // Byte 32 de authenticatorData: bit 0 = UP (User Present), bit 2 = UV (User Verified / Huella)
      const flags = authData[32];
      const userPresent = (flags & 0x01) !== 0;
      const userVerified = (flags & 0x04) !== 0;
      if (!userPresent || !userVerified) {
        return { valid: false, reason: 'INVALID_BIOMETRIC_PROOF' };
      }

      // Bytes 33..36: signCount (uint32 big-endian) anti-clonación
      const signCount = authData.readUInt32BE(33);
      const prevCount = registered.signCount ?? 0;
      if (prevCount > 0 && signCount <= prevCount) {
        return { valid: false, reason: 'CLONE_DETECTED' };
      }

      const clientDataHash = createHash('sha256').update(clientDataBuf).digest();
      const signedPayload = Buffer.concat([authData, clientDataHash]);
      const sigBuf = Buffer.from(input.signatureB64, 'base64url');

      const valid = cryptoVerify('sha256', signedPayload, registered.publicKeyPem, sigBuf);
      if (!valid) {
        return { valid: false, reason: 'INVALID_BIOMETRIC_PROOF' };
      }

      registered.signCount = signCount;

      return {
        valid: true,
        verifiedAt: new Date().toISOString(),
        credentialId: input.credentialId,
        signCount,
      };
    } catch {
      return { valid: false, reason: 'INVALID_BIOMETRIC_PROOF' };
    }
  }

  /**
   * Obtiene las credenciales biométricas registradas de un usuario
   */
  getCredentialsByUser(userId: string): BiometricCredentialRecord[] {
    const prefix = `${userId}:`;
    const list: BiometricCredentialRecord[] = [];
    for (const [key, val] of this.credentials.entries()) {
      if (key.startsWith(prefix)) list.push(val);
    }
    return list;
  }

  /**
   * Genera un reto biométrico criptográfico de un solo uso con userVerification: 'required'
   */
  createChallenge(userId: string, ttlMs = BiometricGuard.DEFAULT_TTL_MS): BiometricChallenge {
    if (!userId || !userId.trim()) {
      throw new Error('userId es obligatorio para generar un reto biométrico.');
    }

    const now = Date.now();
    const challenge: BiometricChallenge = {
      challengeId: `bio_${randomBytes(12).toString('hex')}`,
      userId: userId.trim(),
      nonce: randomBytes(32).toString('base64url'),
      rpId: this.rpId,
      userVerification: 'required',
      createdAt: now,
      expiresAt: now + ttlMs,
    };

    this.challenges.set(challenge.challengeId, challenge);
    return challenge;
  }

  /**
   * Verifica criptográficamente la prueba biométrica contra el reto emitido y la clave pública registrada.
   * Nunca aprueba firmas sin verificación criptográfica real.
   */
  verifyProof(proof: BiometricProof | null | undefined, expectedUserId?: string): BiometricVerifyResult {
    if (!proof) {
      return { valid: false, reason: 'BIOMETRICS_REQUIRED' };
    }

    const challenge = this.challenges.get(proof.challengeId);
    if (!challenge) {
      return { valid: false, reason: 'CHALLENGE_NOT_FOUND' };
    }

    // Consumir el reto inmediatamente para evitar ataques de repetición
    this.challenges.delete(proof.challengeId);

    if (Date.now() > challenge.expiresAt) {
      return { valid: false, reason: 'CHALLENGE_EXPIRED' };
    }

    if (proof.userId !== challenge.userId || (expectedUserId && proof.userId !== expectedUserId)) {
      return { valid: false, reason: 'USER_MISMATCH' };
    }

    if (!proof.credentialId || !proof.signature) {
      return { valid: false, reason: 'INVALID_BIOMETRIC_PROOF' };
    }

    const registered = this.credentials.get(`${proof.userId}:${proof.credentialId}`);
    if (!registered) {
      return { valid: false, reason: 'CREDENTIAL_NOT_REGISTERED' };
    }

    try {
      const payload = Buffer.from(`${challenge.challengeId}:${challenge.userId}:${challenge.nonce}`, 'utf8');
      const sigBuf = Buffer.from(proof.signature, 'base64url');
      if (sigBuf.length === 0) {
        return { valid: false, reason: 'INVALID_BIOMETRIC_PROOF' };
      }

      const isSignatureValid =
        cryptoVerify('sha256', payload, registered.publicKeyPem, sigBuf) ||
        cryptoVerify(null, payload, registered.publicKeyPem, sigBuf);

      if (!isSignatureValid) {
        return { valid: false, reason: 'INVALID_BIOMETRIC_PROOF' };
      }
    } catch {
      return { valid: false, reason: 'INVALID_BIOMETRIC_PROOF' };
    }

    return {
      valid: true,
      verifiedAt: new Date().toISOString(),
      credentialId: proof.credentialId,
    };
  }

  /**
   * Hidrata en memoria una credencial biométrica previamente persistida.
   */
  hydrateCredential(record: BiometricCredentialRecord): void {
    this.credentials.set(`${record.userId}:${record.credentialId}`, { ...record });
  }

  /**
   * Hidrata en memoria un reto biométrico previamente persistido.
   */
  hydrateChallenge(challenge: BiometricChallenge): void {
    this.challenges.set(challenge.challengeId, { ...challenge });
  }

  /**
   * Elimina de memoria un reto biométrico (por ejemplo tras consumo atómico en almacenamiento externo).
   */
  removeChallenge(challengeId: string): void {
    this.challenges.delete(challengeId);
  }

  /**
   * Limpia retos expirados de memoria
   */
  cleanupExpired(): number {
    const now = Date.now();
    let removed = 0;
    for (const [id, ch] of this.challenges.entries()) {
      if (now > ch.expiresAt) {
        this.challenges.delete(id);
        removed++;
      }
    }
    return removed;
  }
}
