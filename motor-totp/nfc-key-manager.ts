/**
 * Gestor de Llaves Físicas NFC (FIDO2/WebAuthn Cross-Platform NFC & OATH NDEF)
 * Exige UID NFC válido (ISO/IEC 14443), clave pública real y contador monotónico anti-clonación.
 */

import { createPublicKey, randomBytes, verify as cryptoVerify } from 'node:crypto';
import { parseOtpUri } from './uri-parser.js';
import type {
  NfcAssertion,
  NfcChallenge,
  NfcPhysicalKey,
  NfcVerifyResult,
  ParsedOtpUri,
} from './types.js';

export interface RegisterNfcKeyInput {
  userId: string;
  name: string;
  nfcUid: string;
  publicKeyPem: string;
  credentialId?: string;
  initialCounter?: number;
}

export class NfcKeyManager {
  private static readonly DEFAULT_TTL_MS = 120_000;
  private readonly keysByUser = new Map<string, NfcPhysicalKey[]>();
  private readonly challenges = new Map<string, NfcChallenge>();

  /**
   * Normaliza y valida un UID NFC al formato hexadecimal ISO/IEC 14443 (4, 7 o 10 bytes)
   */
  static normalizeNfcUid(uid: string): string {
    const rawHex = uid.trim().replace(/[\s:-]/g, '').toUpperCase();
    if (!/^[0-9A-F]+$/.test(rawHex) || ![8, 14, 20].includes(rawHex.length)) {
      throw new Error(
        `nfcUid inválido ('${uid}'). Debe tener 4, 7 o 10 bytes hexadecimales (ej: 04:A2:3F:8B:C1:12).`
      );
    }
    return rawHex.match(/.{2}/g)!.join(':');
  }

  /**
   * Registra una nueva llave física NFC asociada al usuario con clave pública PEM obligatoria
   */
  registerKey(input: RegisterNfcKeyInput): NfcPhysicalKey {
    const userId = input.userId?.trim();
    if (!userId) throw new Error('userId es obligatorio para registrar una llave NFC.');
    if (!input.name?.trim()) throw new Error('El nombre de la llave NFC es obligatorio.');
    if (!input.publicKeyPem?.trim()) {
      throw new Error('publicKeyPem es obligatorio para registrar una llave física NFC.');
    }

    // Validar que el PEM sea una clave pública criptográfica válida
    createPublicKey(input.publicKeyPem);

    const key: NfcPhysicalKey = {
      id: `nfc_${randomBytes(8).toString('hex')}`,
      userId,
      name: input.name.trim(),
      nfcUid: NfcKeyManager.normalizeNfcUid(input.nfcUid),
      credentialId: input.credentialId || `cred_nfc_${randomBytes(12).toString('hex')}`,
      publicKeyPem: input.publicKeyPem,
      counter: input.initialCounter ?? 0,
      transports: ['nfc'],
      createdAt: new Date().toISOString(),
    };

    const existing = this.keysByUser.get(userId) ?? [];
    existing.push(key);
    this.keysByUser.set(userId, existing);
    return key;
  }

  /**
   * Lista todas las llaves físicas NFC vinculadas a un usuario
   */
  getKeysByUser(userId: string): NfcPhysicalKey[] {
    return [...(this.keysByUser.get(userId) ?? [])];
  }

  /**
   * Elimina una llave física NFC registrada
   */
  removeKey(userId: string, keyId: string): boolean {
    const keys = this.keysByUser.get(userId);
    if (!keys) return false;
    const filtered = keys.filter((k) => k.id !== keyId);
    if (filtered.length === keys.length) return false;
    this.keysByUser.set(userId, filtered);
    return true;
  }

  /**
   * Genera un reto criptográfico para tocar la llave física NFC (Tap)
   */
  createChallenge(userId: string, ttlMs = NfcKeyManager.DEFAULT_TTL_MS): NfcChallenge {
    const keys = this.getKeysByUser(userId);
    const now = Date.now();
    const challenge: NfcChallenge = {
      challengeId: `nfc_ch_${randomBytes(12).toString('hex')}`,
      userId,
      nonce: randomBytes(32).toString('base64url'),
      allowCredentialIds: keys.map((k) => k.credentialId),
      transports: ['nfc'],
      userVerification: 'required',
      createdAt: now,
      expiresAt: now + ttlMs,
    };

    this.challenges.set(challenge.challengeId, challenge);
    return challenge;
  }

  /**
   * Verifica criptográficamente una aserción NFC y exige contador monotónico creciente
   */
  verifyAssertion(userId: string, assertion: NfcAssertion | null | undefined): NfcVerifyResult {
    if (!assertion) {
      return { valid: false, reason: 'NFC_REQUIRED' };
    }

    const keys = this.keysByUser.get(userId) ?? [];
    const targetKey = keys.find((k) => k.id === assertion.keyId);
    if (!targetKey) {
      return { valid: false, reason: 'NFC_KEY_NOT_FOUND' };
    }

    const challenge = this.challenges.get(assertion.challengeId);
    if (!challenge || challenge.userId !== userId) {
      return { valid: false, reason: 'NFC_CHALLENGE_EXPIRED' };
    }

    // Consumir reto para impedir replay de lectura NFC
    this.challenges.delete(assertion.challengeId);

    if (Date.now() > challenge.expiresAt) {
      return { valid: false, reason: 'NFC_CHALLENGE_EXPIRED' };
    }

    if (assertion.nfcUid) {
      try {
        if (NfcKeyManager.normalizeNfcUid(assertion.nfcUid) !== targetKey.nfcUid) {
          return { valid: false, reason: 'NFC_UID_MISMATCH' };
        }
      } catch {
        return { valid: false, reason: 'NFC_UID_MISMATCH' };
      }
    }

    if (!assertion.signature || !targetKey.publicKeyPem) {
      return { valid: false, reason: 'NFC_INVALID_SIGNATURE' };
    }

    try {
      const payload = Buffer.from(
        `${challenge.challengeId}:${challenge.nonce}:${assertion.counter}`,
        'utf8'
      );
      const sigBuf = Buffer.from(assertion.signature, 'base64url');
      if (sigBuf.length === 0) {
        return { valid: false, reason: 'NFC_INVALID_SIGNATURE' };
      }

      const ok =
        cryptoVerify('sha256', payload, targetKey.publicKeyPem, sigBuf) ||
        cryptoVerify(null, payload, targetKey.publicKeyPem, sigBuf);

      if (!ok) {
        return { valid: false, reason: 'NFC_INVALID_SIGNATURE' };
      }
    } catch {
      return { valid: false, reason: 'NFC_INVALID_SIGNATURE' };
    }

    // Prevención estricta anti-clonación: el contador monotónico debe incrementarse siempre
    if (typeof assertion.counter !== 'number' || assertion.counter <= targetKey.counter) {
      return { valid: false, reason: 'NFC_CLONE_DETECTED' };
    }

    targetKey.counter = assertion.counter;
    targetKey.lastUsedAt = new Date().toISOString();

    return {
      valid: true,
      keyId: targetKey.id,
      newCounter: targetKey.counter,
    };
  }

  /**
   * Hidrata en memoria una llave física NFC previamente persistida sin regenerar ID ni contador.
   */
  hydrateKey(key: NfcPhysicalKey): void {
    const existing = this.keysByUser.get(key.userId) ?? [];
    const idx = existing.findIndex((k) => k.id === key.id);
    const cloned: NfcPhysicalKey = {
      ...key,
      transports: [...key.transports],
    };
    if (idx >= 0) {
      existing[idx] = cloned;
    } else {
      existing.push(cloned);
    }
    this.keysByUser.set(key.userId, existing);
  }

  /**
   * Hidrata en memoria un reto NFC previamente persistido.
   */
  hydrateChallenge(challenge: NfcChallenge): void {
    this.challenges.set(challenge.challengeId, {
      ...challenge,
      allowCredentialIds: [...challenge.allowCredentialIds],
      transports: [...challenge.transports] as ['nfc'],
    });
  }

  /**
   * Elimina de memoria un reto NFC (por ejemplo tras consumo atómico en almacenamiento externo).
   */
  removeChallenge(challengeId: string): void {
    this.challenges.delete(challengeId);
  }

  /**
   * Sincroniza en memoria el contador monotónico confirmado en almacenamiento persistente.
   */
  syncKeyCounter(userId: string, keyId: string, counter: number, lastUsedAt: string): void {
    const keys = this.keysByUser.get(userId);
    if (!keys) return;
    const target = keys.find((k) => k.id === keyId);
    if (target && counter > target.counter) {
      target.counter = counter;
      target.lastUsedAt = lastUsedAt;
    }
  }

  /**
   * Parsea un payload NDEF leído desde una etiqueta o llave NFC OATH que contenga una URI otpauth://
   */
  static parseNdefOtpUri(ndefPayload: string): ParsedOtpUri {
    return parseOtpUri(ndefPayload);
  }
}
