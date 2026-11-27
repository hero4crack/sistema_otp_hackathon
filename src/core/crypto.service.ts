import { createCipheriv, createDecipheriv, randomBytes, createHash } from 'node:crypto';
import 'dotenv/config';

export class CryptoService {
  private static readonly ALGORITHM = 'aes-256-gcm';
  private static readonly IV_LENGTH = 12; // 12 bytes recomendados para GCM
  private static readonly KEY_LENGTH = 32; // 256 bits = 32 bytes

  private static getMasterKey(): Buffer {
    const rawKey = process.env.TOTP_ENCRYPTION_KEY;
    if (rawKey && /^[0-9a-fA-F]{64}$/.test(rawKey)) {
      return Buffer.from(rawKey, 'hex');
    }

    if (rawKey && rawKey.length >= 32) {
      return createHash('sha256').update(rawKey).digest();
    }

    // Clave de respaldo por defecto para desarrollo local
    console.warn('⚠️ TOTP_ENCRYPTION_KEY no configurada o inválida. Usando clave derivada de desarrollo.');
    return createHash('sha256').update('totp-dev-master-key-innova-2026').digest();
  }

  /**
   * Cifra un secreto en texto plano usando AES-256-GCM
   * Retorna formato iv:authTag:ciphertext (Base64)
   */
  static encrypt(plaintext: string): string {
    const key = this.getMasterKey();
    const iv = randomBytes(this.IV_LENGTH);

    const cipher = createCipheriv(this.ALGORITHM, key, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();

    const ivB64 = iv.toString('base64');
    const tagB64 = authTag.toString('base64');
    const ciphertextB64 = encrypted.toString('base64');

    return `${ivB64}:${tagB64}:${ciphertextB64}`;
  }

  /**
   * Descifra un secreto cifrado en formato iv:authTag:ciphertext (Base64)
   */
  static decrypt(encryptedPayload: string): string {
    const parts = encryptedPayload.split(':');
    if (parts.length !== 3) {
      throw new Error('Formato de secreto cifrado inválido. Se esperaba iv:authTag:ciphertext');
    }

    const [ivB64, tagB64, ciphertextB64] = parts;
    const iv = Buffer.from(ivB64, 'base64');
    const authTag = Buffer.from(tagB64, 'base64');
    const ciphertext = Buffer.from(ciphertextB64, 'base64');
    const key = this.getMasterKey();

    const decipher = createDecipheriv(this.ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString('utf8');
  }

  /**
   * Genera hash SHA-256 para almacenamiento seguro de códigos de respaldo
   */
  static hashBackupCode(code: string): string {
    const normalized = code.trim().replace(/[-\s]/g, '').toLowerCase();
    return createHash('sha256').update(normalized).digest('hex');
  }

  /**
   * Genera códigos de respaldo de un solo uso en formato XXXX-XXXX
   */
  static generateBackupCodes(count = 8): {
    plainCodes: string[];
    hashedRecords: { id: string; codeHash: string }[];
  } {
    const plainCodes: string[] = [];
    const hashedRecords: { id: string; codeHash: string }[] = [];

    for (let i = 0; i < count; i++) {
      const randomPart1 = randomBytes(2).toString('hex').toUpperCase();
      const randomPart2 = randomBytes(2).toString('hex').toUpperCase();
      const code = `${randomPart1}-${randomPart2}`;
      const codeHash = this.hashBackupCode(code);
      const id = `bc_${Date.now()}_${i}_${randomBytes(4).toString('hex')}`;

      plainCodes.push(code);
      hashedRecords.push({ id, codeHash });
    }

    return { plainCodes, hashedRecords };
  }
}
