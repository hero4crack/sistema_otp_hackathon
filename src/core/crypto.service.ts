import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto';
import 'dotenv/config';

export class CryptoService {
  private static readonly ALGORITHM = 'aes-256-gcm';
  private static readonly IV_LENGTH = 12; // 12 bytes recomendados para GCM
  private static readonly BACKUP_SALT_BYTES = 16; // 16 bytes (32 hex)
  private static readonly BACKUP_HASH_BYTES = 32; // 32 bytes (64 hex)
  private static readonly BACKUP_SCRYPT_OPTIONS = { N: 4096, r: 8, p: 1 } as const;

  private static isTestEnvironment(): boolean {
    return process.env.NODE_ENV === 'test' || process.env.VITEST === 'true';
  }

  /**
   * Valida al arranque que la clave maestra TOTP esté configurada fuera de entorno de pruebas.
   */
  static validateMasterKey(): void {
    const key = this.getMasterKey();
    key.fill(0);
  }

  private static getMasterKey(): Buffer {
    const rawKey = process.env.TOTP_ENCRYPTION_KEY?.trim();
    if (rawKey && /^[0-9a-fA-F]{64}$/.test(rawKey)) {
      return Buffer.from(rawKey, 'hex');
    }

    if (rawKey && rawKey.length >= 32) {
      return createHash('sha256').update(rawKey).digest();
    }

    if (this.isTestEnvironment()) {
      // Respaldo aislado únicamente para suites de prueba automatizadas
      return createHash('sha256').update('totp-test-master-key-local-only').digest();
    }

    throw new Error(
      'TOTP_ENCRYPTION_KEY no está configurada o es inválida (requiere 64 hex o al menos 32 caracteres)'
    );
  }

  /**
   * Cifra un secreto en texto plano usando AES-256-GCM
   * Retorna formato iv:authTag:ciphertext (Base64)
   */
  static encrypt(plaintext: string): string {
    const key = this.getMasterKey();
    try {
      const iv = randomBytes(this.IV_LENGTH);
      const cipher = createCipheriv(this.ALGORITHM, key, iv);
      const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
      const authTag = cipher.getAuthTag();

      return `${iv.toString('base64')}:${authTag.toString('base64')}:${encrypted.toString('base64')}`;
    } finally {
      key.fill(0);
    }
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
    let decrypted: Buffer | undefined;

    try {
      const decipher = createDecipheriv(this.ALGORITHM, key, iv);
      decipher.setAuthTag(authTag);

      decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      return decrypted.toString('utf8');
    } finally {
      key.fill(0);
      decrypted?.fill(0);
    }
  }

  private static normalizeBackupCode(code: string): string {
    return code.trim().replace(/[-\s]/g, '').toLowerCase();
  }

  /**
   * Genera un hash scrypt con salt aleatorio de 16 bytes en formato `saltHex:hashHex`
   * para almacenamiento seguro de códigos de respaldo.
   */
  static hashBackupCode(code: string, saltHex?: string): string {
    const normalized = this.normalizeBackupCode(code);
    if (!normalized) {
      throw new Error('El código de respaldo no puede estar vacío');
    }

    let saltBuf: Buffer;
    if (saltHex !== undefined) {
      if (!/^[0-9a-fA-F]{32}$/.test(saltHex)) {
        throw new Error('Salt inválido para código de respaldo (se esperaban 16 bytes en hex)');
      }
      saltBuf = Buffer.from(saltHex, 'hex');
    } else {
      saltBuf = randomBytes(this.BACKUP_SALT_BYTES);
    }

    const derived = scryptSync(
      normalized,
      saltBuf,
      this.BACKUP_HASH_BYTES,
      this.BACKUP_SCRYPT_OPTIONS
    );
    try {
      return `${saltBuf.toString('hex')}:${derived.toString('hex')}`;
    } finally {
      saltBuf.fill(0);
      derived.fill(0);
    }
  }

  /**
   * Verifica un código de respaldo en tiempo constante (`timingSafeEqual`).
   * Soporta formato `saltHex:hashHex` (scrypt) y hashes SHA-256 legacy de 64 hex sin `:`.
   */
  static verifyBackupCode(code: string, storedHash: string): boolean {
    if (typeof code !== 'string' || typeof storedHash !== 'string') {
      return false;
    }

    const normalized = this.normalizeBackupCode(code);
    if (!normalized) {
      return false;
    }

    if (storedHash.includes(':')) {
      const parts = storedHash.split(':');
      if (parts.length !== 2) return false;
      const [saltHex, expectedHex] = parts;
      if (
        !/^[0-9a-fA-F]{32}$/.test(saltHex) ||
        !/^[0-9a-fA-F]+$/.test(expectedHex) ||
        expectedHex.length < 32 ||
        expectedHex.length % 2 !== 0
      ) {
        return false;
      }

      const saltBuf = Buffer.from(saltHex, 'hex');
      const expectedBuf = Buffer.from(expectedHex, 'hex');
      const actualBuf = scryptSync(
        normalized,
        saltBuf,
        expectedBuf.length,
        this.BACKUP_SCRYPT_OPTIONS
      );
      try {
        return actualBuf.length === expectedBuf.length && timingSafeEqual(actualBuf, expectedBuf);
      } finally {
        saltBuf.fill(0);
        expectedBuf.fill(0);
        actualBuf.fill(0);
      }
    }

    // Retrocompatibilidad con hashes SHA-256 legacy (64 caracteres hex sin salt)
    if (/^[0-9a-fA-F]{64}$/.test(storedHash)) {
      const actualBuf = createHash('sha256').update(normalized).digest();
      const expectedBuf = Buffer.from(storedHash, 'hex');
      try {
        return actualBuf.length === expectedBuf.length && timingSafeEqual(actualBuf, expectedBuf);
      } finally {
        actualBuf.fill(0);
        expectedBuf.fill(0);
      }
    }

    return false;
  }

  /**
   * Genera códigos de respaldo de un solo uso en formato XXXX-XXXX con salt único por código.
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

  /**
   * Genera un hash scrypt con salt aleatorio de 16 bytes para contraseñas de usuario.
   * Formato: scrypt$<saltHex>$<hashHex>
   */
  static hashPassword(password: string): string {
    if (!password || password.length < 6) {
      throw new Error('La contraseña debe tener al menos 6 caracteres');
    }
    const saltBuf = randomBytes(this.BACKUP_SALT_BYTES);
    const derived = scryptSync(password, saltBuf, 64, { N: 16384, r: 8, p: 1 });
    try {
      return `scrypt$${saltBuf.toString('hex')}$${derived.toString('hex')}`;
    } finally {
      saltBuf.fill(0);
      derived.fill(0);
    }
  }

  /**
   * Verifica una contraseña contra su hash scrypt en tiempo constante.
   */
  static verifyPassword(password: string, storedHash: string): boolean {
    if (!password || !storedHash) return false;
    const parts = storedHash.split('$');
    if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
    const [, saltHex, expectedHex] = parts;
    if (!/^[0-9a-fA-F]{32}$/.test(saltHex) || !/^[0-9a-fA-F]{128}$/.test(expectedHex)) {
      return false;
    }
    const saltBuf = Buffer.from(saltHex, 'hex');
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    const actualBuf = scryptSync(password, saltBuf, 64, { N: 16384, r: 8, p: 1 });
    try {
      return actualBuf.length === expectedBuf.length && timingSafeEqual(actualBuf, expectedBuf);
    } finally {
      saltBuf.fill(0);
      expectedBuf.fill(0);
      actualBuf.fill(0);
    }
  }
}
