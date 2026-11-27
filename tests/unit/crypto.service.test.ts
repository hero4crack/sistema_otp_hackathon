import { createHash } from 'node:crypto';
import { describe, it, expect, afterEach } from 'vitest';
import { CryptoService } from '../../src/core/crypto.service.js';

describe('CryptoService - Criptografía AES-256-GCM, Secretos Fuertes y Backup Codes', () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevVitest = process.env.VITEST;
  const prevMasterKey = process.env.TOTP_ENCRYPTION_KEY;

  afterEach(() => {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;

    if (prevVitest === undefined) delete process.env.VITEST;
    else process.env.VITEST = prevVitest;

    if (prevMasterKey === undefined) delete process.env.TOTP_ENCRYPTION_KEY;
    else process.env.TOTP_ENCRYPTION_KEY = prevMasterKey;
  });

  it('debe cifrar y descifrar un secreto correctamente en formato iv:authTag:ciphertext', () => {
    const originalSecret = 'JBSWY3DPEHPK3PXP';
    const encrypted = CryptoService.encrypt(originalSecret);

    expect(encrypted).toBeDefined();
    expect(encrypted).not.toBe(originalSecret);

    const parts = encrypted.split(':');
    expect(parts.length).toBe(3);
    expect(parts[0].length).toBeGreaterThan(0);
    expect(parts[1].length).toBeGreaterThan(0);
    expect(parts[2].length).toBeGreaterThan(0);

    const decrypted = CryptoService.decrypt(encrypted);
    expect(decrypted).toBe(originalSecret);
  });

  it('debe fallar al intentar descifrar con authTag manipulado', () => {
    const originalSecret = 'MY_SUPER_SECRET_KEY';
    const encrypted = CryptoService.encrypt(originalSecret);
    const [iv, , ciphertext] = encrypted.split(':');

    const fakeTag = Buffer.from('fakeAuthTag12345').toString('base64');
    const corruptedPayload = `${iv}:${fakeTag}:${ciphertext}`;

    expect(() => CryptoService.decrypt(corruptedPayload)).toThrow();
  });

  it('debe generar códigos de respaldo con salt aleatorio único por código y verificar con timingSafeEqual', () => {
    const { plainCodes, hashedRecords } = CryptoService.generateBackupCodes(8);

    expect(plainCodes.length).toBe(8);
    expect(hashedRecords.length).toBe(8);

    const seenSalts = new Set<string>();
    for (let i = 0; i < 8; i++) {
      expect(plainCodes[i]).toMatch(/^[0-9A-F]{4}-[0-9A-F]{4}$/);
      expect(hashedRecords[i].codeHash).toMatch(/^[0-9a-f]{32}:[0-9a-f]{64}$/);

      const [saltHex] = hashedRecords[i].codeHash.split(':');
      seenSalts.add(saltHex);

      // Verificación válida (incluye normalización de espacios/guiones/minúsculas)
      expect(CryptoService.verifyBackupCode(plainCodes[i], hashedRecords[i].codeHash)).toBe(true);
      expect(
        CryptoService.verifyBackupCode(
          ` ${plainCodes[i].toLowerCase().replace('-', ' ')} `,
          hashedRecords[i].codeHash
        )
      ).toBe(true);

      // Verificación inválida
      expect(CryptoService.verifyBackupCode('0000-0000', hashedRecords[i].codeHash)).toBe(false);
    }

    // Cada código debe tener un salt distinto
    expect(seenSalts.size).toBe(8);

    // Mismo código hasheado dos veces debe producir hashes distintos por salt aleatorio
    const hashA = CryptoService.hashBackupCode('ABCD-1234');
    const hashB = CryptoService.hashBackupCode('ABCD-1234');
    expect(hashA).not.toBe(hashB);
    expect(CryptoService.verifyBackupCode('ABCD-1234', hashA)).toBe(true);
    expect(CryptoService.verifyBackupCode('ABCD-1234', hashB)).toBe(true);
  });

  it('debe mantener compatibilidad con hashes SHA-256 legacy de 64 hex sin salt', () => {
    const legacyCode = 'A1B2-C3D4';
    const legacyHash = createHash('sha256').update('a1b2c3d4').digest('hex');
    expect(legacyHash).toMatch(/^[0-9a-f]{64}$/);

    expect(CryptoService.verifyBackupCode(legacyCode, legacyHash)).toBe(true);
    expect(CryptoService.verifyBackupCode('a1b2c3d4', legacyHash)).toBe(true);
    expect(CryptoService.verifyBackupCode('FFFF-FFFF', legacyHash)).toBe(false);
    expect(CryptoService.verifyBackupCode(legacyCode, 'formato-invalido')).toBe(false);
  });

  it('debe rechazar arranque si falta TOTP_ENCRYPTION_KEY fuera de entorno de test', () => {
    delete process.env.TOTP_ENCRYPTION_KEY;
    delete process.env.VITEST;
    process.env.NODE_ENV = 'production';

    expect(() => CryptoService.validateMasterKey()).toThrow(/TOTP_ENCRYPTION_KEY/);
    expect(() => CryptoService.encrypt('JBSWY3DPEHPK3PXP')).toThrow(/TOTP_ENCRYPTION_KEY/);

    process.env.TOTP_ENCRYPTION_KEY = 'clave-corta';
    expect(() => CryptoService.validateMasterKey()).toThrow(/TOTP_ENCRYPTION_KEY/);

    process.env.TOTP_ENCRYPTION_KEY =
      '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    expect(() => CryptoService.validateMasterKey()).not.toThrow();
  });
});
