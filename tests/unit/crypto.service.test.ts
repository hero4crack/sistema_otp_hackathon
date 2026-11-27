import { describe, it, expect } from 'vitest';
import { CryptoService } from '../../src/core/crypto.service.js';

describe('CryptoService - Criptografía AES-256-GCM y SHA-256', () => {
  it('debe cifrar y descifrar un secreto correctamente en formato iv:authTag:ciphertext', () => {
    const originalSecret = 'JBSWY3DPEHPK3PXP';
    const encrypted = CryptoService.encrypt(originalSecret);

    expect(encrypted).toBeDefined();
    expect(encrypted).not.toBe(originalSecret);

    // Formato de 3 partes separadas por ':'
    const parts = encrypted.split(':');
    expect(parts.length).toBe(3);
    expect(parts[0].length).toBeGreaterThan(0); // IV
    expect(parts[1].length).toBeGreaterThan(0); // AuthTag
    expect(parts[2].length).toBeGreaterThan(0); // Ciphertext

    const decrypted = CryptoService.decrypt(encrypted);
    expect(decrypted).toBe(originalSecret);
  });

  it('debe fallar al intentar descifrar con authTag manipulado', () => {
    const originalSecret = 'MY_SUPER_SECRET_KEY';
    const encrypted = CryptoService.encrypt(originalSecret);
    const [iv, , ciphertext] = encrypted.split(':');

    // Tag corrupto
    const fakeTag = Buffer.from('fakeAuthTag12345').toString('base64');
    const corruptedPayload = `${iv}:${fakeTag}:${ciphertext}`;

    expect(() => CryptoService.decrypt(corruptedPayload)).toThrow();
  });

  it('debe generar códigos de respaldo y calcular su hash SHA-256', () => {
    const { plainCodes, hashedRecords } = CryptoService.generateBackupCodes(8);

    expect(plainCodes.length).toBe(8);
    expect(hashedRecords.length).toBe(8);

    // Formato XXXX-XXXX
    for (const code of plainCodes) {
      expect(code).toMatch(/^[0-9A-F]{4}-[0-9A-F]{4}$/);
    }

    // Verificar correspondencia de hashes
    for (let i = 0; i < 8; i++) {
      const computedHash = CryptoService.hashBackupCode(plainCodes[i]);
      expect(computedHash).toBe(hashedRecords[i].codeHash);
    }
  });
});
