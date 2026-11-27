import { describe, it, expect } from 'vitest';
import { Rfc6238Engine } from '../../motor-totp/rfc6238-engine.js';
import { encodeBase32, decodeBase32, isValidBase32 } from '../../motor-totp/base32.js';

describe('Rfc6238Engine - Cumplimiento Matemático de Vectores Oficiales RFC 6238', () => {
  // Secreto oficial de prueba RFC 6238 Apéndice B (ASCII "12345678901234567890")
  const secretSha1Base32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

  // Secreto SHA-256 (32 bytes ASCII "12345678901234567890123456789012")
  const secretSha256Base32 = encodeBase32(Buffer.from('12345678901234567890123456789012', 'ascii'));

  // Secreto SHA-512 (64 bytes ASCII "1234567890123456789012345678901234567890123456789012345678901234")
  const secretSha512Base32 = encodeBase32(
    Buffer.from('1234567890123456789012345678901234567890123456789012345678901234', 'ascii')
  );

  describe('Vectores Oficiales RFC 6238 Apéndice B (Modo SHA-1)', () => {
    it('debe coincidir exactamente con el token a los 59 segundos (T0 = 0, X = 30)', () => {
      // 8 dígitos: 94287082 | 6 dígitos: 287082
      const token8 = Rfc6238Engine.generateToken(secretSha1Base32, {
        timestamp: 59 * 1000,
        digits: 8,
        algorithm: 'SHA1',
      });
      const token6 = Rfc6238Engine.generateToken(secretSha1Base32, {
        timestamp: 59 * 1000,
        digits: 6,
        algorithm: 'SHA1',
      });

      expect(token8).toBe('94287082');
      expect(token6).toBe('287082');
    });

    it('debe coincidir a los 1111111109 segundos', () => {
      // 8 dígitos: 07081804 | 6 dígitos: 081804
      const token8 = Rfc6238Engine.generateToken(secretSha1Base32, {
        timestamp: 1111111109 * 1000,
        digits: 8,
        algorithm: 'SHA1',
      });
      expect(token8).toBe('07081804');
    });

    it('debe coincidir a los 1111111111 segundos', () => {
      // 8 dígitos: 14050471 | 6 dígitos: 050471
      const token8 = Rfc6238Engine.generateToken(secretSha1Base32, {
        timestamp: 1111111111 * 1000,
        digits: 8,
        algorithm: 'SHA1',
      });
      expect(token8).toBe('14050471');
    });

    it('debe coincidir a los 1234567890 segundos', () => {
      // 8 dígitos: 89005924 | 6 dígitos: 005924
      const token8 = Rfc6238Engine.generateToken(secretSha1Base32, {
        timestamp: 1234567890 * 1000,
        digits: 8,
        algorithm: 'SHA1',
      });
      expect(token8).toBe('89005924');
    });

    it('debe coincidir a los 2000000000 segundos', () => {
      // 8 dígitos: 69279037 | 6 dígitos: 279037
      const token8 = Rfc6238Engine.generateToken(secretSha1Base32, {
        timestamp: 2000000000 * 1000,
        digits: 8,
        algorithm: 'SHA1',
      });
      expect(token8).toBe('69279037');
    });
  });

  describe('Vectores Oficiales RFC 6238 Apéndice B (Modo SHA-256)', () => {
    it('debe coincidir a los 59 segundos para SHA-256', () => {
      const token8 = Rfc6238Engine.generateToken(secretSha256Base32, {
        timestamp: 59 * 1000,
        digits: 8,
        algorithm: 'SHA256',
      });
      expect(token8).toBe('46119246');
    });

    it('debe coincidir a los 1111111109 segundos para SHA-256', () => {
      const token8 = Rfc6238Engine.generateToken(secretSha256Base32, {
        timestamp: 1111111109 * 1000,
        digits: 8,
        algorithm: 'SHA256',
      });
      expect(token8).toBe('68084774');
    });
  });

  describe('Vectores Oficiales RFC 6238 Apéndice B (Modo SHA-512)', () => {
    it('debe coincidir a los 59 segundos para SHA-512', () => {
      const token8 = Rfc6238Engine.generateToken(secretSha512Base32, {
        timestamp: 59 * 1000,
        digits: 8,
        algorithm: 'SHA512',
      });
      expect(token8).toBe('90693936');
    });

    it('debe coincidir a los 1111111109 segundos para SHA-512', () => {
      const token8 = Rfc6238Engine.generateToken(secretSha512Base32, {
        timestamp: 1111111109 * 1000,
        digits: 8,
        algorithm: 'SHA512',
      });
      expect(token8).toBe('25091201');
    });
  });

  describe('Base32 RFC 4648', () => {
    it('debe codificar y decodificar preservando integridad de bytes', () => {
      const original = 'Prueba-Segura-2026-RFC6238';
      const buf = Buffer.from(original, 'utf8');
      const b32 = encodeBase32(buf);
      expect(isValidBase32(b32)).toBe(true);

      const restored = decodeBase32(b32);
      expect(restored.toString('utf8')).toBe(original);
    });
  });

  describe('Tolerancia de Ventana y Prevención Anti-Replay', () => {
    it('debe aceptar tokens dentro de la ventana de sincronización ±1 paso', () => {
      const secret = Rfc6238Engine.generateSecret();
      const currentStep = Rfc6238Engine.getCurrentStep(30);

      // Token del paso actual
      const currentToken = Rfc6238Engine.generateToken(secret, { step: currentStep });
      expect(Rfc6238Engine.verifyToken(currentToken, secret, { window: 1 }).valid).toBe(true);

      // Token del paso anterior (delta = -1)
      const prevToken = Rfc6238Engine.generateToken(secret, { step: currentStep - 1 });
      const prevResult = Rfc6238Engine.verifyToken(prevToken, secret, { window: 1 });
      expect(prevResult.valid).toBe(true);
      expect(prevResult.delta).toBe(-1);

      // Token fuera de ventana (delta = -2)
      const oldToken = Rfc6238Engine.generateToken(secret, { step: currentStep - 2 });
      expect(Rfc6238Engine.verifyToken(oldToken, secret, { window: 1 }).valid).toBe(false);
    });

    it('debe RECHAZAR de inmediato un ataque de repetición (Replay Attack)', () => {
      const secret = Rfc6238Engine.generateSecret();
      const currentStep = Rfc6238Engine.getCurrentStep(30);
      const token = Rfc6238Engine.generateToken(secret, { step: currentStep });

      // Verificación inicial sin paso previo registrado
      const firstCheck = Rfc6238Engine.verifyToken(token, secret, { lastUsedStep: null });
      expect(firstCheck.valid).toBe(true);
      expect(firstCheck.verifiedStep).toBe(currentStep);

      // Segundo intento con el mismo paso registrado en la base de datos
      const replayCheck = Rfc6238Engine.verifyToken(token, secret, { lastUsedStep: currentStep });
      expect(replayCheck.valid).toBe(false);
      expect(replayCheck.reason).toBe('REPLAY_DETECTED');
    });
  });
});
