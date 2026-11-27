import { describe, it, expect } from 'vitest';
import { TotpService } from '../../src/core/totp.service.js';

describe('TotpService - Protocolo Soberano RFC 6238 y Prevención Anti-Replay', () => {
  it('debe generar un secreto Base32 y una URI otpauth:// válida', () => {
    const secret = TotpService.generateSecret();
    expect(secret).toBeDefined();
    expect(typeof secret).toBe('string');
    expect(secret.length).toBeGreaterThanOrEqual(16);

    const setup = TotpService.setupTotp('alice@empresa.com', 'AcmeCorp', secret);
    expect(setup.manualEntryKey).toBe(secret);
    expect(setup.otpauthUrl).toContain('otpauth://totp/AcmeCorp:alice%40empresa.com');
    expect(setup.otpauthUrl).toContain(`secret=${secret}`);
  });

  it('debe generar un token válido de 6 dígitos y verificarlo satisfactoriamente', () => {
    const secret = TotpService.generateSecret();
    const token = TotpService.generateToken(secret);

    expect(token).toMatch(/^\d{6}$/);

    const verification = TotpService.verifyToken(token, secret, null);
    expect(verification.valid).toBe(true);
    expect(verification.verifiedStep).toBeDefined();
  });

  it('debe rechazar tokens con formato inválido o dígitos incorrectos', () => {
    const secret = TotpService.generateSecret();

    const result1 = TotpService.verifyToken('abc', secret, null);
    expect(result1.valid).toBe(false);
    expect(result1.reason).toBe('INVALID_TOKEN');

    const result2 = TotpService.verifyToken('000000', secret, null);
    expect(result2.valid).toBe(false);
    expect(result2.reason).toBe('INVALID_TOKEN');
  });

  it('debe detectar y RECHAZAR ataques de repetición (Replay Attack)', () => {
    const secret = TotpService.generateSecret();
    const token = TotpService.generateToken(secret);

    // Primera verificación exitosa
    const firstVerify = TotpService.verifyToken(token, secret, null);
    expect(firstVerify.valid).toBe(true);
    const recordedStep = firstVerify.verifiedStep!;

    // Intento de reusar el mismo token en el mismo paso
    const replayVerify = TotpService.verifyToken(token, secret, recordedStep);
    expect(replayVerify.valid).toBe(false);
    expect(replayVerify.reason).toBe('REPLAY_DETECTED');
  });

  it('debe soportar algoritmos criptográficos abiertos SHA-256 y SHA-512 requeridos por el Mincyt', () => {
    const secret256 = TotpService.generateSecret(32);
    const token256 = TotpService.generateToken(secret256, { algorithm: 'SHA256' });
    expect(token256).toMatch(/^\d{6}$/);
    const verify256 = TotpService.verifyToken(token256, secret256, null, { algorithm: 'SHA256' });
    expect(verify256.valid).toBe(true);

    const secret512 = TotpService.generateSecret(64);
    const token512 = TotpService.generateToken(secret512, { algorithm: 'SHA512' });
    expect(token512).toMatch(/^\d{6}$/);
    const verify512 = TotpService.verifyToken(token512, secret512, null, { algorithm: 'SHA512' });
    expect(verify512.valid).toBe(true);
  });

  it('debe parsear URIs otpauth con parseKeyUri ("PARCE URY") extrayendo sus metadatos', () => {
    const secret = TotpService.generateSecret();
    const uri = TotpService.generateKeyUri('carlos@empresa.com', 'InnovaCorp', secret);

    const parsed = TotpService.parseKeyUri(uri);
    expect(parsed.type).toBe('totp');
    expect(parsed.account).toBe('carlos@empresa.com');
    expect(parsed.issuer).toBe('InnovaCorp');
    expect(parsed.secret).toBe(secret);
    expect(parsed.digits).toBe(6);
    expect(parsed.period).toBe(30);
  });

  it('debe proveer temporizador para cuenta regresiva en UI con getCountdown', () => {
    const countdown = TotpService.getCountdown(30);
    expect(countdown.remainingSeconds).toBeGreaterThanOrEqual(1);
    expect(countdown.remainingSeconds).toBeLessThanOrEqual(30);
    expect(countdown.progress).toBeGreaterThanOrEqual(0);
    expect(countdown.progress).toBeLessThanOrEqual(100);
  });
});
