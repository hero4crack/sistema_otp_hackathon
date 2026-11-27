import { describe, it, expect } from 'vitest';
import { TotpEngine, MotorTotp } from '../../motor-totp/totp-engine.js';
import { authenticator } from 'otplib';

describe('TotpEngine - API Unificada del Motor TOTP', () => {
  it('debe inicializar setupTotp con secreto, URI otpauth y clave manual', () => {
    const engine = new TotpEngine({ issuer: 'BancoNacional' });
    const setup = engine.setupTotp('cliente@banco.com');

    expect(setup.secret).toBeDefined();
    expect(setup.manualEntryKey).toBe(setup.secret);
    expect(setup.issuer).toBe('BancoNacional');
    expect(setup.account).toBe('cliente@banco.com');
    expect(setup.otpauthUrl).toContain('otpauth://totp/BancoNacional:cliente%40banco.com');
    expect(setup.otpauthUrl).toContain(`secret=${setup.secret}`);
    expect(setup.digits).toBe(6);
    expect(setup.period).toBe(30);
  });

  it('debe generar tokens válidos de 6 dígitos y verificarlos con éxito', () => {
    const engine = new TotpEngine();
    const secret = TotpEngine.generateSecret();
    const token = engine.generate(secret);

    expect(token).toMatch(/^\d{6}$/);

    const result = engine.verify(token, secret);
    expect(result.valid).toBe(true);
    expect(result.verifiedStep).toBeDefined();
  });

  it('debe rechazar tokens expirados o con formato inválido', () => {
    const engine = new TotpEngine();
    const secret = TotpEngine.generateSecret();

    const badFormat = engine.verify('123', secret);
    expect(badFormat.valid).toBe(false);
    expect(badFormat.reason).toBe('INVALID_TOKEN');

    const wrongCode = engine.verify('000000', secret);
    expect(wrongCode.valid).toBe(false);
    expect(wrongCode.reason).toBe('INVALID_TOKEN');
  });

  it('debe reportar información de temporizador y progreso para la UI (getCountdown)', () => {
    const countdown = TotpEngine.getCountdown(30);

    expect(countdown.period).toBe(30);
    expect(countdown.remainingSeconds).toBeGreaterThanOrEqual(1);
    expect(countdown.remainingSeconds).toBeLessThanOrEqual(30);
    expect(countdown.progress).toBeGreaterThanOrEqual(0);
    expect(countdown.progress).toBeLessThanOrEqual(100);
  });

  it('debe mantener compatibilidad e interoperabilidad bidireccional con otplib', () => {
    const secret = TotpEngine.generateSecret();

    // Token generado por TotpEngine verificado por otplib
    const tokenFromEngine = TotpEngine.generateToken(secret);
    const otplibValid = authenticator.check(tokenFromEngine, secret);
    expect(otplibValid).toBe(true);

    // Token generado por otplib verificado por TotpEngine
    const tokenFromOtplib = authenticator.generate(secret);
    const engineVerify = TotpEngine.verifyToken(tokenFromOtplib, secret);
    expect(engineVerify.valid).toBe(true);
  });

  it('el alias en español MotorTotp debe funcionar de forma idéntica a TotpEngine', () => {
    expect(MotorTotp).toBe(TotpEngine);
    const secret = MotorTotp.generateSecret();
    const token = MotorTotp.generateToken(secret);
    const verify = MotorTotp.verifyToken(token, secret);
    expect(verify.valid).toBe(true);
  });
});
