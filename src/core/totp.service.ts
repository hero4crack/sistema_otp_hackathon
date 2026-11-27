import { authenticator } from 'otplib';
import type { TotpSetupResponse, TotpVerifyResult } from '../types/auth.types.js';
import { parseOtpUri, type ParsedOtpUri, TotpEngine, type CountdownInfo } from '../../motor-totp/index.js';

export class TotpService {
  private static readonly TIME_STEP = 30; // 30 segundos (RFC 6238)

  static {
    // Configuración estricta de tolerancia: ventana de 1 paso (±30 segundos)
    authenticator.options = {
      window: 1,
      step: 30,
      digits: 6,
    };
  }

  /**
   * Genera un secreto aleatorio compatible con Base32
   */
  static generateSecret(): string {
    return authenticator.generateSecret();
  }

  /**
   * Genera la URI otpauth:// compatible con Google Authenticator y Authy
   */
  static generateKeyUri(userIdentifier: string, issuer = 'MiAplicacion', secret: string): string {
    return authenticator.keyuri(userIdentifier, issuer, secret);
  }

  /**
   * Parsea una URI otpauth:// ("PARCE URY") en su estructura de datos completa
   */
  static parseKeyUri(uri: string): ParsedOtpUri {
    return parseOtpUri(uri);
  }

  /**
   * Obtiene la cuenta regresiva y porcentaje para la interfaz de usuario
   */
  static getCountdown(period = 30): CountdownInfo {
    return TotpEngine.getCountdown(period);
  }

  /**
   * Inicializa la configuración de TOTP devolviendo URI y clave de entrada manual
   */
  static setupTotp(userIdentifier: string, issuer = 'MiAplicacion', secret?: string): TotpSetupResponse {
    const finalSecret = secret || this.generateSecret();
    const otpauthUrl = this.generateKeyUri(userIdentifier, issuer, finalSecret);

    return {
      otpauthUrl,
      manualEntryKey: finalSecret,
    };
  }

  /**
   * Obtiene el paso de tiempo actual (epoch time / step)
   */
  static getCurrentStep(): number {
    return Math.floor(Date.now() / 1000 / this.TIME_STEP);
  }

  /**
   * Genera un token TOTP para el secreto actual (útil para pruebas y sincronización)
   */
  static generateToken(secret: string): string {
    return authenticator.generate(secret);
  }

  /**
   * Verifica un token TOTP aplicando prevención de ataques de repetición (Replay Attack)
   */
  static verifyToken(
    token: string,
    secret: string,
    lastUsedStep: number | null
  ): TotpVerifyResult & { verifiedStep?: number } {
    const cleanToken = token.trim().replace(/\s/g, '');
    if (!/^\d{6}$/.test(cleanToken)) {
      return { valid: false, reason: 'INVALID_TOKEN' };
    }

    // checkDelta retorna null si el token es inválido, o el desfase de ventana (-1, 0, 1)
    const delta = authenticator.checkDelta(cleanToken, secret);

    if (delta === null || delta === undefined) {
      return { valid: false, reason: 'INVALID_TOKEN' };
    }

    const currentStep = this.getCurrentStep();
    const verifiedStep = currentStep + delta;

    // Prevención de Replay Attack:
    // Si el paso verificado es menor o igual al último paso usado, rechazar el token
    if (lastUsedStep !== null && verifiedStep <= lastUsedStep) {
      return {
        valid: false,
        reason: 'REPLAY_DETECTED',
      };
    }

    return {
      valid: true,
      verifiedStep,
    };
  }
}
