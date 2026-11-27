/**
 * TotpService: Servicio de autenticación TOTP de alto nivel para el sistema
 * Implementado 100% de forma soberana e independiente sobre el motor RFC 6238 nativo (motor-totp/)
 * Sin dependencias externas ni servicios privativos (Google Authenticator cloud, otplib, etc.)
 */

import {
  Rfc6238Engine,
  createOtpUri,
  parseOtpUri,
  TotpEngine,
  type ParsedOtpUri,
  type CountdownInfo,
  type OtpAlgorithm,
  type TotpGenerateOptions,
  type TotpVerifyOptions,
} from '../../motor-totp/index.js';
import type { TotpSetupResponse, TotpVerifyResult } from '../types/auth.types.js';

export class TotpService {
  private static readonly TIME_STEP = 30; // 30 segundos (RFC 6238)

  /**
   * Genera un secreto aleatorio compatible con Base32 usando CSPRNG
   * 20 bytes (160 bits) recomendados por RFC 6238
   */
  static generateSecret(byteLength = 20): string {
    return Rfc6238Engine.generateSecret(byteLength);
  }

  /**
   * Genera la URI otpauth:// compatible con Google Authenticator, Authy y Bitwarden
   * según la especificación abierta RFC 6238
   */
  static generateKeyUri(
    userIdentifier: string,
    issuer = 'MiAplicacion',
    secret: string,
    algorithm: OtpAlgorithm = 'SHA1',
    digits = 6,
    period = 30
  ): string {
    return createOtpUri({
      type: 'totp',
      account: userIdentifier,
      issuer,
      secret,
      algorithm,
      digits,
      period,
    });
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
   * Permite configurar el algoritmo abierto (SHA1, SHA256, SHA512)
   */
  static setupTotp(
    userIdentifier: string,
    issuer = 'MiAplicacion',
    secret?: string,
    algorithm: OtpAlgorithm = 'SHA1'
  ): TotpSetupResponse {
    const finalSecret = secret || this.generateSecret();
    const otpauthUrl = this.generateKeyUri(userIdentifier, issuer, finalSecret, algorithm);

    return {
      otpauthUrl,
      manualEntryKey: finalSecret,
    };
  }

  /**
   * Obtiene el paso de tiempo actual (epoch time / step)
   */
  static getCurrentStep(period = TotpService.TIME_STEP): number {
    return Rfc6238Engine.getCurrentStep(period);
  }

  /**
   * Genera un token TOTP para el secreto actual bajo RFC 6238
   * Soporta opciones de timestamp, dígitos y algoritmos HMAC (SHA1, SHA256, SHA512)
   */
  static generateToken(secret: string, options?: TotpGenerateOptions): string {
    return Rfc6238Engine.generateToken(secret, options);
  }

  /**
   * Verifica un token TOTP aplicando prevención estricta de ataques de repetición (Replay Attack)
   * y tolerancia de ventana temporal configurable (por defecto ±1 paso / ±30s)
   */
  static verifyToken(
    token: string,
    secret: string,
    lastUsedStep: number | null,
    options?: Partial<TotpVerifyOptions>
  ): TotpVerifyResult & { verifiedStep?: number } {
    const result = Rfc6238Engine.verifyToken(token, secret, {
      digits: 6,
      period: this.TIME_STEP,
      algorithm: 'SHA1',
      window: 1,
      lastUsedStep,
      ...options,
    });

    if (!result.valid) {
      const reason =
        result.reason === 'REPLAY_DETECTED'
          ? 'REPLAY_DETECTED'
          : 'INVALID_TOKEN';
      return {
        valid: false,
        reason,
      };
    }

    return {
      valid: true,
      verifiedStep: result.verifiedStep,
    };
  }
}
