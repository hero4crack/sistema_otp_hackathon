/**
 * Motor criptográfico puro bajo RFC 6238 (TOTP) y RFC 4226 (HOTP)
 * Cumple con todos los vectores de prueba oficiales de RFC 6238 Apéndice B
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { decodeBase32, encodeBase32, isValidBase32 } from './base32.js';
import type {
  OtpAlgorithm,
  TotpGenerateOptions,
  TotpVerifyOptions,
  TotpVerifyResult,
} from './types.js';

export class Rfc6238Engine {
  public static readonly DEFAULT_PERIOD = 30;
  public static readonly DEFAULT_DIGITS = 6;
  public static readonly DEFAULT_ALGORITHM: OtpAlgorithm = 'SHA1';
  public static readonly DEFAULT_WINDOW = 1;

  /**
   * Genera un secreto aleatorio criptográficamente seguro codificado en Base32.
   * Longitud recomendada: 20 bytes (160 bits) para SHA-1 según RFC 6238.
   */
  static generateSecret(byteLength = 20): string {
    const bytes = randomBytes(byteLength);
    return encodeBase32(bytes);
  }

  /**
   * Obtiene el paso temporal actual para un período dado
   */
  static getCurrentStep(period = Rfc6238Engine.DEFAULT_PERIOD, timestamp: number | Date = Date.now()): number {
    const timeInSeconds = typeof timestamp === 'number'
      ? Math.floor(timestamp / 1000)
      : Math.floor(timestamp.getTime() / 1000);
    return Math.floor(timeInSeconds / period);
  }

  /**
   * Retorna los segundos restantes antes de que expire el paso actual (30s -> 0s)
   */
  static getRemainingSeconds(period = Rfc6238Engine.DEFAULT_PERIOD, timestamp: number | Date = Date.now()): number {
    const timeInSeconds = typeof timestamp === 'number'
      ? Math.floor(timestamp / 1000)
      : Math.floor(timestamp.getTime() / 1000);
    return period - (timeInSeconds % period);
  }

  /**
   * Retorna el porcentaje transcurrido dentro del ciclo actual (0 a 100%)
   */
  static getProgress(period = Rfc6238Engine.DEFAULT_PERIOD, timestamp: number | Date = Date.now()): number {
    const remaining = this.getRemainingSeconds(period, timestamp);
    const elapsed = period - remaining;
    return Math.round((elapsed / period) * 100);
  }

  /**
   * Calcula el token HOTP bajo RFC 4226 para un contador específico
   */
  static generateHotp(
    secretBuffer: Buffer,
    counter: number,
    digits = Rfc6238Engine.DEFAULT_DIGITS,
    algorithm: OtpAlgorithm = Rfc6238Engine.DEFAULT_ALGORITHM
  ): string {
    const counterBuffer = Buffer.alloc(8);
    counterBuffer.writeBigUInt64BE(BigInt(counter));

    const algoMap: Record<OtpAlgorithm, string> = {
      SHA1: 'sha1',
      SHA256: 'sha256',
      SHA512: 'sha512',
    };

    const hmac = createHmac(algoMap[algorithm], secretBuffer)
      .update(counterBuffer)
      .digest();

    // Dynamic Truncation (DT) según RFC 4226 Sección 5.3
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binaryCode =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);

    const modulo = Math.pow(10, digits);
    const token = (binaryCode % modulo).toString().padStart(digits, '0');
    return token;
  }

  /**
   * Genera un token TOTP bajo RFC 6238
   */
  static generateToken(secret: string, options: TotpGenerateOptions = {}): string {
    const {
      digits = Rfc6238Engine.DEFAULT_DIGITS,
      period = Rfc6238Engine.DEFAULT_PERIOD,
      algorithm = Rfc6238Engine.DEFAULT_ALGORITHM,
    } = options;

    if (!isValidBase32(secret)) {
      throw new Error('El secreto proporcionado no es una clave Base32 válida.');
    }

    const secretBuffer = decodeBase32(secret);
    let step: number;

    if (options.step !== undefined) {
      step = options.step;
    } else {
      const ts = options.timestamp
        ? (options.timestamp instanceof Date ? options.timestamp.getTime() : options.timestamp)
        : Date.now();
      step = Math.floor(Math.floor(ts / 1000) / period);
    }

    return this.generateHotp(secretBuffer, step, digits, algorithm);
  }

  /**
   * Verifica un token TOTP con tolerancia de ventana temporal y prevención anti-replay
   */
  static verifyToken(
    token: string,
    secret: string,
    options: TotpVerifyOptions = {}
  ): TotpVerifyResult {
    const {
      digits = Rfc6238Engine.DEFAULT_DIGITS,
      period = Rfc6238Engine.DEFAULT_PERIOD,
      algorithm = Rfc6238Engine.DEFAULT_ALGORITHM,
      window = Rfc6238Engine.DEFAULT_WINDOW,
      lastUsedStep = null,
    } = options;

    const cleanToken = (token || '').trim().replace(/\s/g, '');
    const regex = new RegExp(`^\\d{${digits}}$`);
    if (!regex.test(cleanToken)) {
      return { valid: false, reason: 'INVALID_TOKEN' };
    }

    if (!isValidBase32(secret)) {
      return { valid: false, reason: 'INVALID_SECRET' };
    }

    const secretBuffer = decodeBase32(secret);
    const ts = options.timestamp
      ? (options.timestamp instanceof Date ? options.timestamp.getTime() : options.timestamp)
      : Date.now();
    const currentStep = Math.floor(Math.floor(ts / 1000) / period);

    // Búsqueda en ventana [-window, +window]
    for (let delta = -window; delta <= window; delta++) {
      const candidateStep = currentStep + delta;
      const candidateToken = this.generateHotp(secretBuffer, candidateStep, digits, algorithm);

      // Comparación en tiempo constante para mitigar timing attacks
      const tokenBuf = Buffer.from(cleanToken, 'utf8');
      const candBuf = Buffer.from(candidateToken, 'utf8');

      if (tokenBuf.length === candBuf.length && timingSafeEqual(tokenBuf, candBuf)) {
        // Prevención estricta de Replay Attack:
        // Si el paso verificado es menor o igual al último paso usado, rechazar inmediatamente
        if (lastUsedStep !== null && lastUsedStep !== undefined && candidateStep <= lastUsedStep) {
          return {
            valid: false,
            reason: 'REPLAY_DETECTED',
            delta,
            verifiedStep: candidateStep,
          };
        }

        return {
          valid: true,
          delta,
          verifiedStep: candidateStep,
        };
      }
    }

    return {
      valid: false,
      reason: 'INVALID_TOKEN',
    };
  }
}
