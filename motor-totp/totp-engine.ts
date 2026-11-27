/**
 * TotpEngine: Motor TOTP unificado y de alto nivel
 * Incluye RFC 6238, PARSE URI, Protección Biométrica Obligatoria,
 * Llaves Físicas NFC y Vista de Primera Pantalla para los 5 integrantes.
 */

import { Rfc6238Engine } from './rfc6238-engine.js';
import { parseOtpUri, createOtpUri, isValidOtpUri } from './uri-parser.js';
import { BiometricGuard, type RegisterBiometricCredentialInput } from './biometric-guard.js';
import { NfcKeyManager, type RegisterNfcKeyInput } from './nfc-key-manager.js';
import { QrScanner } from './qr-scanner.js';
import { OcrScanner } from './ocr-scanner.js';
import type {
  BiometricChallenge,
  BiometricCredentialRecord,
  BiometricProof,
  BiometricVerifyResult,
  CountdownInfo,
  CreateOtpUriOptions,
  FirstScreenAuthenticatorView,
  NfcAssertion,
  NfcChallenge,
  NfcPhysicalKey,
  NfcVerifyResult,
  OcrScanResult,
  ParsedOtpUri,
  QrScanResult,
  RgbaImageData,
  TotpEngineConfig,
  TotpGenerateOptions,
  TotpSetupResult,
  TotpVerifyOptions,
  TotpVerifyResult,
} from './types.js';

export class TotpEngine {
  private readonly config: Required<TotpEngineConfig>;
  public readonly biometricGuard: BiometricGuard;
  public readonly nfcManager: NfcKeyManager;

  constructor(config: TotpEngineConfig = {}) {
    this.config = {
      issuer: config.issuer ?? 'MiAplicacion',
      digits: config.digits ?? 6,
      period: config.period ?? 30,
      algorithm: config.algorithm ?? 'SHA1',
      window: config.window ?? 1,
      requireBiometrics: config.requireBiometrics ?? false,
      requireNfcKey: config.requireNfcKey ?? false,
      rpId: config.rpId ?? 'localhost',
    };
    this.biometricGuard = new BiometricGuard(this.config.rpId);
    this.nfcManager = new NfcKeyManager();
  }

  // ===================== MÉTODOS ESTÁTICOS =====================

  /**
   * Genera un secreto aleatorio compatible con Base32
   */
  static generateSecret(byteLength = 20): string {
    return Rfc6238Engine.generateSecret(byteLength);
  }

  /**
   * Genera un token TOTP bajo RFC 6238
   */
  static generateToken(secret: string, options?: TotpGenerateOptions): string {
    return Rfc6238Engine.generateToken(secret, options);
  }

  /**
   * Verifica un token TOTP con tolerancia de ventana y protección anti-replay
   */
  static verifyToken(token: string, secret: string, options?: TotpVerifyOptions): TotpVerifyResult {
    return Rfc6238Engine.verifyToken(token, secret, options);
  }

  /**
   * Parsea una URI otpauth:// ("PARCE URY") en un objeto estructurado
   */
  static parseUri(uri: string): ParsedOtpUri {
    return parseOtpUri(uri);
  }

  /**
   * Genera una URI otpauth:// estándar compatible con Google Authenticator
   */
  static createUri(options: CreateOtpUriOptions): string {
    return createOtpUri(options);
  }

  /**
   * Valida si una URI es una otpauth:// bien conformada
   */
  static isValidUri(uri: string): boolean {
    return isValidOtpUri(uri);
  }

  /**
   * Obtiene el paso temporal actual
   */
  static getCurrentStep(period = 30, timestamp?: number | Date): number {
    return Rfc6238Engine.getCurrentStep(period, timestamp);
  }

  /**
   * Obtiene los segundos restantes para que expire el token actual
   */
  static getRemainingSeconds(period = 30, timestamp?: number | Date): number {
    return Rfc6238Engine.getRemainingSeconds(period, timestamp);
  }

  /**
   * Obtiene información completa del temporizador (útil para la UI)
   */
  static getCountdown(period = 30, timestamp?: number | Date): CountdownInfo {
    const currentStep = Rfc6238Engine.getCurrentStep(period, timestamp);
    const remainingSeconds = Rfc6238Engine.getRemainingSeconds(period, timestamp);
    const progress = Rfc6238Engine.getProgress(period, timestamp);
    return {
      remainingSeconds,
      currentStep,
      progress,
      period,
    };
  }

  // ===================== MÉTODOS DE INSTANCIA =====================

  /**
   * Inicializa la configuración de 2FA para un usuario
   */
  setupTotp(account: string, issuer?: string, customSecret?: string): TotpSetupResult {
    const effectiveIssuer = issuer || this.config.issuer;
    const secret = customSecret || TotpEngine.generateSecret();
    const otpauthUrl = createOtpUri({
      type: 'totp',
      account,
      issuer: effectiveIssuer,
      secret,
      algorithm: this.config.algorithm,
      digits: this.config.digits,
      period: this.config.period,
    });

    return {
      secret,
      otpauthUrl,
      manualEntryKey: secret,
      account,
      issuer: effectiveIssuer,
      period: this.config.period,
      digits: this.config.digits,
      algorithm: this.config.algorithm,
    };
  }

  /**
   * Construye el modelo completo que debe mostrar la primera pantalla
   * del agregado de claves del autenticador de 2 factores (QR/Clave manual,
   * URI parseada, temporizador, protección biométrica obligatoria y llaves NFC).
   */
  getFirstScreenView(params: {
    userId: string;
    issuer?: string;
    secret?: string;
    biometricVerified?: boolean;
    backupCodesGenerated?: boolean;
  }): FirstScreenAuthenticatorView {
    const setup = this.setupTotp(params.userId, params.issuer, params.secret);
    const parsedUri = parseOtpUri(setup.otpauthUrl);
    const countdown = this.getCountdown();
    const nfcKeys = this.nfcManager.getKeysByUser(params.userId);
    const biometricVerified = Boolean(params.biometricVerified);

    return {
      userId: params.userId,
      issuer: setup.issuer,
      otpauthUrl: setup.otpauthUrl,
      manualEntryKey: setup.manualEntryKey,
      parsedUri,
      countdown,
      securityPolicies: {
        biometricMandatory: this.config.requireBiometrics,
        biometricStatus: biometricVerified ? 'VERIFIED' : 'PENDING',
        nfcSupported: true,
        nfcRequired: this.config.requireNfcKey,
        nfcKeysCount: nfcKeys.length,
        nfcKeys,
      },
      checklist: [
        {
          step: 1,
          id: 'qr_and_key',
          title: 'Escaneo QR, Clave Manual Base32 y URI otpauth://',
          required: true,
          completed: true,
        },
        {
          step: 2,
          id: 'biometric_protection',
          title: 'Validación Biométrica Obligatoria (Huella / Rostro)',
          required: this.config.requireBiometrics,
          completed: biometricVerified,
        },
        {
          step: 3,
          id: 'nfc_physical_key',
          title: 'Vinculación de Llave Física NFC (Anti-Clonación)',
          required: this.config.requireNfcKey,
          completed: nfcKeys.length > 0,
        },
        {
          step: 4,
          id: 'backup_codes',
          title: 'Resguardo de Códigos de Emergencia (8 usos)',
          required: true,
          completed: Boolean(params.backupCodesGenerated),
        },
      ],
    };
  }

  /**
   * Genera un token usando la configuración de la instancia
   */
  generate(secret: string, options?: Partial<TotpGenerateOptions>): string {
    return Rfc6238Engine.generateToken(secret, {
      digits: this.config.digits,
      period: this.config.period,
      algorithm: this.config.algorithm,
      ...options,
    });
  }

  /**
   * Verifica un token TOTP aplicando protección anti-replay,
   * validación biométrica obligatoria (si está activa) y validación NFC (si está activa).
   */
  verify(
    token: string,
    secret: string,
    lastUsedStep?: number | null,
    options: Partial<TotpVerifyOptions> = {}
  ): TotpVerifyResult {
    const requireBiometrics = options.requireBiometrics ?? this.config.requireBiometrics;
    let biometricValid: boolean | undefined;

    if (requireBiometrics) {
      if (options.biometricVerified) {
        biometricValid = true;
      } else {
        const bioCheck = this.biometricGuard.verifyProof(options.biometricProof, options.userId);
        if (!bioCheck.valid) {
          return {
            valid: false,
            reason: bioCheck.reason ?? 'BIOMETRICS_REQUIRED',
            biometricValid: false,
          };
        }
        biometricValid = true;
      }
    }

    const requireNfcKey = options.requireNfcKey ?? this.config.requireNfcKey;
    let nfcValid: boolean | undefined;

    if (requireNfcKey || options.nfcAssertion) {
      if (!options.nfcAssertion) {
        return {
          valid: false,
          reason: 'NFC_REQUIRED',
          biometricValid,
          nfcValid: false,
        };
      }
      const targetUserId = options.userId || options.biometricProof?.userId || '';
      const nfcCheck = this.nfcManager.verifyAssertion(targetUserId, options.nfcAssertion);
      if (!nfcCheck.valid) {
        return {
          valid: false,
          reason: nfcCheck.reason ?? 'NFC_REQUIRED',
          biometricValid,
          nfcValid: false,
        };
      }
      nfcValid = true;
    }

    const totpResult = Rfc6238Engine.verifyToken(token, secret, {
      digits: this.config.digits,
      period: this.config.period,
      algorithm: this.config.algorithm,
      window: this.config.window,
      lastUsedStep,
      ...options,
    });

    return {
      ...totpResult,
      biometricValid,
      nfcValid,
    };
  }

  // ===================== ESCÁNER QR Y OCR =====================

  /**
   * Escanea una imagen QR real (Buffer PNG, Data URL, Base64 o RGBA) y parsea la URI otpauth://
   */
  static scanQrCode(image: Buffer | string | RgbaImageData): QrScanResult {
    return QrScanner.scan(image);
  }

  /**
   * Ejecuta OCR real (Tesseract.js) sobre una imagen y extrae URIs, secretos Base32 y códigos de respaldo
   */
  static async scanOcrImage(image: Buffer | string, lang = 'eng'): Promise<OcrScanResult> {
    return OcrScanner.scanImage(image, lang);
  }

  /**
   * Extrae y normaliza secretos Base32, URIs otpauth:// y códigos de respaldo desde texto OCR
   */
  static extractFromOcrText(rawText: string): OcrScanResult {
    return OcrScanner.extractOtpDataFromText(rawText);
  }

  // ===================== BIOMETRÍA OBLIGATORIA =====================

  registerBiometricCredential(input: RegisterBiometricCredentialInput): BiometricCredentialRecord {
    return this.biometricGuard.registerCredential(input);
  }

  createBiometricChallenge(userId: string, ttlMs?: number): BiometricChallenge {
    return this.biometricGuard.createChallenge(userId, ttlMs);
  }

  verifyBiometricProof(proof: BiometricProof | null | undefined, expectedUserId?: string): BiometricVerifyResult {
    return this.biometricGuard.verifyProof(proof, expectedUserId);
  }

  // ===================== LLAVES FÍSICAS NFC =====================

  registerNfcKey(input: RegisterNfcKeyInput): NfcPhysicalKey {
    return this.nfcManager.registerKey(input);
  }

  createNfcChallenge(userId: string, ttlMs?: number): NfcChallenge {
    return this.nfcManager.createChallenge(userId, ttlMs);
  }

  verifyNfcAssertion(userId: string, assertion: NfcAssertion | null | undefined): NfcVerifyResult {
    return this.nfcManager.verifyAssertion(userId, assertion);
  }

  getNfcKeys(userId: string): NfcPhysicalKey[] {
    return this.nfcManager.getKeysByUser(userId);
  }

  /**
   * Crea una URI para una cuenta con el emisor configurado
   */
  createUri(account: string, secret: string, issuer?: string): string {
    return createOtpUri({
      type: 'totp',
      account,
      issuer: issuer || this.config.issuer,
      secret,
      algorithm: this.config.algorithm,
      digits: this.config.digits,
      period: this.config.period,
    });
  }

  /**
   * Parsea una URI otpauth
   */
  parseUri(uri: string): ParsedOtpUri {
    return parseOtpUri(uri);
  }

  /**
   * Retorna información del temporizador para la UI
   */
  getCountdown(timestamp?: number | Date): CountdownInfo {
    return TotpEngine.getCountdown(this.config.period, timestamp);
  }
}

// Alias en español para máxima claridad y facilidad para el equipo
export const MotorTotp = TotpEngine;
