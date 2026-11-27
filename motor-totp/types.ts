/**
 * Tipos de algoritmos criptográficos soportados por RFC 6238
 */
export type OtpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512';

/**
 * Modos de contraseña de un solo uso (One-Time Password)
 */
export type OtpType = 'totp' | 'hotp';

/**
 * Resultado estructurado del análisis de una URI otpauth://
 */
export interface ParsedOtpUri {
  type: OtpType;
  label: string;
  issuer: string;
  account: string;
  secret: string;
  algorithm: OtpAlgorithm;
  digits: number;
  period: number;
  counter?: number;
  rawParams: Record<string, string>;
}

/**
 * Opciones para la creación de una URI otpauth://
 */
export interface CreateOtpUriOptions {
  type?: OtpType;
  account: string;
  issuer: string;
  secret: string;
  algorithm?: OtpAlgorithm;
  digits?: number;
  period?: number;
  counter?: number;
}

/**
 * Opciones para generar un token TOTP
 */
export interface TotpGenerateOptions {
  timestamp?: number | Date;
  step?: number;
  digits?: number;
  period?: number;
  algorithm?: OtpAlgorithm;
}

/**
 * Reto criptográfico para verificación biométrica obligatoria
 */
export interface BiometricChallenge {
  challengeId: string;
  userId: string;
  nonce: string;
  rpId: string;
  userVerification: 'required';
  createdAt: number;
  expiresAt: number;
}

/**
 * Credencial biométrica registrada (clave pública vinculada al dispositivo)
 */
export interface BiometricCredentialRecord {
  userId: string;
  credentialId: string;
  publicKeyPem: string;
  type: 'fingerprint' | 'face' | 'webauthn' | 'platform';
  signCount?: number;
  createdAt: string;
}

/**
 * Prueba biométrica emitida por el sensor de plataforma / WebAuthn
 */
export interface BiometricProof {
  challengeId: string;
  userId: string;
  credentialId: string;
  signature: string;
  type: 'fingerprint' | 'face' | 'webauthn' | 'platform';
  publicKeyPem?: string;
}

/**
 * Resultado de verificación biométrica
 */
export interface BiometricVerifyResult {
  valid: boolean;
  reason?:
    | 'BIOMETRICS_REQUIRED'
    | 'CREDENTIAL_NOT_REGISTERED'
    | 'CHALLENGE_NOT_FOUND'
    | 'CHALLENGE_EXPIRED'
    | 'INVALID_BIOMETRIC_PROOF'
    | 'USER_MISMATCH'
    | 'RP_ID_MISMATCH'
    | 'ORIGIN_MISMATCH'
    | 'CLONE_DETECTED';
  verifiedAt?: string;
  credentialId?: string;
  signCount?: number;
}

/**
 * Registro de llave física de seguridad con soporte NFC
 */
export interface NfcPhysicalKey {
  id: string;
  userId: string;
  name: string;
  nfcUid: string;
  credentialId: string;
  publicKeyPem?: string;
  counter: number;
  transports: Array<'nfc' | 'usb' | 'ble'>;
  createdAt: string;
  lastUsedAt?: string;
}

/**
 * Reto criptográfico para lectura de llave física NFC
 */
export interface NfcChallenge {
  challengeId: string;
  userId: string;
  nonce: string;
  allowCredentialIds: string[];
  transports: ['nfc'];
  userVerification: 'required';
  createdAt: number;
  expiresAt: number;
}

/**
 * Aserción enviada tras acercar la llave física NFC
 */
export interface NfcAssertion {
  challengeId: string;
  keyId: string;
  nfcUid?: string;
  signature: string;
  counter: number;
}

/**
 * Resultado de verificación de llave física NFC
 */
export interface NfcVerifyResult {
  valid: boolean;
  reason?:
    | 'NFC_REQUIRED'
    | 'NFC_KEY_NOT_FOUND'
    | 'NFC_CLONE_DETECTED'
    | 'NFC_CHALLENGE_EXPIRED'
    | 'NFC_INVALID_SIGNATURE'
    | 'NFC_UID_MISMATCH';
  keyId?: string;
  newCounter?: number;
}

/**
 * Opciones para verificar un token TOTP
 */
export interface TotpVerifyOptions {
  userId?: string;
  timestamp?: number | Date;
  window?: number; // Tolerancia en pasos (ej: 1 = ±30s)
  lastUsedStep?: number | null; // Prevención estricta de Replay Attacks
  digits?: number;
  period?: number;
  algorithm?: OtpAlgorithm;
  requireBiometrics?: boolean;
  biometricProof?: BiometricProof | null;
  biometricVerified?: boolean;
  requireNfcKey?: boolean;
  nfcAssertion?: NfcAssertion | null;
}

/**
 * Resultado de verificación de token TOTP
 */
export interface TotpVerifyResult {
  valid: boolean;
  reason?:
    | 'INVALID_TOKEN'
    | 'REPLAY_DETECTED'
    | 'INVALID_SECRET'
    | 'EXPIRED_TOKEN'
    | 'BIOMETRICS_REQUIRED'
    | 'CREDENTIAL_NOT_REGISTERED'
    | 'CHALLENGE_NOT_FOUND'
    | 'CHALLENGE_EXPIRED'
    | 'INVALID_BIOMETRIC_PROOF'
    | 'USER_MISMATCH'
    | 'RP_ID_MISMATCH'
    | 'ORIGIN_MISMATCH'
    | 'CLONE_DETECTED'
    | 'NFC_REQUIRED'
    | 'NFC_KEY_NOT_FOUND'
    | 'NFC_CLONE_DETECTED'
    | 'NFC_CHALLENGE_EXPIRED'
    | 'NFC_INVALID_SIGNATURE'
    | 'NFC_UID_MISMATCH';
  delta?: number;
  verifiedStep?: number;
  biometricValid?: boolean;
  nfcValid?: boolean;
}

/**
 * Información del temporizador y cuenta regresiva TOTP para UI
 */
export interface CountdownInfo {
  remainingSeconds: number;
  currentStep: number;
  progress: number; // Porcentaje de 0 a 100
  period: number;
}

/**
 * Configuración del motor TOTP
 */
export interface TotpEngineConfig {
  issuer?: string;
  digits?: number;
  period?: number;
  algorithm?: OtpAlgorithm;
  window?: number;
  requireBiometrics?: boolean;
  requireNfcKey?: boolean;
  rpId?: string;
}

/**
 * Respuesta completa de inicialización TOTP (Setup)
 */
export interface TotpSetupResult {
  secret: string;
  otpauthUrl: string;
  manualEntryKey: string;
  account: string;
  issuer: string;
  period: number;
  digits: number;
  algorithm: OtpAlgorithm;
}

/**
 * Modelo completo de datos que debe mostrar la primera pantalla
 * del agregado de claves del autenticador de 2 factores.
 */
export interface FirstScreenAuthenticatorView {
  userId: string;
  issuer: string;
  otpauthUrl: string;
  manualEntryKey: string;
  parsedUri: ParsedOtpUri;
  countdown: CountdownInfo;
  securityPolicies: {
    biometricMandatory: boolean;
    biometricStatus: 'PENDING' | 'VERIFIED';
    nfcSupported: boolean;
    nfcRequired: boolean;
    nfcKeysCount: number;
    nfcKeys: NfcPhysicalKey[];
  };
  checklist: Array<{
    step: number;
    id: 'qr_and_key' | 'biometric_protection' | 'nfc_physical_key' | 'backup_codes';
    title: string;
    required: boolean;
    completed: boolean;
  }>;
}

/**
 * Imagen RGBA directa para decodificación QR
 */
export interface RgbaImageData {
  data: Uint8ClampedArray;
  width: number;
  height: number;
}

/**
 * Resultado del escaneo real de un código QR
 */
export interface QrScanResult {
  found: boolean;
  rawData?: string;
  isOtpUri?: boolean;
  parsedUri?: ParsedOtpUri;
  reason?: 'QR_NOT_FOUND' | 'INVALID_IMAGE' | 'INVALID_OTP_URI';
  error?: string;
}

/**
 * Resultado del análisis OCR sobre imágenes o texto de recuperación 2FA
 */
export interface OcrScanResult {
  found: boolean;
  rawText: string;
  confidence?: number;
  otpUris: ParsedOtpUri[];
  base32Secrets: string[];
  backupCodes: string[];
  totpCodes: string[];
}
