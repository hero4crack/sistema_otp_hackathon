export interface UserTotpRecord {
  userId: string;
  encryptedSecret: string; // Formato: iv:authTag:ciphertext (Base64)
  isEnabled: boolean;
  lastUsedStep: number | null; // Previene ataques de repetición (replay)
  createdAt: string;
  updatedAt: string;
}

export interface BackupCodeRecord {
  id: string;
  userId: string;
  codeHash: string; // Hash SHA-256 o Argon2 del código de un solo uso
  usedAt: string | null;
}

export interface TotpSetupResponse {
  otpauthUrl: string;
  manualEntryKey: string; // Solo se muestra una vez durante la activación
  qrCodeDataUrl?: string;
  backupCodes?: string[];
}

export interface TotpVerifyRequest {
  userId: string;
  token: string; // Código de 6 dígitos
}

export interface TotpVerifyResult {
  valid: boolean;
  reason?: 'INVALID_TOKEN' | 'REPLAY_DETECTED' | 'NOT_CONFIGURED' | 'RATE_LIMITED';
}

export interface VerifyBackupCodeRequest {
  userId: string;
  code: string;
}

export interface VerifyBackupCodeResult {
  valid: boolean;
  reason?: 'INVALID_CODE' | 'ALREADY_USED' | 'NOT_CONFIGURED' | 'RATE_LIMITED';
}
