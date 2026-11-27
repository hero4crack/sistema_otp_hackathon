import type { IncomingMessage, ServerResponse } from 'node:http';
import { TotpRepository } from '../../db/totp.repository.js';
import { CryptoService } from '../../core/crypto.service.js';
import { QrService } from '../../ui/services/qr.service.js';
import { RateLimiter } from '../middleware/rate-limit.middleware.js';
import {
  NfcKeyManager,
  TotpEngine,
  type BiometricProof,
  type NfcAssertion,
} from '../../../motor-totp/index.js';
import { JwtService } from '../services/jwt.service.js';
import {
  AnomalyHeuristicService,
  type AuthEventOutcome,
} from '../services/anomaly-heuristic.service.js';
import type {
  TotpSetupResponse,
  TotpVerifyResult,
  VerifyBackupCodeResult,
} from '../../types/auth.types.js';

const MAX_BODY_BYTES = Number(process.env.MAX_BODY_BYTES) > 0 ? Number(process.env.MAX_BODY_BYTES) : 128 * 1024; // 128 KB por defecto, configurable vía MAX_BODY_BYTES
const MAX_MEDIA_BODY_BYTES = 2 * 1024 * 1024; // 2 MB para imágenes QR / OCR
const MAX_USER_ID_LENGTH = 128;
const MAX_ISSUER_LENGTH = 64;
const MAX_CODE_LENGTH = 64;
const MAX_PEM_LENGTH = 8192;
const ALLOWED_BIOMETRIC_TYPES = new Set(['fingerprint', 'face', 'webauthn', 'platform']);

class HttpInputError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'HttpInputError';
  }
}

export class TwoFactorRoutes {
  constructor(
    private totpRepo: TotpRepository = new TotpRepository(),
    private engine: TotpEngine = new TotpEngine({
      issuer: process.env.APP_ISSUER || 'MiAplicacion',
      window: 1,
    }),
    private jwtService: JwtService = new JwtService(),
    private anomalyService: AnomalyHeuristicService = new AnomalyHeuristicService()
  ) {}

  /**
   * Lee y parsea un body JSON aplicando límite estricto de tamaño.
   */
  private static parseJsonBody<T>(
    req: IncomingMessage,
    maxBytes: number = MAX_BODY_BYTES
  ): Promise<T> {
    return new Promise((resolve, reject) => {
      const contentLengthHeader = req.headers['content-length'];
      if (contentLengthHeader && Number(contentLengthHeader) > maxBytes) {
        req.resume();
        reject(
          new HttpInputError(
            413,
            'PAYLOAD_TOO_LARGE',
            `El cuerpo de la petición excede el máximo permitido (${maxBytes} bytes)`
          )
        );
        return;
      }

      // En entornos serverless (ej. Vercel), req.body puede venir pre-parseado y el stream ya consumido
      const preParsedBody = (req as IncomingMessage & { body?: unknown }).body;
      if (preParsedBody !== undefined) {
        if (typeof preParsedBody === 'string' || Buffer.isBuffer(preParsedBody)) {
          const raw = (Buffer.isBuffer(preParsedBody) ? preParsedBody.toString('utf8') : preParsedBody).trim();
          if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
            reject(
              new HttpInputError(
                413,
                'PAYLOAD_TOO_LARGE',
                `El cuerpo de la petición excede el máximo permitido (${maxBytes} bytes)`
              )
            );
            return;
          }
          if (!raw) {
            resolve({} as T);
            return;
          }
          try {
            const parsed = JSON.parse(raw);
            if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
              reject(new HttpInputError(400, 'INVALID_JSON', 'Se esperaba un objeto JSON válido'));
              return;
            }
            resolve(parsed as T);
          } catch {
            reject(new HttpInputError(400, 'INVALID_JSON', 'JSON malformado en el cuerpo de la petición'));
          }
          return;
        }
        if (preParsedBody === null || typeof preParsedBody !== 'object' || Array.isArray(preParsedBody)) {
          reject(new HttpInputError(400, 'INVALID_JSON', 'Se esperaba un objeto JSON válido'));
          return;
        }
        resolve(preParsedBody as T);
        return;
      }

      let totalBytes = 0;
      const chunks: Buffer[] = [];
      let aborted = false;

      req.on('data', (chunk: Buffer | string) => {
        if (aborted) return;
        const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
        totalBytes += buf.length;

        if (totalBytes > maxBytes) {
          aborted = true;
          chunks.length = 0;
          req.resume();
          reject(
            new HttpInputError(
              413,
              'PAYLOAD_TOO_LARGE',
              `El cuerpo de la petición excede el máximo permitido (${maxBytes} bytes)`
            )
          );
          return;
        }
        chunks.push(buf);
      });

      req.on('end', () => {
        if (aborted) return;
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        if (!raw) {
          resolve({} as T);
          return;
        }
        try {
          const parsed = JSON.parse(raw);
          if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
            reject(new HttpInputError(400, 'INVALID_JSON', 'Se esperaba un objeto JSON válido'));
            return;
          }
          resolve(parsed as T);
        } catch {
          reject(new HttpInputError(400, 'INVALID_JSON', 'JSON malformado en el cuerpo de la petición'));
        }
      });

      req.on('error', (err) => {
        if (!aborted) reject(err);
      });
    });
  }

  /**
   * Valida y normaliza un identificador de usuario o cadena no vacía.
   */
  private static normalizeNonEmptyString(
    value: unknown,
    fieldName: string,
    maxLength: number
  ): string {
    if (typeof value !== 'string') {
      throw new HttpInputError(400, 'INVALID_INPUT', `El campo '${fieldName}' debe ser una cadena de texto`);
    }
    const trimmed = value.trim();
    if (!trimmed || trimmed.length > maxLength) {
      throw new HttpInputError(
        400,
        'INVALID_INPUT',
        `El campo '${fieldName}' es obligatorio y debe tener máximo ${maxLength} caracteres`
      );
    }
    return trimmed;
  }

  private static parseOptionalTtlMs(raw: unknown): number | undefined {
    if (raw === undefined) return undefined;
    if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 1000 || raw > 300_000) {
      throw new HttpInputError(
        400,
        'INVALID_INPUT',
        "El campo 'ttlMs' debe ser un número entre 1000 y 300000 ms"
      );
    }
    return Math.floor(raw);
  }

  private static parseBiometricProof(raw: unknown): BiometricProof {
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new HttpInputError(400, 'INVALID_INPUT', "El campo 'biometricProof' debe ser un objeto válido");
    }
    const obj = raw as Record<string, unknown>;
    const challengeId = this.normalizeNonEmptyString(obj.challengeId, 'biometricProof.challengeId', 128);
    const userId = this.normalizeNonEmptyString(obj.userId, 'biometricProof.userId', MAX_USER_ID_LENGTH);
    const credentialId = this.normalizeNonEmptyString(obj.credentialId, 'biometricProof.credentialId', 256);
    const signature = this.normalizeNonEmptyString(obj.signature, 'biometricProof.signature', 2048);
    const bioType = this.normalizeNonEmptyString(obj.type, 'biometricProof.type', 32);

    if (!ALLOWED_BIOMETRIC_TYPES.has(bioType)) {
      throw new HttpInputError(
        400,
        'INVALID_INPUT',
        "El campo 'biometricProof.type' debe ser fingerprint, face, webauthn o platform"
      );
    }

    const publicKeyPem =
      obj.publicKeyPem !== undefined
        ? this.normalizeNonEmptyString(obj.publicKeyPem, 'biometricProof.publicKeyPem', MAX_PEM_LENGTH)
        : undefined;

    return {
      challengeId,
      userId,
      credentialId,
      signature,
      type: bioType as BiometricProof['type'],
      publicKeyPem,
    };
  }

  private static parseNfcAssertion(raw: unknown): NfcAssertion {
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new HttpInputError(400, 'INVALID_INPUT', "El campo 'nfcAssertion' debe ser un objeto válido");
    }
    const obj = raw as Record<string, unknown>;
    const challengeId = this.normalizeNonEmptyString(obj.challengeId, 'nfcAssertion.challengeId', 128);
    const keyId = this.normalizeNonEmptyString(obj.keyId, 'nfcAssertion.keyId', 128);
    const signature = this.normalizeNonEmptyString(obj.signature, 'nfcAssertion.signature', 2048);

    if (typeof obj.counter !== 'number' || !Number.isInteger(obj.counter) || obj.counter < 0) {
      throw new HttpInputError(
        400,
        'INVALID_INPUT',
        "El campo 'nfcAssertion.counter' debe ser un entero no negativo"
      );
    }

    const nfcUid =
      obj.nfcUid !== undefined
        ? this.normalizeNonEmptyString(obj.nfcUid, 'nfcAssertion.nfcUid', 64)
        : undefined;

    return {
      challengeId,
      keyId,
      nfcUid,
      signature,
      counter: obj.counter,
    };
  }

  private static classifyNfcFailureOutcome(reason?: string): AuthEventOutcome {
    return reason === 'NFC_CLONE_DETECTED' ? 'NFC_CLONE_DETECTED' : 'NFC_FAILED';
  }

  private static setSecurityHeaders(res: ServerResponse): void {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-admin-key');
  }

  private static sendJson(res: ServerResponse, statusCode: number, data: unknown): void {
    this.setSecurityHeaders(res);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.statusCode = statusCode;
    res.end(JSON.stringify(data, null, 2));
  }

  private static handleRouteError(res: ServerResponse, err: unknown, context: string): void {
    if (err instanceof HttpInputError) {
      TwoFactorRoutes.sendJson(res, err.statusCode, {
        success: false,
        error: err.code,
        message: err.message,
      });
      return;
    }

    console.error(`Error interno en ${context}:`, err instanceof Error ? err.message : String(err));
    TwoFactorRoutes.sendJson(res, 500, {
      success: false,
      error: 'INTERNAL_SERVER_ERROR',
    });
  }

  private static checkAdminAccess(req: IncomingMessage): void {
    const configuredKey = process.env.ADMIN_API_KEY?.trim();
    if (!configuredKey) return;
    const provided = req.headers['x-admin-key'];
    if (typeof provided !== 'string' || provided !== configuredKey) {
      throw new HttpInputError(
        403,
        'ADMIN_UNAUTHORIZED',
        'Clave administrativa inválida o ausente (x-admin-key)'
      );
    }
  }

  private async recordSecurityEvent(params: {
    userId: string;
    clientIp: string;
    endpoint: string;
    outcome: AuthEventOutcome;
  }) {
    const assessment = this.anomalyService.analyzeAndRecord(params);
    await this.totpRepo.saveAuditLog({
      userHash: AnomalyHeuristicService.anonymizeIdentifier(params.userId),
      ipHash: AnomalyHeuristicService.anonymizeIdentifier(params.clientIp),
      endpoint: params.endpoint,
      outcome: params.outcome,
      riskLevel: assessment.riskLevel,
    });
    return assessment;
  }

  /**
   * Aplica rate limiting dual (usuario + IP) con backoff progresivo y registra eventos bloqueados.
   */
  private async enforceRateLimit(
    res: ServerResponse,
    scope: string,
    userId: string,
    clientIp: string,
    endpoint: string
  ): Promise<boolean> {
    const rateCheck = RateLimiter.checkRequestLimits({
      scope,
      userId,
      clientIp,
      maxUserAttempts: 5,
      maxIpAttempts: 30,
      windowMs: 60000,
    });
    if (rateCheck.allowed) {
      return true;
    }

    const risk = await this.recordSecurityEvent({
      userId,
      clientIp,
      endpoint,
      outcome: 'RATE_LIMITED',
    });

    res.setHeader('Retry-After', String(rateCheck.retryAfterSeconds));
    TwoFactorRoutes.sendJson(res, 429, {
      valid: false,
      reason: 'RATE_LIMITED',
      blockedScope: rateCheck.blockedScope,
      retryAfterSeconds: rateCheck.retryAfterSeconds,
      penaltyLevel: rateCheck.penaltyLevel,
      riskLevel: risk.riskLevel,
    });
    return false;
  }

  async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

    if (req.method === 'OPTIONS') {
      TwoFactorRoutes.setSecurityHeaders(res);
      res.statusCode = 204;
      res.end();
      return true;
    }

    // 1. POST /auth/2fa/setup
    if (pathname === '/auth/2fa/setup' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{ userId?: unknown; issuer?: unknown }>(req);
        const userId =
          body.userId !== undefined
            ? TwoFactorRoutes.normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH)
            : `user_${Date.now()}`;
        const issuer =
          body.issuer !== undefined
            ? TwoFactorRoutes.normalizeNonEmptyString(body.issuer, 'issuer', MAX_ISSUER_LENGTH)
            : process.env.APP_ISSUER || 'MiAplicacion';

        const setup = this.engine.setupTotp(userId, issuer);
        const encryptedSecret = CryptoService.encrypt(setup.secret);
        const qrCodeDataUrl = await QrService.generateDataUrl(setup.otpauthUrl);
        const { plainCodes, hashedRecords } = CryptoService.generateBackupCodes(8);

        const now = new Date().toISOString();
        await this.totpRepo.saveUserTotp({
          userId,
          encryptedSecret,
          isEnabled: false,
          lastUsedStep: null,
          createdAt: now,
          updatedAt: now,
        });

        await this.totpRepo.saveBackupCodes(
          hashedRecords.map((r) => ({
            id: r.id,
            userId,
            codeHash: r.codeHash,
            usedAt: null,
          }))
        );

        const responseData: TotpSetupResponse = {
          otpauthUrl: setup.otpauthUrl,
          manualEntryKey: setup.manualEntryKey,
          qrCodeDataUrl,
          backupCodes: plainCodes,
        };

        TwoFactorRoutes.sendJson(res, 200, {
          success: true,
          userId,
          data: responseData,
        });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/setup');
      }
      return true;
    }

    // 2. POST /auth/2fa/verify-setup (Activar 2FA tras verificar el primer token)
    if (pathname === '/auth/2fa/verify-setup' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{ userId?: unknown; token?: unknown }>(req);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const token = TwoFactorRoutes.normalizeNonEmptyString(body.token, 'token', MAX_CODE_LENGTH);

        const record = await this.totpRepo.getUserTotp(userId);
        if (!record) {
          TwoFactorRoutes.sendJson(res, 404, {
            success: false,
            reason: 'NOT_CONFIGURED',
            message: 'Configuración TOTP no encontrada',
          });
          return true;
        }

        const secret = CryptoService.decrypt(record.encryptedSecret);
        const verification = this.engine.verify(token, secret, record.lastUsedStep);

        if (!verification.valid) {
          TwoFactorRoutes.sendJson(res, 400, {
            success: false,
            reason: verification.reason === 'REPLAY_DETECTED' ? 'REPLAY_DETECTED' : 'INVALID_TOKEN',
          });
          return true;
        }

        await this.totpRepo.enableTotp(userId);

        TwoFactorRoutes.sendJson(res, 200, {
          success: true,
          message: '2FA activado exitosamente',
        });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/verify-setup');
      }
      return true;
    }

    // 3. POST /auth/2fa/verify (Verificación normal en inicio de sesión + biometría/NFC opcional o obligatoria)
    if (pathname === '/auth/2fa/verify' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{
          userId?: unknown;
          token?: unknown;
          requireBiometrics?: unknown;
          biometricProof?: unknown;
          requireNfcKey?: unknown;
          nfcAssertion?: unknown;
        }>(req);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const token = TwoFactorRoutes.normalizeNonEmptyString(body.token, 'token', MAX_CODE_LENGTH);

        if (body.requireBiometrics !== undefined && typeof body.requireBiometrics !== 'boolean') {
          throw new HttpInputError(
            400,
            'INVALID_INPUT',
            "El campo 'requireBiometrics' debe ser booleano"
          );
        }
        if (body.requireNfcKey !== undefined && typeof body.requireNfcKey !== 'boolean') {
          throw new HttpInputError(
            400,
            'INVALID_INPUT',
            "El campo 'requireNfcKey' debe ser booleano"
          );
        }

        const requireBiometrics = body.requireBiometrics === true;
        const biometricProof =
          body.biometricProof !== undefined
            ? TwoFactorRoutes.parseBiometricProof(body.biometricProof)
            : undefined;
        const requireNfcKey = body.requireNfcKey === true;
        const nfcAssertion =
          body.nfcAssertion !== undefined
            ? TwoFactorRoutes.parseNfcAssertion(body.nfcAssertion)
            : undefined;

        const clientIp = RateLimiter.extractClientIp(req);
        if (!(await this.enforceRateLimit(res, 'verify', userId, clientIp, '/auth/2fa/verify'))) {
          return true;
        }

        const record = await this.totpRepo.getUserTotp(userId);
        if (!record || !record.isEnabled) {
          await this.recordSecurityEvent({
            userId,
            clientIp,
            endpoint: '/auth/2fa/verify',
            outcome: 'NOT_CONFIGURED',
          });
          const result: TotpVerifyResult = { valid: false, reason: 'NOT_CONFIGURED' };
          TwoFactorRoutes.sendJson(res, 400, result);
          return true;
        }

        const secret = CryptoService.decrypt(record.encryptedSecret);
        const verification = this.engine.verify(token, secret, record.lastUsedStep, {
          userId,
          requireBiometrics,
          biometricProof,
          requireNfcKey,
          nfcAssertion,
        });

        if (!verification.valid) {
          const outcome: AuthEventOutcome =
            verification.reason === 'REPLAY_DETECTED'
              ? 'REPLAY_DETECTED'
              : verification.biometricValid === false
                ? 'BIOMETRIC_FAILED'
                : verification.nfcValid === false
                  ? TwoFactorRoutes.classifyNfcFailureOutcome(verification.reason)
                  : 'INVALID_TOKEN';
          const risk = await this.recordSecurityEvent({
            userId,
            clientIp,
            endpoint: '/auth/2fa/verify',
            outcome,
          });
          TwoFactorRoutes.sendJson(res, 400, {
            valid: false,
            reason: verification.reason || 'INVALID_TOKEN',
            ...(verification.biometricValid !== undefined
              ? { biometricValid: verification.biometricValid }
              : {}),
            ...(verification.nfcValid !== undefined ? { nfcValid: verification.nfcValid } : {}),
            riskScore: risk.riskScore,
            riskLevel: risk.riskLevel,
          });
          return true;
        }

        RateLimiter.resetRequestLimits('verify', userId, clientIp);
        if (verification.verifiedStep !== undefined) {
          await this.totpRepo.updateLastUsedStep(userId, verification.verifiedStep);
        }

        const risk = await this.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/verify',
          outcome: 'SUCCESS',
        });

        const session = this.jwtService.signSessionToken({
          userId,
          method: 'totp',
          biometricValid: verification.biometricValid,
          nfcValid: verification.nfcValid,
        });

        TwoFactorRoutes.sendJson(res, 200, {
          valid: true,
          ...(verification.biometricValid !== undefined
            ? { biometricValid: verification.biometricValid }
            : {}),
          ...(verification.nfcValid !== undefined ? { nfcValid: verification.nfcValid } : {}),
          sessionToken: session.token,
          tokenType: 'Bearer',
          expiresIn: session.expiresIn,
          riskLevel: risk.riskLevel,
        });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/verify');
      }
      return true;
    }

    // 4. POST /auth/2fa/verify-backup (Validar código de respaldo)
    if (pathname === '/auth/2fa/verify-backup' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{ userId?: unknown; code?: unknown }>(req);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const code = TwoFactorRoutes.normalizeNonEmptyString(body.code, 'code', MAX_CODE_LENGTH);

        const clientIp = RateLimiter.extractClientIp(req);
        if (!(await this.enforceRateLimit(res, 'backup', userId, clientIp, '/auth/2fa/verify-backup'))) {
          return true;
        }

        const record = await this.totpRepo.getUserTotp(userId);
        if (!record || !record.isEnabled) {
          await this.recordSecurityEvent({
            userId,
            clientIp,
            endpoint: '/auth/2fa/verify-backup',
            outcome: 'NOT_CONFIGURED',
          });
          const result: VerifyBackupCodeResult = { valid: false, reason: 'NOT_CONFIGURED' };
          TwoFactorRoutes.sendJson(res, 400, result);
          return true;
        }

        const codeHash = CryptoService.hashBackupCode(code);
        const consumed = await this.totpRepo.consumeBackupCode(userId, codeHash);

        if (!consumed) {
          await this.recordSecurityEvent({
            userId,
            clientIp,
            endpoint: '/auth/2fa/verify-backup',
            outcome: 'INVALID_CODE',
          });
          const result: VerifyBackupCodeResult = { valid: false, reason: 'INVALID_CODE' };
          TwoFactorRoutes.sendJson(res, 400, result);
          return true;
        }

        RateLimiter.resetRequestLimits('backup', userId, clientIp);
        await this.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/verify-backup',
          outcome: 'SUCCESS',
        });

        const session = this.jwtService.signSessionToken({
          userId,
          method: 'backup_code',
        });

        TwoFactorRoutes.sendJson(res, 200, {
          valid: true,
          sessionToken: session.token,
          tokenType: 'Bearer',
          expiresIn: session.expiresIn,
        });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/verify-backup');
      }
      return true;
    }

    // 5. GET /auth/2fa/status?userId=...
    if (pathname === '/auth/2fa/status' && req.method === 'GET') {
      try {
        const rawUserId = url.searchParams.get('userId');
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          rawUserId,
          'userId',
          MAX_USER_ID_LENGTH
        );

        const record = await this.totpRepo.getUserTotp(userId);
        const backupCodes = await this.totpRepo.getBackupCodes(userId);
        const availableBackupCodes = backupCodes.filter((c) => !c.usedAt).length;

        TwoFactorRoutes.sendJson(res, 200, {
          userId,
          isEnabled: record ? record.isEnabled : false,
          hasConfig: Boolean(record),
          availableBackupCodes,
          countdown: this.engine.getCountdown(),
          biometricCredentialsCount: this.engine.biometricGuard.getCredentialsByUser(userId).length,
          nfcKeysCount: this.engine.getNfcKeys(userId).length,
        });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'GET /auth/2fa/status');
      }
      return true;
    }

    // 6. GET /auth/2fa/countdown
    if (pathname === '/auth/2fa/countdown' && req.method === 'GET') {
      TwoFactorRoutes.sendJson(res, 200, this.engine.getCountdown());
      return true;
    }

    // 7. POST /auth/2fa/biometric/challenge
    if (pathname === '/auth/2fa/biometric/challenge' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{ userId?: unknown; ttlMs?: unknown }>(req);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const ttlMs = TwoFactorRoutes.parseOptionalTtlMs(body.ttlMs);
        const challenge = this.engine.createBiometricChallenge(userId, ttlMs);

        TwoFactorRoutes.sendJson(res, 200, {
          success: true,
          challenge,
        });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/biometric/challenge');
      }
      return true;
    }

    // 8. POST /auth/2fa/biometric/verify
    if (pathname === '/auth/2fa/biometric/verify' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{
          userId?: unknown;
          biometricProof?: unknown;
        }>(req);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const proof = TwoFactorRoutes.parseBiometricProof(body.biometricProof);

        const clientIp = RateLimiter.extractClientIp(req);
        if (!(await this.enforceRateLimit(res, 'bio', userId, clientIp, '/auth/2fa/biometric/verify'))) {
          return true;
        }

        const result = this.engine.verifyBiometricProof(proof, userId);
        if (!result.valid) {
          await this.recordSecurityEvent({
            userId,
            clientIp,
            endpoint: '/auth/2fa/biometric/verify',
            outcome: 'BIOMETRIC_FAILED',
          });
          TwoFactorRoutes.sendJson(res, 400, result);
          return true;
        }

        RateLimiter.resetRequestLimits('bio', userId, clientIp);
        await this.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/biometric/verify',
          outcome: 'SUCCESS',
        });
        TwoFactorRoutes.sendJson(res, 200, result);
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/biometric/verify');
      }
      return true;
    }

    // 9. POST /auth/2fa/scan-qr (Escaneo real de imagen QR con motor-totp)
    if (pathname === '/auth/2fa/scan-qr' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{ imageDataUrl?: unknown }>(
          req,
          MAX_MEDIA_BODY_BYTES
        );
        const imageDataUrl = TwoFactorRoutes.normalizeNonEmptyString(
          body.imageDataUrl,
          'imageDataUrl',
          MAX_MEDIA_BODY_BYTES
        );
        const result = TotpEngine.scanQrCode(imageDataUrl);
        TwoFactorRoutes.sendJson(res, result.found ? 200 : 422, result);
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/scan-qr');
      }
      return true;
    }

    // 10. POST /auth/2fa/scan-ocr (OCR real con Tesseract.js + extractor Base32/Backup)
    if (pathname === '/auth/2fa/scan-ocr' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{
          imageDataUrl?: unknown;
          text?: unknown;
        }>(req, MAX_MEDIA_BODY_BYTES);

        if (body.imageDataUrl === undefined && body.text === undefined) {
          throw new HttpInputError(400, 'INVALID_INPUT', 'Se requiere imageDataUrl o text');
        }

        if (body.imageDataUrl !== undefined) {
          const imageDataUrl = TwoFactorRoutes.normalizeNonEmptyString(
            body.imageDataUrl,
            'imageDataUrl',
            MAX_MEDIA_BODY_BYTES
          );
          const result = await TotpEngine.scanOcrImage(imageDataUrl);
          TwoFactorRoutes.sendJson(res, 200, result);
        } else {
          const text = TwoFactorRoutes.normalizeNonEmptyString(body.text, 'text', 64 * 1024);
          const result = TotpEngine.extractFromOcrText(text);
          TwoFactorRoutes.sendJson(res, 200, result);
        }
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/scan-ocr');
      }
      return true;
    }

    // 11. POST /auth/2fa/biometrics/register (Registra clave pública SPKI o PEM real de WebAuthn)
    if (pathname === '/auth/2fa/biometrics/register' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{
          userId?: unknown;
          credentialId?: unknown;
          spkiBase64?: unknown;
          publicKeyPem?: unknown;
          type?: unknown;
        }>(req);

        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const credentialId = TwoFactorRoutes.normalizeNonEmptyString(
          body.credentialId,
          'credentialId',
          256
        );
        const credType =
          body.type !== undefined
            ? TwoFactorRoutes.normalizeNonEmptyString(body.type, 'type', 32)
            : 'platform';

        if (!ALLOWED_BIOMETRIC_TYPES.has(credType)) {
          throw new HttpInputError(
            400,
            'INVALID_INPUT',
            "El campo 'type' debe ser fingerprint, face, webauthn o platform"
          );
        }

        if (body.publicKeyPem !== undefined) {
          const publicKeyPem = TwoFactorRoutes.normalizeNonEmptyString(
            body.publicKeyPem,
            'publicKeyPem',
            MAX_PEM_LENGTH
          );
          const record = this.engine.registerBiometricCredential({
            userId,
            credentialId,
            publicKeyPem,
            type: credType as 'fingerprint' | 'face' | 'webauthn' | 'platform',
          });
          TwoFactorRoutes.sendJson(res, 200, { success: true, credentialId: record.credentialId });
        } else {
          const spkiBase64 = TwoFactorRoutes.normalizeNonEmptyString(
            body.spkiBase64,
            'spkiBase64',
            MAX_PEM_LENGTH
          );
          const record = this.engine.biometricGuard.registerSpkiCredential({
            userId,
            credentialId,
            spkiBase64,
            type: credType as 'fingerprint' | 'face' | 'webauthn' | 'platform',
          });
          TwoFactorRoutes.sendJson(res, 200, { success: true, credentialId: record.credentialId });
        }
      } catch (err) {
        if (err instanceof HttpInputError) {
          TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/biometrics/register');
        } else {
          TwoFactorRoutes.sendJson(res, 400, {
            success: false,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
      return true;
    }

    // 12. POST /auth/2fa/biometrics/challenge (Emite reto criptográfico WebAuthn)
    if (pathname === '/auth/2fa/biometrics/challenge' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{ userId?: unknown; ttlMs?: unknown }>(req);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const ttlMs = TwoFactorRoutes.parseOptionalTtlMs(body.ttlMs);
        const challenge = this.engine.createBiometricChallenge(userId, ttlMs);
        TwoFactorRoutes.sendJson(res, 200, { success: true, challenge });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/biometrics/challenge');
      }
      return true;
    }

    // 13. POST /auth/2fa/biometrics/verify (Verifica aserción real WebAuthn UV + firma)
    if (pathname === '/auth/2fa/biometrics/verify' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{
          challengeId?: unknown;
          userId?: unknown;
          credentialId?: unknown;
          authenticatorDataB64?: unknown;
          clientDataJsonB64?: unknown;
          signatureB64?: unknown;
        }>(req);

        const challengeId = TwoFactorRoutes.normalizeNonEmptyString(body.challengeId, 'challengeId', 128);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const credentialId = TwoFactorRoutes.normalizeNonEmptyString(body.credentialId, 'credentialId', 256);
        const authenticatorDataB64 = TwoFactorRoutes.normalizeNonEmptyString(
          body.authenticatorDataB64,
          'authenticatorDataB64',
          4096
        );
        const clientDataJsonB64 = TwoFactorRoutes.normalizeNonEmptyString(
          body.clientDataJsonB64,
          'clientDataJsonB64',
          4096
        );
        const signatureB64 = TwoFactorRoutes.normalizeNonEmptyString(body.signatureB64, 'signatureB64', 2048);

        const result = this.engine.biometricGuard.verifyWebAuthnAssertion({
          challengeId,
          userId,
          credentialId,
          authenticatorDataB64,
          clientDataJsonB64,
          signatureB64,
        });
        TwoFactorRoutes.sendJson(res, result.valid ? 200 : 401, result);
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/biometrics/verify');
      }
      return true;
    }

    // 14. GET /auth/2fa/public-key (Clave pública Ed25519 local para verificación soberana de JWT)
    if (pathname === '/auth/2fa/public-key' && req.method === 'GET') {
      TwoFactorRoutes.sendJson(res, 200, this.jwtService.getPublicKeyInfo());
      return true;
    }

    // 15. POST /auth/2fa/token/verify (Verifica firma Ed25519, algoritmo y expiración del JWT)
    if (pathname === '/auth/2fa/token/verify' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{ token?: unknown }>(req);
        const authHeader = req.headers.authorization;
        let candidateToken: unknown = body.token;

        if (candidateToken === undefined && typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
          candidateToken = authHeader.slice(7);
        }

        const token = TwoFactorRoutes.normalizeNonEmptyString(candidateToken, 'token', 4096);
        const verifyResult = this.jwtService.verifySessionToken(token);

        if (verifyResult.valid && verifyResult.payload) {
          const isRevoked = await this.totpRepo.isSessionRevoked(
            verifyResult.payload.jti,
            verifyResult.payload.sub,
            verifyResult.payload.iat
          );
          if (isRevoked) {
            TwoFactorRoutes.sendJson(res, 401, {
              valid: false,
              reason: 'TOKEN_REVOKED',
            });
            return true;
          }
        }

        TwoFactorRoutes.sendJson(res, verifyResult.valid ? 200 : 401, verifyResult);
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/token/verify');
      }
      return true;
    }

    // 16. GET /auth/2fa/security/telemetry (Métricas anonimizadas del motor heurístico local)
    if (pathname === '/auth/2fa/security/telemetry' && req.method === 'GET') {
      TwoFactorRoutes.sendJson(res, 200, this.anomalyService.getTelemetrySummary());
      return true;
    }

    // 17. GET /auth/2fa/security/risk?userId=... (Evaluación heurística en tiempo real del actor)
    if (pathname === '/auth/2fa/security/risk' && req.method === 'GET') {
      try {
        const rawUserId = url.searchParams.get('userId');
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          rawUserId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const clientIp = RateLimiter.extractClientIp(req);
        const assessment = this.anomalyService.evaluateActor(userId, clientIp);

        TwoFactorRoutes.sendJson(res, 200, {
          userHash: AnomalyHeuristicService.anonymizeIdentifier(userId),
          ...assessment,
        });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'GET /auth/2fa/security/risk');
      }
      return true;
    }

    // 18. POST /auth/2fa/nfc/register (Vincula llave física NFC con UID ISO 14443 y clave pública)
    if (pathname === '/auth/2fa/nfc/register' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{
          userId?: unknown;
          name?: unknown;
          nfcUid?: unknown;
          publicKeyPem?: unknown;
          spkiBase64?: unknown;
          credentialId?: unknown;
          initialCounter?: unknown;
        }>(req);

        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const name = TwoFactorRoutes.normalizeNonEmptyString(body.name, 'name', 128);
        const nfcUid = TwoFactorRoutes.normalizeNonEmptyString(body.nfcUid, 'nfcUid', 64);

        let publicKeyPem: string;
        if (body.publicKeyPem !== undefined) {
          publicKeyPem = TwoFactorRoutes.normalizeNonEmptyString(
            body.publicKeyPem,
            'publicKeyPem',
            MAX_PEM_LENGTH
          );
        } else {
          const spkiBase64 = TwoFactorRoutes.normalizeNonEmptyString(
            body.spkiBase64,
            'spkiBase64',
            MAX_PEM_LENGTH
          );
          const stdB64 = Buffer.from(
            spkiBase64,
            spkiBase64.includes('-') || spkiBase64.includes('_') ? 'base64url' : 'base64'
          ).toString('base64');
          const wrapped = stdB64.match(/.{1,64}/g)?.join('\n') ?? stdB64;
          publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${wrapped}\n-----END PUBLIC KEY-----`;
        }

        const credentialId =
          body.credentialId !== undefined
            ? TwoFactorRoutes.normalizeNonEmptyString(body.credentialId, 'credentialId', 256)
            : undefined;

        let initialCounter: number | undefined;
        if (body.initialCounter !== undefined) {
          if (
            typeof body.initialCounter !== 'number' ||
            !Number.isInteger(body.initialCounter) ||
            body.initialCounter < 0
          ) {
            throw new HttpInputError(
              400,
              'INVALID_INPUT',
              "El campo 'initialCounter' debe ser un entero no negativo"
            );
          }
          initialCounter = body.initialCounter;
        }

        const key = this.engine.registerNfcKey({
          userId,
          name,
          nfcUid,
          publicKeyPem,
          credentialId,
          initialCounter,
        });

        TwoFactorRoutes.sendJson(res, 200, { success: true, key });
      } catch (err) {
        if (err instanceof HttpInputError) {
          TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/nfc/register');
        } else {
          TwoFactorRoutes.sendJson(res, 400, {
            success: false,
            error: 'INVALID_NFC_KEY',
            message: err instanceof Error ? err.message : String(err),
          });
        }
      }
      return true;
    }

    // 19. GET /auth/2fa/nfc/keys?userId=... (Lista llaves físicas NFC vinculadas al usuario)
    if (pathname === '/auth/2fa/nfc/keys' && req.method === 'GET') {
      try {
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          url.searchParams.get('userId'),
          'userId',
          MAX_USER_ID_LENGTH
        );
        const keys = this.engine.getNfcKeys(userId).map((k) => ({
          id: k.id,
          userId: k.userId,
          name: k.name,
          nfcUid: k.nfcUid,
          credentialId: k.credentialId,
          counter: k.counter,
          transports: k.transports,
          createdAt: k.createdAt,
          ...(k.lastUsedAt ? { lastUsedAt: k.lastUsedAt } : {}),
        }));
        TwoFactorRoutes.sendJson(res, 200, { userId, keys });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'GET /auth/2fa/nfc/keys');
      }
      return true;
    }

    // 20. POST /auth/2fa/nfc/remove (Revoca/elimina una llave física NFC del usuario)
    if (pathname === '/auth/2fa/nfc/remove' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{ userId?: unknown; keyId?: unknown }>(req);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const keyId = TwoFactorRoutes.normalizeNonEmptyString(body.keyId, 'keyId', 128);
        const removed = this.engine.nfcManager.removeKey(userId, keyId);
        if (!removed) {
          TwoFactorRoutes.sendJson(res, 404, {
            success: false,
            reason: 'NFC_KEY_NOT_FOUND',
          });
          return true;
        }
        TwoFactorRoutes.sendJson(res, 200, { success: true, removed: true, keyId });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/nfc/remove');
      }
      return true;
    }

    // 21. POST /auth/2fa/nfc/challenge (Genera reto criptográfico para Tap NFC)
    if (pathname === '/auth/2fa/nfc/challenge' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{ userId?: unknown; ttlMs?: unknown }>(req);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const ttlMs = TwoFactorRoutes.parseOptionalTtlMs(body.ttlMs);
        const challenge = this.engine.createNfcChallenge(userId, ttlMs);
        TwoFactorRoutes.sendJson(res, 200, { success: true, challenge });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/nfc/challenge');
      }
      return true;
    }

    // 22. POST /auth/2fa/nfc/verify (Verifica firma NFC + contador monotónico anti-clonación)
    if (pathname === '/auth/2fa/nfc/verify' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{
          userId?: unknown;
          nfcAssertion?: unknown;
        }>(req);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const assertion = TwoFactorRoutes.parseNfcAssertion(body.nfcAssertion);

        const clientIp = RateLimiter.extractClientIp(req);
        if (!(await this.enforceRateLimit(res, 'nfc', userId, clientIp, '/auth/2fa/nfc/verify'))) {
          return true;
        }

        const result = this.engine.verifyNfcAssertion(userId, assertion);
        if (!result.valid) {
          const outcome = TwoFactorRoutes.classifyNfcFailureOutcome(result.reason);
          const risk = await this.recordSecurityEvent({
            userId,
            clientIp,
            endpoint: '/auth/2fa/nfc/verify',
            outcome,
          });
          TwoFactorRoutes.sendJson(res, 400, {
            ...result,
            riskScore: risk.riskScore,
            riskLevel: risk.riskLevel,
          });
          return true;
        }

        RateLimiter.resetRequestLimits('nfc', userId, clientIp);
        const risk = await this.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/nfc/verify',
          outcome: 'SUCCESS',
        });
        TwoFactorRoutes.sendJson(res, 200, {
          ...result,
          riskLevel: risk.riskLevel,
        });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/nfc/verify');
      }
      return true;
    }

    // 23. POST /auth/2fa/nfc/parse-ndef (Decodifica payload NDEF OATH con URI otpauth://)
    if (pathname === '/auth/2fa/nfc/parse-ndef' && req.method === 'POST') {
      try {
        const body = await TwoFactorRoutes.parseJsonBody<{ payload?: unknown; ndefPayload?: unknown }>(
          req
        );
        const rawPayload = body.payload !== undefined ? body.payload : body.ndefPayload;
        const payload = TwoFactorRoutes.normalizeNonEmptyString(rawPayload, 'payload', 2048);
        const parsed = NfcKeyManager.parseNdefOtpUri(payload);
        TwoFactorRoutes.sendJson(res, 200, { success: true, parsed });
      } catch (err) {
        if (err instanceof HttpInputError) {
          TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/nfc/parse-ndef');
        } else {
          TwoFactorRoutes.sendJson(res, 400, {
            success: false,
            error: 'INVALID_NDEF_URI',
            message: err instanceof Error ? err.message : String(err),
          });
        }
      }
      return true;
    }

    // 24. GET /auth/2fa/admin/audit-logs (Auditoría persistente anonimizada en SQLite)
    if (pathname === '/auth/2fa/admin/audit-logs' && req.method === 'GET') {
      try {
        TwoFactorRoutes.checkAdminAccess(req);
        const rawLimit = url.searchParams.get('limit');
        const limit = rawLimit !== null ? Number(rawLimit) : 50;
        if (rawLimit !== null && (!Number.isFinite(limit) || limit < 1 || limit > 200)) {
          throw new HttpInputError(400, 'INVALID_INPUT', "El parámetro 'limit' debe estar entre 1 y 200");
        }
        const [summary, logs] = await Promise.all([
          this.totpRepo.getAuditSummary(),
          this.totpRepo.getAuditLogs(limit),
        ]);
        TwoFactorRoutes.sendJson(res, 200, { success: true, summary, logs });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'GET /auth/2fa/admin/audit-logs');
      }
      return true;
    }

    // 25. GET /auth/2fa/admin/users (Listado administrativo anonimizado de cuentas 2FA en SQLite)
    if (pathname === '/auth/2fa/admin/users' && req.method === 'GET') {
      try {
        TwoFactorRoutes.checkAdminAccess(req);
        const rawLimit = url.searchParams.get('limit');
        const limit = rawLimit !== null ? Number(rawLimit) : 50;
        if (rawLimit !== null && (!Number.isFinite(limit) || limit < 1 || limit > 200)) {
          throw new HttpInputError(400, 'INVALID_INPUT', "El parámetro 'limit' debe estar entre 1 y 200");
        }
        const users = await this.totpRepo.listUsersSummary(limit);
        TwoFactorRoutes.sendJson(res, 200, { success: true, total: users.length, users });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'GET /auth/2fa/admin/users');
      }
      return true;
    }

    // 26. POST /auth/2fa/admin/revoke-token (Revoca un JWT por token o jti antes de expirar)
    if (pathname === '/auth/2fa/admin/revoke-token' && req.method === 'POST') {
      try {
        TwoFactorRoutes.checkAdminAccess(req);
        const body = await TwoFactorRoutes.parseJsonBody<{
          token?: unknown;
          jti?: unknown;
          userId?: unknown;
          reason?: unknown;
        }>(req);

        const reason =
          body.reason !== undefined
            ? TwoFactorRoutes.normalizeNonEmptyString(body.reason, 'reason', 128)
            : 'ADMIN_REVOKED';

        let jti: string;
        let userIdForHash = 'unknown';
        let expiresAt: string | null = null;

        if (body.token !== undefined) {
          const token = TwoFactorRoutes.normalizeNonEmptyString(body.token, 'token', 4096);
          const verified = this.jwtService.verifySessionToken(token);
          if (!verified.valid || !verified.payload) {
            throw new HttpInputError(400, 'INVALID_TOKEN', 'El JWT proporcionado no es válido para revocar');
          }
          jti = verified.payload.jti;
          userIdForHash = verified.payload.sub;
          expiresAt = new Date(verified.payload.exp * 1000).toISOString();
        } else {
          jti = TwoFactorRoutes.normalizeNonEmptyString(body.jti, 'jti', 128);
          if (body.userId !== undefined) {
            userIdForHash = TwoFactorRoutes.normalizeNonEmptyString(
              body.userId,
              'userId',
              MAX_USER_ID_LENGTH
            );
          }
        }

        const userHash = AnomalyHeuristicService.anonymizeIdentifier(userIdForHash);
        await this.totpRepo.revokeToken({ jti, userHash, reason, expiresAt });
        await this.recordSecurityEvent({
          userId: userIdForHash,
          clientIp: RateLimiter.extractClientIp(req),
          endpoint: '/auth/2fa/admin/revoke-token',
          outcome: 'TOKEN_REVOKED',
        });

        TwoFactorRoutes.sendJson(res, 200, { success: true, revoked: true, jti, userHash });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/admin/revoke-token');
      }
      return true;
    }

    // 27. POST /auth/2fa/admin/revoke-user (Desactiva 2FA del usuario y revoca sus sesiones JWT activas)
    if (pathname === '/auth/2fa/admin/revoke-user' && req.method === 'POST') {
      try {
        TwoFactorRoutes.checkAdminAccess(req);
        const body = await TwoFactorRoutes.parseJsonBody<{ userId?: unknown; reason?: unknown }>(req);
        const userId = TwoFactorRoutes.normalizeNonEmptyString(
          body.userId,
          'userId',
          MAX_USER_ID_LENGTH
        );
        const reason =
          body.reason !== undefined
            ? TwoFactorRoutes.normalizeNonEmptyString(body.reason, 'reason', 128)
            : 'ADMIN_USER_REVOKED';

        const disabled = await this.totpRepo.disableTotp(userId);
        await this.totpRepo.revokeUserSessions(userId, reason);
        await this.recordSecurityEvent({
          userId,
          clientIp: RateLimiter.extractClientIp(req),
          endpoint: '/auth/2fa/admin/revoke-user',
          outcome: 'USER_REVOKED',
        });

        TwoFactorRoutes.sendJson(res, 200, {
          success: true,
          userHash: AnomalyHeuristicService.anonymizeIdentifier(userId),
          disabled,
          sessionsRevoked: true,
        });
      } catch (err) {
        TwoFactorRoutes.handleRouteError(res, err, 'POST /auth/2fa/admin/revoke-user');
      }
      return true;
    }

    return false;
  }
}
