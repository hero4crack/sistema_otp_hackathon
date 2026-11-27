import { TotpAlreadyEnabledError } from '../../db/totp.repository.js';
import { CryptoService } from '../../core/crypto.service.js';
import { QrService } from '../../ui/services/qr.service.js';
import { RateLimiter } from '../middleware/rate-limit.middleware.js';
import { TotpEngine } from '../../../motor-totp/index.js';
import type { AuthEventOutcome } from '../services/anomaly-heuristic.service.js';
import type { TotpSetupResponse } from '../../types/auth.types.js';
import {
  HttpInputError,
  MAX_CODE_LENGTH,
  MAX_ISSUER_LENGTH,
  MAX_MEDIA_BODY_BYTES,
  MAX_USER_ID_LENGTH,
  authorizeUserAccess,
  classifyNfcFailureOutcome,
  handleRouteError,
  normalizeNonEmptyString,
  parseBiometricProof,
  parseJsonBody,
  parseNfcAssertion,
  sendJson,
  type RouteContext,
  type RouteRequestInfo,
} from './route-context.js';

const TOTP_DOMAIN_PATHS = new Set([
  '/auth/2fa/setup',
  '/auth/2fa/verify-setup',
  '/auth/2fa/verify',
  '/auth/2fa/verify-backup',
  '/auth/2fa/status',
  '/auth/2fa/countdown',
  '/auth/2fa/scan-qr',
  '/auth/2fa/scan-ocr',
]);

/**
 * Manejador de dominio para ciclo TOTP, códigos de respaldo, estado, countdown y escáner QR/OCR.
 */
export async function handleTotpRoutes(
  { req, res, url, pathname, method }: RouteRequestInfo,
  ctx: RouteContext
): Promise<boolean> {
  if (!TOTP_DOMAIN_PATHS.has(pathname)) {
    return false;
  }

  // 1. POST /auth/2fa/setup
  if (pathname === '/auth/2fa/setup' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ userId?: unknown; issuer?: unknown }>(req);
      const userId =
        body.userId !== undefined
          ? normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH)
          : `user_${Date.now()}`;
      const issuer =
        body.issuer !== undefined
          ? normalizeNonEmptyString(body.issuer, 'issuer', MAX_ISSUER_LENGTH)
          : process.env.APP_ISSUER || 'MiAplicacion';

      const clientIp = RateLimiter.extractClientIp(req);
      if (!(await ctx.enforceRateLimit(req, res, 'setup', userId, clientIp, '/auth/2fa/setup'))) {
        return true;
      }

      const existing = await ctx.totpRepo.getUserTotp(userId);
      if (existing?.isEnabled) {
        await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/setup',
          outcome: 'SETUP_CONFLICT',
        });
        sendJson(req, res, 409, {
          success: false,
          error: 'TOTP_ALREADY_ENABLED',
          message:
            'El 2FA ya está activo para este usuario. Revoca o desactiva el 2FA antes de reconfigurar.',
        });
        return true;
      }

      const setup = ctx.engine.setupTotp(userId, issuer);
      let encryptedSecret: string;
      try {
        encryptedSecret = CryptoService.encrypt(setup.secret);
      } finally {
        setup.secret = '';
      }
      const qrCodeDataUrl = await QrService.generateDataUrl(setup.otpauthUrl);
      const { plainCodes, hashedRecords } = CryptoService.generateBackupCodes(8);

      const now = new Date().toISOString();
      try {
        await ctx.totpRepo.saveTotpSetupTransactional(
          {
            userId,
            encryptedSecret,
            isEnabled: false,
            lastUsedStep: null,
            createdAt: now,
            updatedAt: now,
          },
          hashedRecords.map((r) => ({
            id: r.id,
            userId,
            codeHash: r.codeHash,
            usedAt: null,
          }))
        );
      } catch (setupErr) {
        if (setupErr instanceof TotpAlreadyEnabledError) {
          await ctx.recordSecurityEvent({
            userId,
            clientIp,
            endpoint: '/auth/2fa/setup',
            outcome: 'SETUP_CONFLICT',
          });
          sendJson(req, res, 409, {
            success: false,
            error: 'TOTP_ALREADY_ENABLED',
            message:
              'El 2FA ya está activo para este usuario. Revoca o desactiva el 2FA antes de reconfigurar.',
          });
          return true;
        }
        throw setupErr;
      }

      const responseData: TotpSetupResponse = {
        otpauthUrl: setup.otpauthUrl,
        manualEntryKey: setup.manualEntryKey,
        qrCodeDataUrl,
        backupCodes: plainCodes,
      };

      sendJson(req, res, 200, {
        success: true,
        userId,
        data: responseData,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/setup');
    }
    return true;
  }

  // 2. POST /auth/2fa/verify-setup
  if (pathname === '/auth/2fa/verify-setup' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ userId?: unknown; token?: unknown }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const token = normalizeNonEmptyString(body.token, 'token', MAX_CODE_LENGTH);

      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'verify-setup',
          userId,
          clientIp,
          '/auth/2fa/verify-setup'
        ))
      ) {
        return true;
      }

      const record = await ctx.totpRepo.getUserTotp(userId);
      if (!record) {
        await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/verify-setup',
          outcome: 'NOT_CONFIGURED',
        });
        sendJson(req, res, 404, {
          success: false,
          error: 'NOT_CONFIGURED',
          reason: 'NOT_CONFIGURED',
          message: 'Configuración TOTP no encontrada',
        });
        return true;
      }

      let secret: string | null = CryptoService.decrypt(record.encryptedSecret);
      let verification: ReturnType<TotpEngine['verify']>;
      try {
        verification = ctx.engine.verify(token, secret, record.lastUsedStep);
      } finally {
        secret = null;
      }

      if (!verification.valid) {
        const outcome: AuthEventOutcome =
          verification.reason === 'REPLAY_DETECTED' ? 'REPLAY_DETECTED' : 'INVALID_TOKEN';
        await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/verify-setup',
          outcome,
        });
        sendJson(req, res, 400, {
          success: false,
          error: outcome,
          reason: outcome,
          message:
            outcome === 'REPLAY_DETECTED'
              ? 'Código TOTP ya utilizado en esta ventana'
              : 'Código TOTP inválido',
        });
        return true;
      }

      const activated = await ctx.totpRepo.activateTotpWithStep(
        userId,
        verification.verifiedStep
      );
      if (!activated) {
        await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/verify-setup',
          outcome: 'REPLAY_DETECTED',
        });
        sendJson(req, res, 400, {
          success: false,
          error: 'REPLAY_DETECTED',
          reason: 'REPLAY_DETECTED',
          message: 'Código TOTP ya utilizado en esta ventana',
        });
        return true;
      }

      RateLimiter.resetRequestLimits('verify-setup', userId, clientIp);
      await ctx.recordSecurityEvent({
        userId,
        clientIp,
        endpoint: '/auth/2fa/verify-setup',
        outcome: 'SUCCESS',
      });

      sendJson(req, res, 200, {
        success: true,
        message: '2FA activado exitosamente',
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/verify-setup');
    }
    return true;
  }

  // 3. POST /auth/2fa/verify
  if (pathname === '/auth/2fa/verify' && method === 'POST') {
    try {
      const body = await parseJsonBody<{
        userId?: unknown;
        token?: unknown;
        requireBiometrics?: unknown;
        biometricProof?: unknown;
        requireNfcKey?: unknown;
        nfcAssertion?: unknown;
      }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const token = normalizeNonEmptyString(body.token, 'token', MAX_CODE_LENGTH);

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
        body.biometricProof !== undefined ? parseBiometricProof(body.biometricProof) : undefined;
      const requireNfcKey = body.requireNfcKey === true;
      const nfcAssertion =
        body.nfcAssertion !== undefined ? parseNfcAssertion(body.nfcAssertion) : undefined;

      const clientIp = RateLimiter.extractClientIp(req);
      if (!(await ctx.enforceRateLimit(req, res, 'verify', userId, clientIp, '/auth/2fa/verify'))) {
        return true;
      }

      const record = await ctx.totpRepo.getUserTotp(userId);
      if (!record || !record.isEnabled) {
        await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/verify',
          outcome: 'NOT_CONFIGURED',
        });
        sendJson(req, res, 400, {
          success: false,
          error: 'NOT_CONFIGURED',
          valid: false,
          reason: 'NOT_CONFIGURED',
        });
        return true;
      }

      if (requireBiometrics) {
        await ctx.hydrateUserBiometrics(userId);
        if (biometricProof) {
          await ctx.prepareBiometricChallenge(biometricProof.challengeId);
        }
      }
      if (requireNfcKey || nfcAssertion) {
        await ctx.hydrateUserNfcKeys(userId);
        if (nfcAssertion) {
          await ctx.prepareNfcChallenge(nfcAssertion.challengeId);
        }
      }

      let secret: string | null = CryptoService.decrypt(record.encryptedSecret);
      let verification: ReturnType<TotpEngine['verify']>;
      try {
        verification = ctx.engine.verify(token, secret, record.lastUsedStep, {
          userId,
          requireBiometrics,
          biometricProof,
          requireNfcKey,
          nfcAssertion,
        });
      } finally {
        secret = null;
      }

      if (verification.nfcValid && nfcAssertion) {
        const counterNow = new Date().toISOString();
        const counterUpdated = await ctx.totpRepo.advanceNfcKeyCounter(
          userId,
          nfcAssertion.keyId,
          nfcAssertion.counter,
          counterNow
        );
        if (!counterUpdated) {
          verification = {
            valid: false,
            reason: 'NFC_CLONE_DETECTED',
            biometricValid: verification.biometricValid,
            nfcValid: false,
          };
        } else {
          ctx.engine.nfcManager.syncKeyCounter(
            userId,
            nfcAssertion.keyId,
            nfcAssertion.counter,
            counterNow
          );
        }
      }

      if (!verification.valid) {
        const outcome: AuthEventOutcome =
          verification.reason === 'REPLAY_DETECTED'
            ? 'REPLAY_DETECTED'
            : verification.biometricValid === false
              ? 'BIOMETRIC_FAILED'
              : verification.nfcValid === false
                ? classifyNfcFailureOutcome(verification.reason)
                : 'INVALID_TOKEN';
        const risk = await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/verify',
          outcome,
        });
        const reason = verification.reason || 'INVALID_TOKEN';
        sendJson(req, res, 400, {
          success: false,
          error: reason,
          valid: false,
          reason,
          ...(verification.biometricValid !== undefined
            ? { biometricValid: verification.biometricValid }
            : {}),
          ...(verification.nfcValid !== undefined ? { nfcValid: verification.nfcValid } : {}),
          riskScore: risk.riskScore,
          riskLevel: risk.riskLevel,
        });
        return true;
      }

      if (verification.verifiedStep !== undefined) {
        const stepAdvanced = await ctx.totpRepo.advanceLastUsedStep(
          userId,
          verification.verifiedStep
        );
        if (!stepAdvanced) {
          const risk = await ctx.recordSecurityEvent({
            userId,
            clientIp,
            endpoint: '/auth/2fa/verify',
            outcome: 'REPLAY_DETECTED',
          });
          sendJson(req, res, 400, {
            success: false,
            error: 'REPLAY_DETECTED',
            valid: false,
            reason: 'REPLAY_DETECTED',
            ...(verification.biometricValid !== undefined
              ? { biometricValid: verification.biometricValid }
              : {}),
            ...(verification.nfcValid !== undefined ? { nfcValid: verification.nfcValid } : {}),
            riskScore: risk.riskScore,
            riskLevel: risk.riskLevel,
          });
          return true;
        }
      }

      RateLimiter.resetRequestLimits('verify', userId, clientIp);

      const risk = await ctx.recordSecurityEvent({
        userId,
        clientIp,
        endpoint: '/auth/2fa/verify',
        outcome: 'SUCCESS',
      });

      const session = ctx.jwtService.signSessionToken({
        userId,
        method: 'totp',
        biometricValid: verification.biometricValid,
        nfcValid: verification.nfcValid,
      });

      sendJson(req, res, 200, {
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
      handleRouteError(req, res, err, 'POST /auth/2fa/verify');
    }
    return true;
  }

  // 4. POST /auth/2fa/verify-backup
  if (pathname === '/auth/2fa/verify-backup' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ userId?: unknown; code?: unknown }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const code = normalizeNonEmptyString(body.code, 'code', MAX_CODE_LENGTH);

      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(req, res, 'backup', userId, clientIp, '/auth/2fa/verify-backup'))
      ) {
        return true;
      }

      const record = await ctx.totpRepo.getUserTotp(userId);
      if (!record || !record.isEnabled) {
        await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/verify-backup',
          outcome: 'NOT_CONFIGURED',
        });
        sendJson(req, res, 400, {
          success: false,
          error: 'NOT_CONFIGURED',
          valid: false,
          reason: 'NOT_CONFIGURED',
        });
        return true;
      }

      const backupCodes = await ctx.totpRepo.getBackupCodes(userId);
      let matchedRecord: (typeof backupCodes)[number] | undefined;
      for (const entry of backupCodes) {
        if (!entry.usedAt && CryptoService.verifyBackupCode(code, entry.codeHash)) {
          matchedRecord = entry;
        }
      }
      const consumed = matchedRecord
        ? await ctx.totpRepo.consumeBackupCode(userId, matchedRecord.codeHash)
        : false;

      if (!consumed) {
        await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/verify-backup',
          outcome: 'INVALID_CODE',
        });
        sendJson(req, res, 400, {
          success: false,
          error: 'INVALID_CODE',
          valid: false,
          reason: 'INVALID_CODE',
        });
        return true;
      }

      RateLimiter.resetRequestLimits('backup', userId, clientIp);
      await ctx.recordSecurityEvent({
        userId,
        clientIp,
        endpoint: '/auth/2fa/verify-backup',
        outcome: 'SUCCESS',
      });

      const session = ctx.jwtService.signSessionToken({
        userId,
        method: 'backup_code',
      });

      sendJson(req, res, 200, {
        valid: true,
        sessionToken: session.token,
        tokenType: 'Bearer',
        expiresIn: session.expiresIn,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/verify-backup');
    }
    return true;
  }

  // 5. GET /auth/2fa/status?userId=...
  if (pathname === '/auth/2fa/status' && method === 'GET') {
    try {
      const rawUserId = url.searchParams.get('userId');
      const userId = normalizeNonEmptyString(rawUserId, 'userId', MAX_USER_ID_LENGTH);

      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(req, res, 'status', userId, clientIp, '/auth/2fa/status', {
          maxUserAttempts: 15,
          maxIpAttempts: 60,
        }))
      ) {
        return true;
      }

      await authorizeUserAccess(req, ctx, userId);

      const record = await ctx.totpRepo.getUserTotp(userId);
      const backupCodes = await ctx.totpRepo.getBackupCodes(userId);
      const availableBackupCodes = backupCodes.filter((c) => !c.usedAt).length;
      const [bioCredentials, nfcKeys] = await Promise.all([
        ctx.hydrateUserBiometrics(userId),
        ctx.hydrateUserNfcKeys(userId),
      ]);

      sendJson(req, res, 200, {
        userId,
        isEnabled: record ? record.isEnabled : false,
        hasConfig: Boolean(record),
        availableBackupCodes,
        countdown: ctx.engine.getCountdown(),
        biometricCredentialsCount: bioCredentials.length,
        nfcKeysCount: nfcKeys.length,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'GET /auth/2fa/status');
    }
    return true;
  }

  // 6. GET /auth/2fa/countdown
  if (pathname === '/auth/2fa/countdown' && method === 'GET') {
    sendJson(req, res, 200, ctx.engine.getCountdown());
    return true;
  }

  // 9. POST /auth/2fa/scan-qr
  if (pathname === '/auth/2fa/scan-qr' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ imageDataUrl?: unknown }>(req, MAX_MEDIA_BODY_BYTES);
      const imageDataUrl = normalizeNonEmptyString(
        body.imageDataUrl,
        'imageDataUrl',
        MAX_MEDIA_BODY_BYTES
      );
      const result = TotpEngine.scanQrCode(imageDataUrl);
      if (result.found) {
        sendJson(req, res, 200, { success: true, ...result });
      } else {
        sendJson(req, res, 422, {
          success: false,
          error: 'QR_NOT_FOUND',
          ...result,
        });
      }
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/scan-qr');
    }
    return true;
  }

  // 10. POST /auth/2fa/scan-ocr
  if (pathname === '/auth/2fa/scan-ocr' && method === 'POST') {
    try {
      const body = await parseJsonBody<{
        imageDataUrl?: unknown;
        text?: unknown;
      }>(req, MAX_MEDIA_BODY_BYTES);

      if (body.imageDataUrl === undefined && body.text === undefined) {
        throw new HttpInputError(400, 'INVALID_INPUT', 'Se requiere imageDataUrl o text');
      }

      if (body.imageDataUrl !== undefined) {
        const imageDataUrl = normalizeNonEmptyString(
          body.imageDataUrl,
          'imageDataUrl',
          MAX_MEDIA_BODY_BYTES
        );
        const result = await TotpEngine.scanOcrImage(imageDataUrl);
        sendJson(req, res, 200, result);
      } else {
        const text = normalizeNonEmptyString(body.text, 'text', 64 * 1024);
        const result = TotpEngine.extractFromOcrText(text);
        sendJson(req, res, 200, result);
      }
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/scan-ocr');
    }
    return true;
  }

  return false;
}
