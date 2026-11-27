import type { IncomingMessage } from 'node:http';
import { RateLimiter } from '../middleware/rate-limit.middleware.js';
import {
  ALLOWED_BIOMETRIC_TYPES,
  HttpInputError,
  MAX_PEM_LENGTH,
  MAX_USER_ID_LENGTH,
  authorizeUserAccess,
  handleRouteError,
  normalizeNonEmptyString,
  parseBiometricProof,
  parseJsonBody,
  parseOptionalTtlMs,
  sendJson,
  type RouteContext,
  type RouteRequestInfo,
} from './route-context.js';

function resolveRequestRpId(req: IncomingMessage, fallbackRpId: string): string {
  const envRpId = process.env.WEBAUTHN_RP_ID?.trim();
  if (envRpId) return envRpId;
  if (fallbackRpId && fallbackRpId !== 'localhost') return fallbackRpId;

  const forwardedHost = req.headers['x-forwarded-host'];
  const rawHost =
    (Array.isArray(forwardedHost) ? forwardedHost[0] : forwardedHost) || req.headers.host;
  if (typeof rawHost === 'string' && rawHost.trim()) {
    const firstHost = rawHost.split(',')[0].trim();
    const hostname = firstHost.replace(/:\d+$/, '').toLowerCase();
    if (hostname && /^[a-z0-9.-]+$/.test(hostname)) {
      return hostname === '127.0.0.1' ? 'localhost' : hostname;
    }
  }
  return fallbackRpId || 'localhost';
}

/**
 * Manejador de dominio para biometría de plataforma y aserciones WebAuthn.
 */
export async function handleBiometricRoutes(
  { req, res, pathname, method }: RouteRequestInfo,
  ctx: RouteContext
): Promise<boolean> {
  if (
    !pathname.startsWith('/auth/2fa/biometric/') &&
    !pathname.startsWith('/auth/2fa/biometrics/')
  ) {
    return false;
  }

  // 7. POST /auth/2fa/biometric/challenge
  if (pathname === '/auth/2fa/biometric/challenge' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ userId?: unknown; ttlMs?: unknown }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'challenge',
          userId,
          clientIp,
          '/auth/2fa/biometric/challenge',
          { maxUserAttempts: 15, maxIpAttempts: 60 }
        ))
      ) {
        return true;
      }

      const ttlMs = parseOptionalTtlMs(body.ttlMs);
      const challenge = ctx.engine.createBiometricChallenge(userId, ttlMs);
      challenge.rpId = resolveRequestRpId(req, challenge.rpId);
      await ctx.totpRepo.saveBiometricChallenge(challenge);

      sendJson(req, res, 200, {
        success: true,
        challenge,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/biometric/challenge');
    }
    return true;
  }

  // 8. POST /auth/2fa/biometric/verify
  if (pathname === '/auth/2fa/biometric/verify' && method === 'POST') {
    try {
      const body = await parseJsonBody<{
        userId?: unknown;
        biometricProof?: unknown;
      }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const proof = parseBiometricProof(body.biometricProof);

      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'bio',
          userId,
          clientIp,
          '/auth/2fa/biometric/verify'
        ))
      ) {
        return true;
      }

      await ctx.hydrateUserBiometrics(userId);
      await ctx.prepareBiometricChallenge(proof.challengeId);
      const result = ctx.engine.verifyBiometricProof(proof, userId);
      if (!result.valid) {
        await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/biometric/verify',
          outcome: 'BIOMETRIC_FAILED',
        });
        sendJson(req, res, 400, {
          success: false,
          error: result.reason || 'BIOMETRIC_FAILED',
          ...result,
        });
        return true;
      }

      RateLimiter.resetRequestLimits('bio', userId, clientIp);
      await ctx.recordSecurityEvent({
        userId,
        clientIp,
        endpoint: '/auth/2fa/biometric/verify',
        outcome: 'SUCCESS',
      });
      sendJson(req, res, 200, {
        success: true,
        ...result,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/biometric/verify');
    }
    return true;
  }

  // 11. POST /auth/2fa/biometrics/register
  if (pathname === '/auth/2fa/biometrics/register' && method === 'POST') {
    try {
      const body = await parseJsonBody<{
        userId?: unknown;
        credentialId?: unknown;
        spkiBase64?: unknown;
        publicKeyPem?: unknown;
        type?: unknown;
      }>(req);

      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'bio-register',
          userId,
          clientIp,
          '/auth/2fa/biometrics/register',
          { maxUserAttempts: 10, maxIpAttempts: 60 }
        ))
      ) {
        return true;
      }

      await authorizeUserAccess(req, ctx, userId);

      const credentialId = normalizeNonEmptyString(body.credentialId, 'credentialId', 256);
      const credType =
        body.type !== undefined ? normalizeNonEmptyString(body.type, 'type', 32) : 'platform';

      if (!ALLOWED_BIOMETRIC_TYPES.has(credType)) {
        throw new HttpInputError(
          400,
          'INVALID_INPUT',
          "El campo 'type' debe ser fingerprint, face, webauthn o platform"
        );
      }

      if (body.publicKeyPem !== undefined) {
        const publicKeyPem = normalizeNonEmptyString(
          body.publicKeyPem,
          'publicKeyPem',
          MAX_PEM_LENGTH
        );
        let record: ReturnType<typeof ctx.engine.registerBiometricCredential>;
        try {
          record = ctx.engine.registerBiometricCredential({
            userId,
            credentialId,
            publicKeyPem,
            type: credType as 'fingerprint' | 'face' | 'webauthn' | 'platform',
          });
        } catch {
          throw new HttpInputError(
            400,
            'INVALID_BIOMETRIC_KEY',
            'Clave pública biométrica PEM inválida'
          );
        }
        await ctx.totpRepo.saveBiometricCredential(record);
        sendJson(req, res, 200, { success: true, credentialId: record.credentialId });
      } else {
        const spkiBase64 = normalizeNonEmptyString(body.spkiBase64, 'spkiBase64', MAX_PEM_LENGTH);
        let record: ReturnType<typeof ctx.engine.biometricGuard.registerSpkiCredential>;
        try {
          record = ctx.engine.biometricGuard.registerSpkiCredential({
            userId,
            credentialId,
            spkiBase64,
            type: credType as 'fingerprint' | 'face' | 'webauthn' | 'platform',
          });
        } catch {
          throw new HttpInputError(
            400,
            'INVALID_BIOMETRIC_KEY',
            'Clave pública biométrica SPKI inválida'
          );
        }
        await ctx.totpRepo.saveBiometricCredential(record);
        sendJson(req, res, 200, { success: true, credentialId: record.credentialId });
      }
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/biometrics/register');
    }
    return true;
  }

  // 12. POST /auth/2fa/biometrics/challenge
  if (pathname === '/auth/2fa/biometrics/challenge' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ userId?: unknown; ttlMs?: unknown }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'challenge',
          userId,
          clientIp,
          '/auth/2fa/biometrics/challenge',
          { maxUserAttempts: 15, maxIpAttempts: 60 }
        ))
      ) {
        return true;
      }

      const ttlMs = parseOptionalTtlMs(body.ttlMs);
      const challenge = ctx.engine.createBiometricChallenge(userId, ttlMs);
      challenge.rpId = resolveRequestRpId(req, challenge.rpId);
      await ctx.totpRepo.saveBiometricChallenge(challenge);
      sendJson(req, res, 200, { success: true, challenge });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/biometrics/challenge');
    }
    return true;
  }

  // 13. POST /auth/2fa/biometrics/verify
  if (pathname === '/auth/2fa/biometrics/verify' && method === 'POST') {
    try {
      const body = await parseJsonBody<{
        challengeId?: unknown;
        userId?: unknown;
        credentialId?: unknown;
        authenticatorDataB64?: unknown;
        clientDataJsonB64?: unknown;
        signatureB64?: unknown;
      }>(req);

      const challengeId = normalizeNonEmptyString(body.challengeId, 'challengeId', 128);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const credentialId = normalizeNonEmptyString(body.credentialId, 'credentialId', 256);
      const authenticatorDataB64 = normalizeNonEmptyString(
        body.authenticatorDataB64,
        'authenticatorDataB64',
        4096
      );
      const clientDataJsonB64 = normalizeNonEmptyString(
        body.clientDataJsonB64,
        'clientDataJsonB64',
        4096
      );
      const signatureB64 = normalizeNonEmptyString(body.signatureB64, 'signatureB64', 2048);

      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'bio-webauthn',
          userId,
          clientIp,
          '/auth/2fa/biometrics/verify',
          { maxUserAttempts: 5, maxIpAttempts: 30 }
        ))
      ) {
        return true;
      }

      await ctx.hydrateUserBiometrics(userId);
      await ctx.prepareBiometricChallenge(challengeId);
      const result = ctx.engine.biometricGuard.verifyWebAuthnAssertion({
        challengeId,
        userId,
        credentialId,
        authenticatorDataB64,
        clientDataJsonB64,
        signatureB64,
      });
      if (!result.valid) {
        await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/biometrics/verify',
          outcome: 'BIOMETRIC_FAILED',
        });
        sendJson(req, res, 401, {
          success: false,
          error: result.reason || 'INVALID_BIOMETRIC_PROOF',
          ...result,
        });
        return true;
      }
      if (result.signCount !== undefined) {
        await ctx.totpRepo.updateBiometricSignCount?.(userId, credentialId, result.signCount);
      }
      RateLimiter.resetRequestLimits('bio-webauthn', userId, clientIp);
      await ctx.recordSecurityEvent({
        userId,
        clientIp,
        endpoint: '/auth/2fa/biometrics/verify',
        outcome: 'SUCCESS',
      });
      sendJson(req, res, 200, {
        success: true,
        ...result,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/biometrics/verify');
    }
    return true;
  }

  return false;
}
