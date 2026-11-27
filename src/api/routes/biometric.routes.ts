import { RateLimiter } from '../middleware/rate-limit.middleware.js';
import {
  ALLOWED_BIOMETRIC_TYPES,
  HttpInputError,
  MAX_PEM_LENGTH,
  MAX_USER_ID_LENGTH,
  handleRouteError,
  normalizeNonEmptyString,
  parseBiometricProof,
  parseJsonBody,
  parseOptionalTtlMs,
  sendJson,
  type RouteContext,
  type RouteRequestInfo,
} from './route-context.js';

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
      const ttlMs = parseOptionalTtlMs(body.ttlMs);
      const challenge = ctx.engine.createBiometricChallenge(userId, ttlMs);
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
        const record = ctx.engine.registerBiometricCredential({
          userId,
          credentialId,
          publicKeyPem,
          type: credType as 'fingerprint' | 'face' | 'webauthn' | 'platform',
        });
        await ctx.totpRepo.saveBiometricCredential(record);
        sendJson(req, res, 200, { success: true, credentialId: record.credentialId });
      } else {
        const spkiBase64 = normalizeNonEmptyString(body.spkiBase64, 'spkiBase64', MAX_PEM_LENGTH);
        const record = ctx.engine.biometricGuard.registerSpkiCredential({
          userId,
          credentialId,
          spkiBase64,
          type: credType as 'fingerprint' | 'face' | 'webauthn' | 'platform',
        });
        await ctx.totpRepo.saveBiometricCredential(record);
        sendJson(req, res, 200, { success: true, credentialId: record.credentialId });
      }
    } catch (err) {
      if (err instanceof HttpInputError) {
        handleRouteError(req, res, err, 'POST /auth/2fa/biometrics/register');
      } else {
        sendJson(req, res, 400, {
          success: false,
          error: 'INVALID_BIOMETRIC_KEY',
          message: err instanceof Error ? err.message : String(err),
        });
      }
    }
    return true;
  }

  // 12. POST /auth/2fa/biometrics/challenge
  if (pathname === '/auth/2fa/biometrics/challenge' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ userId?: unknown; ttlMs?: unknown }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const ttlMs = parseOptionalTtlMs(body.ttlMs);
      const challenge = ctx.engine.createBiometricChallenge(userId, ttlMs);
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
        sendJson(req, res, 401, {
          success: false,
          error: result.reason || 'INVALID_BIOMETRIC_PROOF',
          ...result,
        });
        return true;
      }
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
