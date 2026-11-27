import { randomBytes } from 'node:crypto';
import { NfcKeyManager } from '../../../motor-totp/index.js';
import { RateLimiter } from '../middleware/rate-limit.middleware.js';
import {
  HttpInputError,
  MAX_PEM_LENGTH,
  MAX_USER_ID_LENGTH,
  authorizeUserAccess,
  classifyNfcFailureOutcome,
  handleRouteError,
  normalizeNonEmptyString,
  parseJsonBody,
  parseNfcAssertion,
  parseOptionalTtlMs,
  sendJson,
  type RouteContext,
  type RouteRequestInfo,
} from './route-context.js';

/**
 * Manejador de dominio para llaves físicas NFC, contadores anti-clonación y NDEF.
 */
export async function handleNfcRoutes(
  { req, res, url, pathname, method }: RouteRequestInfo,
  ctx: RouteContext
): Promise<boolean> {
  if (!pathname.startsWith('/auth/2fa/nfc/')) {
    return false;
  }

  // 18. POST /auth/2fa/nfc/register
  if (pathname === '/auth/2fa/nfc/register' && method === 'POST') {
    try {
      const body = await parseJsonBody<{
        userId?: unknown;
        name?: unknown;
        nfcUid?: unknown;
        publicKeyPem?: unknown;
        spkiBase64?: unknown;
        credentialId?: unknown;
        initialCounter?: unknown;
      }>(req);

      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'nfc-register',
          userId,
          clientIp,
          '/auth/2fa/nfc/register',
          { maxUserAttempts: 10, maxIpAttempts: 60 }
        ))
      ) {
        return true;
      }

      await authorizeUserAccess(req, ctx, userId);

      const name = normalizeNonEmptyString(body.name, 'name', 128);
      const nfcUid = normalizeNonEmptyString(body.nfcUid, 'nfcUid', 64);

      let publicKeyPem: string;
      if (body.publicKeyPem !== undefined) {
        publicKeyPem = normalizeNonEmptyString(body.publicKeyPem, 'publicKeyPem', MAX_PEM_LENGTH);
      } else {
        const spkiBase64 = normalizeNonEmptyString(body.spkiBase64, 'spkiBase64', MAX_PEM_LENGTH);
        let stdB64: string;
        try {
          stdB64 = Buffer.from(
            spkiBase64,
            spkiBase64.includes('-') || spkiBase64.includes('_') ? 'base64url' : 'base64'
          ).toString('base64');
        } catch {
          throw new HttpInputError(400, 'INVALID_NFC_KEY', 'Clave pública SPKI NFC inválida');
        }
        const wrapped = stdB64.match(/.{1,64}/g)?.join('\n') ?? stdB64;
        publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${wrapped}\n-----END PUBLIC KEY-----`;
      }

      const credentialId =
        body.credentialId !== undefined
          ? normalizeNonEmptyString(body.credentialId, 'credentialId', 256)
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

      let key: ReturnType<typeof ctx.engine.registerNfcKey>;
      try {
        key = ctx.engine.registerNfcKey({
          userId,
          name,
          nfcUid,
          publicKeyPem,
          credentialId,
          initialCounter,
        });
      } catch {
        throw new HttpInputError(
          400,
          'INVALID_NFC_KEY',
          'Datos de llave física NFC o clave pública inválidos'
        );
      }
      await ctx.totpRepo.saveNfcKey(key);

      sendJson(req, res, 200, { success: true, key });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/nfc/register');
    }
    return true;
  }

  // 19. GET /auth/2fa/nfc/keys?userId=...
  if (pathname === '/auth/2fa/nfc/keys' && method === 'GET') {
    try {
      const userId = normalizeNonEmptyString(
        url.searchParams.get('userId'),
        'userId',
        MAX_USER_ID_LENGTH
      );
      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(req, res, 'nfc-keys', userId, clientIp, '/auth/2fa/nfc/keys', {
          maxUserAttempts: 15,
          maxIpAttempts: 60,
        }))
      ) {
        return true;
      }

      await authorizeUserAccess(req, ctx, userId);

      const keys = (await ctx.hydrateUserNfcKeys(userId)).map((k) => ({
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
      sendJson(req, res, 200, { userId, keys });
    } catch (err) {
      handleRouteError(req, res, err, 'GET /auth/2fa/nfc/keys');
    }
    return true;
  }

  // 20. POST /auth/2fa/nfc/remove
  if (pathname === '/auth/2fa/nfc/remove' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ userId?: unknown; keyId?: unknown }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const keyId = normalizeNonEmptyString(body.keyId, 'keyId', 128);
      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'nfc-remove',
          userId,
          clientIp,
          '/auth/2fa/nfc/remove',
          { maxUserAttempts: 10, maxIpAttempts: 60 }
        ))
      ) {
        return true;
      }

      await authorizeUserAccess(req, ctx, userId);

      const removedDb = await ctx.totpRepo.deleteNfcKey(userId, keyId);
      const removedMem = ctx.engine.nfcManager.removeKey(userId, keyId);
      if (!removedDb && !removedMem) {
        sendJson(req, res, 404, {
          success: false,
          error: 'NFC_KEY_NOT_FOUND',
          reason: 'NFC_KEY_NOT_FOUND',
        });
        return true;
      }
      sendJson(req, res, 200, { success: true, removed: true, keyId });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/nfc/remove');
    }
    return true;
  }

  // 21. POST /auth/2fa/nfc/challenge
  if (pathname === '/auth/2fa/nfc/challenge' && method === 'POST') {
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
          '/auth/2fa/nfc/challenge',
          { maxUserAttempts: 15, maxIpAttempts: 60 }
        ))
      ) {
        return true;
      }

      const ttlMs = parseOptionalTtlMs(body.ttlMs);
      await ctx.hydrateUserNfcKeys(userId);
      const challenge = ctx.engine.createNfcChallenge(userId, ttlMs);
      await ctx.totpRepo.saveNfcChallenge(challenge);
      sendJson(req, res, 200, { success: true, challenge });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/nfc/challenge');
    }
    return true;
  }

  // 22. POST /auth/2fa/nfc/verify
  if (pathname === '/auth/2fa/nfc/verify' && method === 'POST') {
    try {
      const body = await parseJsonBody<{
        userId?: unknown;
        nfcAssertion?: unknown;
      }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const assertion = parseNfcAssertion(body.nfcAssertion);

      const clientIp = RateLimiter.extractClientIp(req);
      if (!(await ctx.enforceRateLimit(req, res, 'nfc', userId, clientIp, '/auth/2fa/nfc/verify'))) {
        return true;
      }

      await ctx.hydrateUserNfcKeys(userId);
      await ctx.prepareNfcChallenge(assertion.challengeId);
      let result = ctx.engine.verifyNfcAssertion(userId, assertion);
      if (result.valid && result.keyId && result.newCounter !== undefined) {
        const counterNow = new Date().toISOString();
        const counterUpdated = await ctx.totpRepo.advanceNfcKeyCounter(
          userId,
          result.keyId,
          result.newCounter,
          counterNow
        );
        if (!counterUpdated) {
          result = { valid: false, reason: 'NFC_CLONE_DETECTED' };
        } else {
          ctx.engine.nfcManager.syncKeyCounter(userId, result.keyId, result.newCounter, counterNow);
        }
      }

      if (!result.valid) {
        const outcome = classifyNfcFailureOutcome(result.reason);
        const risk = await ctx.recordSecurityEvent({
          userId,
          clientIp,
          endpoint: '/auth/2fa/nfc/verify',
          outcome,
        });
        sendJson(req, res, 400, {
          success: false,
          error: result.reason || 'NFC_FAILED',
          ...result,
          riskScore: risk.riskScore,
          riskLevel: risk.riskLevel,
        });
        return true;
      }

      RateLimiter.resetRequestLimits('nfc', userId, clientIp);
      const risk = await ctx.recordSecurityEvent({
        userId,
        clientIp,
        endpoint: '/auth/2fa/nfc/verify',
        outcome: 'SUCCESS',
      });
      sendJson(req, res, 200, {
        ...result,
        riskLevel: risk.riskLevel,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/nfc/verify');
    }
    return true;
  }

  // 23. POST /auth/2fa/nfc/parse-ndef
  if (pathname === '/auth/2fa/nfc/parse-ndef' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ payload?: unknown; ndefPayload?: unknown }>(req);
      const rawPayload = body.payload !== undefined ? body.payload : body.ndefPayload;
      const payload = normalizeNonEmptyString(rawPayload, 'payload', 2048);
      const parsed = NfcKeyManager.parseNdefOtpUri(payload);
      sendJson(req, res, 200, { success: true, parsed });
    } catch (err) {
      if (err instanceof HttpInputError) {
        handleRouteError(req, res, err, 'POST /auth/2fa/nfc/parse-ndef');
      } else {
        sendJson(req, res, 400, {
          success: false,
          error: 'INVALID_NDEF_URI',
          message: err instanceof Error ? err.message : String(err),
        });
      }
    }
    return true;
  }

  // 24. POST /auth/2fa/nfc/relay/send (Emisor NFC instantáneo entre dispositivos)
  if (pathname === '/auth/2fa/nfc/relay/send' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ userId?: unknown; keyName?: unknown }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const keyName =
        typeof body.keyName === 'string' && body.keyName.trim()
          ? body.keyName.trim().slice(0, 64)
          : 'Llave NFC Soberana';
      const now = Date.now();
      const relayId = randomBytes(8).toString('hex');
      const uidBytes = randomBytes(6);
      const uid = Array.from(uidBytes, (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':');

      await ctx.totpRepo.saveNfcChallenge({
        challengeId: 'nfc_relay_active',
        userId,
        nonce: JSON.stringify({ relayId, keyName, uid, ts: now }),
        allowCredentialIds: ['relay'],
        transports: ['nfc'],
        userVerification: 'pending' as 'required',
        createdAt: now,
        expiresAt: now + 25_000,
      });

      sendJson(req, res, 200, { success: true, relayId, uid });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/nfc/relay/send');
    }
    return true;
  }

  // 25. GET /auth/2fa/nfc/relay/poll (Receptor NFC instantáneo)
  if (pathname === '/auth/2fa/nfc/relay/poll' && method === 'GET') {
    try {
      const ch = await ctx.totpRepo.peekNfcChallenge('nfc_relay_active');
      if (!ch || Date.now() > ch.expiresAt || (ch.userVerification as string) !== 'pending') {
        sendJson(req, res, 200, { success: true, matched: false });
        return true;
      }

      const payload = JSON.parse(ch.nonce) as {
        relayId: string;
        keyName: string;
        uid: string;
        ts: number;
      };

      await ctx.totpRepo.saveNfcChallenge({
        ...ch,
        userVerification: 'claimed' as 'required',
      });

      sendJson(req, res, 200, {
        success: true,
        matched: true,
        senderUserId: ch.userId,
        keyName: payload.keyName,
        uid: payload.uid,
        relayId: payload.relayId,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'GET /auth/2fa/nfc/relay/poll');
    }
    return true;
  }

  // 26. GET /auth/2fa/nfc/relay/status (Confirmación al emisor)
  if (pathname === '/auth/2fa/nfc/relay/status' && method === 'GET') {
    try {
      const relayId = url.searchParams.get('relayId') || '';
      const ch = await ctx.totpRepo.peekNfcChallenge('nfc_relay_active');
      if (!ch || Date.now() > ch.expiresAt) {
        sendJson(req, res, 200, { success: true, claimed: false });
        return true;
      }
      const payload = JSON.parse(ch.nonce) as { relayId: string };
      const claimed =
        (ch.userVerification as string) === 'claimed' &&
        (!relayId || payload.relayId === relayId);
      sendJson(req, res, 200, { success: true, claimed });
    } catch (err) {
      handleRouteError(req, res, err, 'GET /auth/2fa/nfc/relay/status');
    }
    return true;
  }

  return false;
}
