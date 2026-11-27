import type { IncomingMessage, ServerResponse } from 'node:http';
import { CryptoService } from '../../core/crypto.service.js';
import { QrService } from '../../ui/services/qr.service.js';
import { RateLimiter } from '../middleware/rate-limit.middleware.js';
import {
  HttpInputError,
  MAX_CODE_LENGTH,
  MAX_ISSUER_LENGTH,
  MAX_USER_ID_LENGTH,
  authorizeUserAccess,
  handleRouteError,
  normalizeNonEmptyString,
  parseJsonBody,
  sendJson,
  type RouteContext,
  type RouteRequestInfo,
} from './route-context.js';

const AUTH_PATHS = new Set([
  '/auth/register',
  '/auth/register/init',
  '/auth/register/confirm',
  '/auth/login',
  '/auth/webauthn/login',
  '/auth/face/register',
  '/auth/face/login',
  '/auth/session',
  '/auth/logout',
]);

const FACE_DESCRIPTOR_LENGTH = 576;
const FACE_MATCH_THRESHOLD = 0.72;

function parseFaceDescriptor(raw: unknown): number[] {
  if (!Array.isArray(raw) || raw.length !== FACE_DESCRIPTOR_LENGTH) {
    throw new HttpInputError(
      400,
      'INVALID_FACE_DESCRIPTOR',
      'Captura facial inválida. Ubica tu rostro dentro del óvalo e intenta de nuevo.'
    );
  }
  const vec: number[] = [];
  let normSq = 0;
  for (const val of raw) {
    if (typeof val !== 'number' || !Number.isFinite(val)) {
      throw new HttpInputError(400, 'INVALID_FACE_DESCRIPTOR', 'Descriptor facial inválido.');
    }
    vec.push(val);
    normSq += val * val;
  }
  if (normSq < 1e-3) {
    throw new HttpInputError(
      400,
      'INVALID_FACE_DESCRIPTOR',
      'Imagen demasiado oscura o uniforme. Mejora la iluminación e intenta de nuevo.'
    );
  }
  return vec;
}

function cosineSimilarity(a: number[], b: number[]): number {
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom > 0 ? dot / denom : 0;
}

const SESSION_COOKIE_NAME = 'sid';
const SESSION_TTL_SECONDS = 3600;
const PENDING_REGISTRATION_TTL_MS = 10 * 60 * 1000;

function normalizeCedula(raw: unknown): string {
  const value = normalizeNonEmptyString(raw, 'cedula', MAX_USER_ID_LENGTH).toUpperCase();
  const cleaned = value.replace(/\s+/g, '');
  const match = cleaned.match(/^([VJEG])-?(\d{5,12})$/);
  if (!match) {
    throw new HttpInputError(
      400,
      'INVALID_CEDULA',
      'El documento debe tener el formato V-12345678, J-12345678, E-12345678 o G-12345678'
    );
  }
  return `${match[1]}-${match[2]}`;
}

function parseCookies(req: IncomingMessage): Record<string, string> {
  const raw = req.headers.cookie;
  if (!raw || typeof raw !== 'string') return {};
  const cookies: Record<string, string> = {};
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) cookies[key] = decodeURIComponent(val);
  }
  return cookies;
}

function isHttpsRequest(req: IncomingMessage): boolean {
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim().toLowerCase() === 'https') {
    return true;
  }
  return Boolean((req.socket as { encrypted?: boolean }).encrypted);
}

function setSessionCookie(
  req: IncomingMessage,
  res: ServerResponse,
  sessionId: string,
  maxAgeSeconds = SESSION_TTL_SECONDS
): void {
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionId)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (isHttpsRequest(req)) {
    parts.push('Secure');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: IncomingMessage, res: ServerResponse): void {
  setSessionCookie(req, res, '', 0);
}

/**
 * Manejador de dominio para registro/inicio de sesión soberano con Cédula, Contraseña,
 * TOTP, WebAuthn (huella/Face ID) y cookie de sesión HttpOnly.
 */
export async function handleAuthRoutes(
  { req, res, pathname, method }: RouteRequestInfo,
  ctx: RouteContext
): Promise<boolean> {
  if (!AUTH_PATHS.has(pathname)) {
    return false;
  }

  // 0. POST /auth/register (Registro simple: solo Cédula + Contraseña, sin TOTP)
  if (pathname === '/auth/register' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ cedula?: unknown; password?: unknown }>(req);
      const cedula = normalizeCedula(body.cedula);
      const password = normalizeNonEmptyString(body.password, 'password', 128);
      if (password.length < 6) {
        throw new HttpInputError(
          400,
          'WEAK_PASSWORD',
          'La contraseña debe tener al menos 6 caracteres'
        );
      }

      const clientIp = RateLimiter.extractClientIp(req);
      if (!(await ctx.enforceRateLimit(req, res, 'setup', cedula, clientIp, '/auth/register'))) {
        return true;
      }

      const existingUser = await ctx.totpRepo.getUserByCedula(cedula);
      if (existingUser) {
        sendJson(req, res, 409, {
          success: false,
          error: 'USER_ALREADY_EXISTS',
          message: 'Ya existe una cuenta registrada con esta cédula.',
        });
        return true;
      }

      const passwordHash = CryptoService.hashPassword(password);
      await ctx.totpRepo.finalizeUserRegistration(cedula, passwordHash);

      const session = await ctx.totpRepo.createSession(cedula, SESSION_TTL_SECONDS);
      setSessionCookie(req, res, session.sessionId);
      RateLimiter.resetRequestLimits('setup', cedula, clientIp);

      await ctx.recordSecurityEvent({
        userId: cedula,
        clientIp,
        endpoint: '/auth/register',
        outcome: 'SUCCESS',
      });

      sendJson(req, res, 200, {
        success: true,
        cedula,
        expiresAt: session.expiresAt,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/register');
    }
    return true;
  }

  // 1. POST /auth/register/init
  if (pathname === '/auth/register/init' && method === 'POST') {
    try {
      const body = await parseJsonBody<{
        cedula?: unknown;
        password?: unknown;
        issuer?: unknown;
      }>(req);

      const cedula = normalizeCedula(body.cedula);
      const password = normalizeNonEmptyString(body.password, 'password', 128);
      if (password.length < 6) {
        throw new HttpInputError(
          400,
          'WEAK_PASSWORD',
          'La contraseña debe tener al menos 6 caracteres'
        );
      }

      const issuer =
        body.issuer !== undefined
          ? normalizeNonEmptyString(body.issuer, 'issuer', MAX_ISSUER_LENGTH)
          : process.env.APP_ISSUER || 'MiAplicacion';

      const clientIp = RateLimiter.extractClientIp(req);
      if (!(await ctx.enforceRateLimit(req, res, 'setup', cedula, clientIp, '/auth/register/init'))) {
        return true;
      }

      const existingUser = await ctx.totpRepo.getUserByCedula(cedula);
      if (existingUser) {
        sendJson(req, res, 409, {
          success: false,
          error: 'USER_ALREADY_EXISTS',
          message: 'Ya existe una cuenta registrada con esta cédula.',
        });
        return true;
      }

      const passwordHash = CryptoService.hashPassword(password);
      await ctx.totpRepo.savePendingRegistration(
        cedula,
        passwordHash,
        Date.now() + PENDING_REGISTRATION_TTL_MS
      );

      const setup = ctx.engine.setupTotp(cedula, issuer);
      let encryptedSecret: string;
      try {
        encryptedSecret = CryptoService.encrypt(setup.secret);
      } finally {
        setup.secret = '';
      }
      const qrCodeDataUrl = await QrService.generateDataUrl(setup.otpauthUrl);
      const { plainCodes, hashedRecords } = CryptoService.generateBackupCodes(8);

      const now = new Date().toISOString();
      await ctx.totpRepo.saveTotpSetupTransactional(
        {
          userId: cedula,
          encryptedSecret,
          isEnabled: false,
          lastUsedStep: null,
          createdAt: now,
          updatedAt: now,
        },
        hashedRecords.map((r) => ({
          id: r.id,
          userId: cedula,
          codeHash: r.codeHash,
          usedAt: null,
        }))
      );

      sendJson(req, res, 200, {
        success: true,
        cedula,
        data: {
          otpauthUrl: setup.otpauthUrl,
          manualEntryKey: setup.manualEntryKey,
          qrCodeDataUrl,
          backupCodes: plainCodes,
        },
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/register/init');
    }
    return true;
  }

  // 2. POST /auth/register/confirm
  if (pathname === '/auth/register/confirm' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ cedula?: unknown; token?: unknown }>(req);
      const cedula = normalizeCedula(body.cedula);
      const token = normalizeNonEmptyString(body.token, 'token', MAX_CODE_LENGTH);

      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'verify-setup',
          cedula,
          clientIp,
          '/auth/register/confirm'
        ))
      ) {
        return true;
      }

      const pending = await ctx.totpRepo.getPendingRegistration(cedula);
      const totpRecord = await ctx.totpRepo.getUserTotp(cedula);
      if (!pending || !totpRecord || Date.now() > pending.expiresAt) {
        sendJson(req, res, 400, {
          success: false,
          error: 'REGISTRATION_NOT_FOUND',
          message: 'No hay un registro pendiente válido o el tiempo expiró.',
        });
        return true;
      }

      let secret = CryptoService.decrypt(totpRecord.encryptedSecret);
      let verifyResult;
      try {
        verifyResult = ctx.engine.verify(token, secret, null);
      } finally {
        secret = '';
      }

      if (!verifyResult.valid || verifyResult.verifiedStep === undefined) {
        await ctx.recordSecurityEvent({
          userId: cedula,
          clientIp,
          endpoint: '/auth/register/confirm',
          outcome: verifyResult.reason === 'REPLAY_DETECTED' ? 'REPLAY_DETECTED' : 'INVALID_TOKEN',
        });
        sendJson(req, res, 401, {
          success: false,
          error: verifyResult.reason || 'INVALID_TOTP',
          message: 'El código TOTP ingresado no es válido.',
        });
        return true;
      }

      const activated = await ctx.totpRepo.activateTotpWithStep(
        cedula,
        verifyResult.verifiedStep
      );
      if (!activated) {
        sendJson(req, res, 401, {
          success: false,
          error: 'REPLAY_DETECTED',
          message: 'El código TOTP ya fue utilizado.',
        });
        return true;
      }
      await ctx.totpRepo.finalizeUserRegistration(cedula, pending.passwordHash);

      const session = await ctx.totpRepo.createSession(cedula, SESSION_TTL_SECONDS);
      setSessionCookie(req, res, session.sessionId);
      RateLimiter.resetRequestLimits('verify-setup', cedula, clientIp);

      await ctx.recordSecurityEvent({
        userId: cedula,
        clientIp,
        endpoint: '/auth/register/confirm',
        outcome: 'SUCCESS',
      });

      sendJson(req, res, 200, {
        success: true,
        cedula,
        expiresAt: session.expiresAt,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/register/confirm');
    }
    return true;
  }

  // 3. POST /auth/login
  if (pathname === '/auth/login' && method === 'POST') {
    try {
      const body = await parseJsonBody<{
        cedula?: unknown;
        password?: unknown;
        token?: unknown;
        backupCode?: unknown;
      }>(req);

      const cedula = normalizeCedula(body.cedula);
      const password = normalizeNonEmptyString(body.password, 'password', 128);
      const token =
        body.token !== undefined && String(body.token).trim() !== ''
          ? normalizeNonEmptyString(body.token, 'token', MAX_CODE_LENGTH)
          : undefined;
      const backupCode =
        body.backupCode !== undefined && String(body.backupCode).trim() !== ''
          ? normalizeNonEmptyString(body.backupCode, 'backupCode', MAX_CODE_LENGTH)
          : undefined;

      const clientIp = RateLimiter.extractClientIp(req);
      if (!(await ctx.enforceRateLimit(req, res, 'verify', cedula, clientIp, '/auth/login'))) {
        return true;
      }

      const user = await ctx.totpRepo.getUserByCedula(cedula);
      if (!user) {
        sendJson(req, res, 404, {
          success: false,
          error: 'USER_NOT_FOUND',
          message: 'Esta cédula no está registrada. Completa tu primer registro.',
        });
        return true;
      }

      if (!CryptoService.verifyPassword(password, user.passwordHash)) {
        await ctx.recordSecurityEvent({
          userId: cedula,
          clientIp,
          endpoint: '/auth/login',
          outcome: 'INVALID_TOKEN',
        });
        sendJson(req, res, 401, {
          success: false,
          error: 'INVALID_CREDENTIALS',
          message: 'Cédula o contraseña incorrecta.',
        });
        return true;
      }

      if (token) {
        const totpRecord = await ctx.totpRepo.getUserTotp(cedula);
        if (!totpRecord || !totpRecord.isEnabled) {
          sendJson(req, res, 403, {
            success: false,
            error: 'TOTP_NOT_ENABLED',
          });
          return true;
        }

        let secret = CryptoService.decrypt(totpRecord.encryptedSecret);
        let verifyResult;
        try {
          verifyResult = ctx.engine.verify(token, secret, totpRecord.lastUsedStep);
        } finally {
          secret = '';
        }

        if (!verifyResult.valid || verifyResult.verifiedStep === undefined) {
          await ctx.recordSecurityEvent({
            userId: cedula,
            clientIp,
            endpoint: '/auth/login',
            outcome: verifyResult.reason === 'REPLAY_DETECTED' ? 'REPLAY_DETECTED' : 'INVALID_TOKEN',
          });
          sendJson(req, res, 401, {
            success: false,
            error: verifyResult.reason || 'INVALID_TOTP',
            message: 'Código TOTP inválido o ya utilizado.',
          });
          return true;
        }

        const stepClaimed = await ctx.totpRepo.advanceLastUsedStep(
          cedula,
          verifyResult.verifiedStep
        );
        if (!stepClaimed) {
          sendJson(req, res, 401, {
            success: false,
            error: 'REPLAY_DETECTED',
            message: 'Este código TOTP ya fue utilizado.',
          });
          return true;
        }
      } else if (backupCode) {
        const codes = await ctx.totpRepo.getBackupCodes(cedula);
        const matched = codes.find(
          (c) => !c.usedAt && CryptoService.verifyBackupCode(backupCode, c.codeHash)
        );
        if (!matched || !(await ctx.totpRepo.consumeBackupCode(cedula, matched.codeHash))) {
          await ctx.recordSecurityEvent({
            userId: cedula,
            clientIp,
            endpoint: '/auth/login',
            outcome: 'INVALID_CODE',
          });
          sendJson(req, res, 401, {
            success: false,
            error: 'INVALID_BACKUP_CODE',
            message: 'Código de respaldo inválido o ya utilizado.',
          });
          return true;
        }
      }

      const session = await ctx.totpRepo.createSession(cedula, SESSION_TTL_SECONDS);
      setSessionCookie(req, res, session.sessionId);
      RateLimiter.resetRequestLimits('verify', cedula, clientIp);

      await ctx.recordSecurityEvent({
        userId: cedula,
        clientIp,
        endpoint: '/auth/login',
        outcome: 'SUCCESS',
      });

      sendJson(req, res, 200, {
        success: true,
        cedula,
        expiresAt: session.expiresAt,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/login');
    }
    return true;
  }

  // 4. POST /auth/webauthn/login
  if (pathname === '/auth/webauthn/login' && method === 'POST') {
    try {
      const body = await parseJsonBody<{
        cedula?: unknown;
        challengeId?: unknown;
        credentialId?: unknown;
        authenticatorDataB64?: unknown;
        clientDataJsonB64?: unknown;
        signatureB64?: unknown;
      }>(req);

      const cedula = normalizeCedula(body.cedula);
      const challengeId = normalizeNonEmptyString(body.challengeId, 'challengeId', 128);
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
        !(await ctx.enforceRateLimit(req, res, 'bio', cedula, clientIp, '/auth/webauthn/login'))
      ) {
        return true;
      }

      const user = await ctx.totpRepo.getUserByCedula(cedula);
      if (!user) {
        sendJson(req, res, 404, {
          success: false,
          error: 'USER_NOT_FOUND',
          message: 'No existe un usuario registrado con esa cédula.',
        });
        return true;
      }

      await ctx.hydrateUserBiometrics(cedula);
      await ctx.prepareBiometricChallenge(challengeId);

      const result = ctx.engine.biometricGuard.verifyWebAuthnAssertion({
        challengeId,
        userId: cedula,
        credentialId,
        authenticatorDataB64,
        clientDataJsonB64,
        signatureB64,
      });

      if (!result.valid) {
        await ctx.recordSecurityEvent({
          userId: cedula,
          clientIp,
          endpoint: '/auth/webauthn/login',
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
        await ctx.totpRepo.updateBiometricSignCount(cedula, credentialId, result.signCount);
      }

      const session = await ctx.totpRepo.createSession(cedula, SESSION_TTL_SECONDS);
      setSessionCookie(req, res, session.sessionId);
      RateLimiter.resetRequestLimits('bio', cedula, clientIp);

      await ctx.recordSecurityEvent({
        userId: cedula,
        clientIp,
        endpoint: '/auth/webauthn/login',
        outcome: 'SUCCESS',
      });

      sendJson(req, res, 200, {
        success: true,
        cedula,
        credentialId,
        signCount: result.signCount,
        expiresAt: session.expiresAt,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/webauthn/login');
    }
    return true;
  }

  // 4b. POST /auth/face/register (Registro facial con cámara)
  if (pathname === '/auth/face/register' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ cedula?: unknown; descriptor?: unknown }>(req);
      const cedula = normalizeCedula(body.cedula);
      await authorizeUserAccess(req, ctx, cedula);
      const descriptor = parseFaceDescriptor(body.descriptor);

      const user = await ctx.totpRepo.getUserByCedula(cedula);
      if (!user) {
        sendJson(req, res, 404, {
          success: false,
          error: 'USER_NOT_FOUND',
          message: 'No existe un usuario registrado con esa cédula.',
        });
        return true;
      }

      await ctx.totpRepo.saveBiometricCredential({
        userId: cedula,
        credentialId: 'face_camera_v1',
        publicKeyPem: JSON.stringify(descriptor),
        type: 'face',
        signCount: 0,
        createdAt: new Date().toISOString(),
      });

      sendJson(req, res, 200, {
        success: true,
        cedula,
        credentialId: 'face_camera_v1',
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/face/register');
    }
    return true;
  }

  // 4c. POST /auth/face/login (Inicio de sesión facial con cámara)
  if (pathname === '/auth/face/login' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ cedula?: unknown; descriptor?: unknown }>(req);
      const cedula = normalizeCedula(body.cedula);
      const descriptor = parseFaceDescriptor(body.descriptor);

      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'face-camera',
          cedula,
          clientIp,
          '/auth/face/login',
          { maxUserAttempts: 25, maxIpAttempts: 80 }
        ))
      ) {
        return true;
      }

      const user = await ctx.totpRepo.getUserByCedula(cedula);
      if (!user) {
        sendJson(req, res, 404, {
          success: false,
          error: 'USER_NOT_FOUND',
          message: 'No existe un usuario registrado con esa cédula.',
        });
        return true;
      }

      const creds = await ctx.totpRepo.getBiometricCredentials(cedula);
      const faceCred = creds.find((c) => c.credentialId === 'face_camera_v1');
      if (!faceCred) {
        sendJson(req, res, 404, {
          success: false,
          error: 'FACE_NOT_REGISTERED',
          message: 'No tienes Face ID registrado. Inicia sesión con contraseña y registra tu Face ID.',
        });
        return true;
      }

      let storedVec: number[];
      try {
        storedVec = parseFaceDescriptor(JSON.parse(faceCred.publicKeyPem));
      } catch {
        sendJson(req, res, 500, {
          success: false,
          error: 'CORRUPT_FACE_TEMPLATE',
          message: 'Plantilla facial inválida. Registra tu Face ID nuevamente.',
        });
        return true;
      }

      const similarity = cosineSimilarity(storedVec, descriptor);
      if (similarity < FACE_MATCH_THRESHOLD) {
        await ctx.recordSecurityEvent({
          userId: cedula,
          clientIp,
          endpoint: '/auth/face/login',
          outcome: 'BIOMETRIC_FAILED',
        });
        sendJson(req, res, 401, {
          success: false,
          error: 'FACE_MISMATCH',
          message: 'El rostro no coincide con el Face ID registrado. Centra tu rostro con buena luz.',
          similarity: Number(similarity.toFixed(3)),
        });
        return true;
      }

      const session = await ctx.totpRepo.createSession(cedula, SESSION_TTL_SECONDS);
      setSessionCookie(req, res, session.sessionId);
      RateLimiter.resetRequestLimits('face-camera', cedula, clientIp);

      await ctx.recordSecurityEvent({
        userId: cedula,
        clientIp,
        endpoint: '/auth/face/login',
        outcome: 'SUCCESS',
      });

      sendJson(req, res, 200, {
        success: true,
        cedula,
        similarity: Number(similarity.toFixed(3)),
        expiresAt: session.expiresAt,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/face/login');
    }
    return true;
  }

  // 5. GET /auth/session
  if (pathname === '/auth/session' && method === 'GET') {
    try {
      const cookies = parseCookies(req);
      const sessionId = cookies[SESSION_COOKIE_NAME];
      if (!sessionId) {
        const hasUsers = (await ctx.totpRepo.countUsers()) > 0;
        sendJson(req, res, 401, { authenticated: false, hasUsers });
        return true;
      }
      const session = await ctx.totpRepo.getSession(sessionId);
      if (!session) {
        clearSessionCookie(req, res);
        const hasUsers = (await ctx.totpRepo.countUsers()) > 0;
        sendJson(req, res, 401, { authenticated: false, hasUsers });
        return true;
      }
      sendJson(req, res, 200, {
        authenticated: true,
        cedula: session.cedula,
        expiresAt: session.expiresAt,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'GET /auth/session');
    }
    return true;
  }

  // 6. POST /auth/logout
  if (pathname === '/auth/logout' && method === 'POST') {
    try {
      const cookies = parseCookies(req);
      const sessionId = cookies[SESSION_COOKIE_NAME];
      if (sessionId) {
        await ctx.totpRepo.deleteSession(sessionId);
      }
      clearSessionCookie(req, res);
      sendJson(req, res, 200, { success: true });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/logout');
    }
    return true;
  }

  return false;
}
