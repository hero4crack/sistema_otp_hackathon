import { timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { TotpRepository } from '../../db/totp.repository.js';
import type {
  BiometricCredentialRecord,
  BiometricProof,
  NfcAssertion,
  NfcPhysicalKey,
  TotpEngine,
} from '../../../motor-totp/index.js';
import type { JwtService } from '../services/jwt.service.js';
import type {
  AnomalyHeuristicService,
  AuthEventOutcome,
  RiskAssessment,
} from '../services/anomaly-heuristic.service.js';
import type { ApiMaintenanceService } from '../services/maintenance.service.js';

export const MAX_BODY_BYTES =
  Number(process.env.MAX_BODY_BYTES) > 0 ? Number(process.env.MAX_BODY_BYTES) : 128 * 1024;
export const MAX_MEDIA_BODY_BYTES = 2 * 1024 * 1024;
export const MAX_USER_ID_LENGTH = 128;
export const MAX_ISSUER_LENGTH = 64;
export const MAX_CODE_LENGTH = 64;
export const MAX_PEM_LENGTH = 8192;
export const ALLOWED_BIOMETRIC_TYPES = new Set(['fingerprint', 'face', 'webauthn', 'platform']);

export class HttpInputError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'HttpInputError';
  }
}

export interface RateLimitOptions {
  maxUserAttempts?: number;
  maxIpAttempts?: number;
  windowMs?: number;
}

export interface RouteContext {
  totpRepo: TotpRepository;
  engine: TotpEngine;
  jwtService: JwtService;
  anomalyService: AnomalyHeuristicService;
  maintenanceService: ApiMaintenanceService;
  recordSecurityEvent(params: {
    userId: string;
    clientIp: string;
    endpoint: string;
    outcome: AuthEventOutcome;
  }): Promise<RiskAssessment>;
  enforceRateLimit(
    req: IncomingMessage,
    res: ServerResponse,
    scope: string,
    userId: string,
    clientIp: string,
    endpoint: string,
    limits?: RateLimitOptions
  ): Promise<boolean>;
  hydrateUserBiometrics(userId: string): Promise<BiometricCredentialRecord[]>;
  hydrateUserNfcKeys(userId: string): Promise<NfcPhysicalKey[]>;
  prepareBiometricChallenge(challengeId?: string): Promise<void>;
  prepareNfcChallenge(challengeId?: string): Promise<void>;
}

export interface RouteRequestInfo {
  req: IncomingMessage;
  res: ServerResponse;
  url: URL;
  pathname: string;
  method: string;
}

export type DomainRouteHandler = (info: RouteRequestInfo, ctx: RouteContext) => Promise<boolean>;

export function assertJsonContentTypeHeader(req: IncomingMessage): void {
  const rawContentType = req.headers['content-type'];
  const contentType = typeof rawContentType === 'string' ? rawContentType.trim().toLowerCase() : '';
  const isJson =
    contentType === 'application/json' ||
    contentType.startsWith('application/json;') ||
    contentType.startsWith('application/json ');

  if (!isJson) {
    req.resume();
    throw new HttpInputError(
      415,
      'UNSUPPORTED_MEDIA_TYPE',
      'Content-Type debe ser application/json'
    );
  }
}

export function parseContentLength(req: IncomingMessage): number | undefined {
  const raw = req.headers['content-length'];
  if (raw === undefined) return undefined;
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed || !/^\d+$/.test(trimmed)) {
    req.resume();
    throw new HttpInputError(400, 'INVALID_INPUT', 'Cabecera Content-Length inválida');
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    req.resume();
    throw new HttpInputError(400, 'INVALID_INPUT', 'Cabecera Content-Length inválida');
  }
  return parsed;
}

export function assertJsonContentTypeIfBodyPresent(req: IncomingMessage): void {
  const transferEncodingHeader = req.headers['transfer-encoding'];
  const contentLength = parseContentLength(req);
  const hasBody =
    (typeof transferEncodingHeader === 'string' && transferEncodingHeader.trim().length > 0) ||
    (contentLength !== undefined && contentLength > 0);

  if (hasBody) {
    assertJsonContentTypeHeader(req);
  }
}

export function parseJsonBody<T>(
  req: IncomingMessage,
  maxBytes: number = MAX_BODY_BYTES
): Promise<T> {
  return new Promise((resolve, reject) => {
    let contentLength: number | undefined;
    try {
      contentLength = parseContentLength(req);
      assertJsonContentTypeIfBodyPresent(req);
    } catch (err) {
      reject(err);
      return;
    }

    if (contentLength !== undefined && contentLength > maxBytes) {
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
        assertJsonContentTypeHeader(req);
        const parsed = JSON.parse(raw);
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new HttpInputError(400, 'INVALID_JSON', 'Se esperaba un objeto JSON válido'));
          return;
        }
        resolve(parsed as T);
      } catch (err) {
        if (err instanceof HttpInputError) {
          reject(err);
          return;
        }
        reject(new HttpInputError(400, 'INVALID_JSON', 'JSON malformado en el cuerpo de la petición'));
      }
    });

    req.on('error', (err) => {
      if (!aborted) reject(err);
    });
  });
}

export function normalizeNonEmptyString(
  value: unknown,
  fieldName: string,
  maxLength: number
): string {
  if (typeof value !== 'string') {
    throw new HttpInputError(
      400,
      'INVALID_INPUT',
      `El campo '${fieldName}' debe ser una cadena de texto`
    );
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

export function parseOptionalTtlMs(raw: unknown): number | undefined {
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

export function parseBiometricProof(raw: unknown): BiometricProof {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new HttpInputError(
      400,
      'INVALID_INPUT',
      "El campo 'biometricProof' debe ser un objeto válido"
    );
  }
  const obj = raw as Record<string, unknown>;
  const challengeId = normalizeNonEmptyString(obj.challengeId, 'biometricProof.challengeId', 128);
  const userId = normalizeNonEmptyString(obj.userId, 'biometricProof.userId', MAX_USER_ID_LENGTH);
  const credentialId = normalizeNonEmptyString(obj.credentialId, 'biometricProof.credentialId', 256);
  const signature = normalizeNonEmptyString(obj.signature, 'biometricProof.signature', 2048);
  const bioType = normalizeNonEmptyString(obj.type, 'biometricProof.type', 32);

  if (!ALLOWED_BIOMETRIC_TYPES.has(bioType)) {
    throw new HttpInputError(
      400,
      'INVALID_INPUT',
      "El campo 'biometricProof.type' debe ser fingerprint, face, webauthn o platform"
    );
  }

  const publicKeyPem =
    obj.publicKeyPem !== undefined
      ? normalizeNonEmptyString(obj.publicKeyPem, 'biometricProof.publicKeyPem', MAX_PEM_LENGTH)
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

export function parseNfcAssertion(raw: unknown): NfcAssertion {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new HttpInputError(
      400,
      'INVALID_INPUT',
      "El campo 'nfcAssertion' debe ser un objeto válido"
    );
  }
  const obj = raw as Record<string, unknown>;
  const challengeId = normalizeNonEmptyString(obj.challengeId, 'nfcAssertion.challengeId', 128);
  const keyId = normalizeNonEmptyString(obj.keyId, 'nfcAssertion.keyId', 128);
  const signature = normalizeNonEmptyString(obj.signature, 'nfcAssertion.signature', 2048);

  if (typeof obj.counter !== 'number' || !Number.isInteger(obj.counter) || obj.counter < 0) {
    throw new HttpInputError(
      400,
      'INVALID_INPUT',
      "El campo 'nfcAssertion.counter' debe ser un entero no negativo"
    );
  }

  const nfcUid =
    obj.nfcUid !== undefined
      ? normalizeNonEmptyString(obj.nfcUid, 'nfcAssertion.nfcUid', 64)
      : undefined;

  return {
    challengeId,
    keyId,
    nfcUid,
    signature,
    counter: obj.counter,
  };
}

export function classifyNfcFailureOutcome(reason?: string): AuthEventOutcome {
  return reason === 'NFC_CLONE_DETECTED' ? 'NFC_CLONE_DETECTED' : 'NFC_FAILED';
}

export function getAllowedCorsOrigins(): string[] {
  const configured = process.env.CORS_ALLOWED_ORIGINS;
  if (configured === undefined) {
    const port = Number(process.env.PORT) || 3000;
    return [`http://localhost:${port}`];
  }

  return configured
    .split(',')
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0 && origin !== '*');
}

export function resolveCorsOrigin(req: IncomingMessage): string | null {
  const rawOrigin = req.headers.origin;
  if (typeof rawOrigin !== 'string') return null;
  const origin = rawOrigin.trim();
  if (!origin) return null;

  const allowedOrigins = getAllowedCorsOrigins();
  return allowedOrigins.includes(origin) ? origin : null;
}

export function setSecurityHeaders(req: IncomingMessage, res: ServerResponse): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Vary', 'Origin');

  const allowedOrigin = resolveCorsOrigin(req);
  if (allowedOrigin) {
    res.setHeader('Access-Control-Allow-Origin', allowedOrigin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-admin-key');
  } else {
    res.removeHeader('Access-Control-Allow-Origin');
    res.removeHeader('Access-Control-Allow-Methods');
    res.removeHeader('Access-Control-Allow-Headers');
  }
}

export function sendJson(
  req: IncomingMessage,
  res: ServerResponse,
  statusCode: number,
  data: unknown
): void {
  setSecurityHeaders(req, res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.statusCode = statusCode;
  res.end(JSON.stringify(data, null, 2));
}

export function handleRouteError(
  req: IncomingMessage,
  res: ServerResponse,
  err: unknown,
  context: string
): void {
  if (err instanceof HttpInputError) {
    sendJson(req, res, err.statusCode, {
      success: false,
      error: err.code,
      message: err.message,
    });
    return;
  }

  console.error(`Error interno en ${context}:`, err instanceof Error ? err.message : String(err));
  sendJson(req, res, 500, {
    success: false,
    error: 'INTERNAL_SERVER_ERROR',
    message: 'Error interno del servidor',
  });
}

function safeCompareSecret(provided: string, expected: string): boolean {
  const providedBuf = Buffer.from(provided, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  return providedBuf.length === expectedBuf.length && timingSafeEqual(providedBuf, expectedBuf);
}

export function checkAdminAccess(req: IncomingMessage): void {
  const configuredKey = process.env.ADMIN_API_KEY?.trim();
  if (!configuredKey) {
    if (process.env.ALLOW_INSECURE_ADMIN === 'true' && process.env.NODE_ENV !== 'production') {
      return;
    }
    throw new HttpInputError(
      403,
      'ADMIN_UNAUTHORIZED',
      'Acceso administrativo deshabilitado: ADMIN_API_KEY no configurada'
    );
  }

  const provided = req.headers['x-admin-key'];
  if (typeof provided !== 'string' || !safeCompareSecret(provided, configuredKey)) {
    throw new HttpInputError(
      403,
      'ADMIN_UNAUTHORIZED',
      'Clave administrativa inválida o ausente (x-admin-key)'
    );
  }
}

/**
 * Exige autorización de propietario (`Authorization: Bearer <jwt>` con `sub === targetUserId`),
 * credencial interna de servicio (`x-service-key` / `INTERNAL_SERVICE_KEY`) o clave admin (`x-admin-key`).
 * En entorno de pruebas sin `REQUIRE_USER_AUTH=true` ni `INTERNAL_SERVICE_KEY` permite llamadas sin
 * cabeceras de autorización para preservar compatibilidad con flujos locales heredados, pero valida
 * estrictamente cualquier credencial que sí sea enviada.
 */
export async function authorizeUserAccess(
  req: IncomingMessage,
  ctx: RouteContext,
  targetUserId: string
): Promise<void> {
  const rawServiceKey = req.headers['x-service-key'];
  if (rawServiceKey !== undefined) {
    const configuredServiceKey = process.env.INTERNAL_SERVICE_KEY?.trim();
    if (
      typeof rawServiceKey !== 'string' ||
      !configuredServiceKey ||
      !safeCompareSecret(rawServiceKey, configuredServiceKey)
    ) {
      throw new HttpInputError(
        403,
        'UNAUTHORIZED_SERVICE',
        'Clave interna de servicio inválida o no configurada (x-service-key)'
      );
    }
    return;
  }

  if (req.headers['x-admin-key'] !== undefined) {
    checkAdminAccess(req);
    return;
  }

  const rawAuth = req.headers.authorization;
  if (rawAuth !== undefined) {
    const match = typeof rawAuth === 'string' ? rawAuth.trim().match(/^Bearer\s+(.+)$/i) : null;
    const token = match?.[1]?.trim();
    if (!token) {
      throw new HttpInputError(401, 'UNAUTHORIZED', 'Cabecera Authorization Bearer inválida');
    }

    const verified = ctx.jwtService.verifySessionToken(token);
    if (!verified.valid || !verified.payload) {
      throw new HttpInputError(
        401,
        verified.reason || 'INVALID_TOKEN',
        'Token de sesión inválido o expirado'
      );
    }

    const revoked = await ctx.totpRepo.isSessionRevoked(
      verified.payload.jti,
      verified.payload.sub,
      verified.payload.iat
    );
    if (revoked) {
      throw new HttpInputError(401, 'TOKEN_REVOKED', 'El token de sesión ha sido revocado');
    }

    if (verified.payload.sub !== targetUserId) {
      throw new HttpInputError(
        403,
        'USER_MISMATCH',
        'El token de sesión no pertenece al userId solicitado'
      );
    }
    return;
  }

  const rawCookie = req.headers.cookie;
  if (typeof rawCookie === 'string' && rawCookie.includes('sid=')) {
    const sidPart = rawCookie
      .split(';')
      .map((p) => p.trim())
      .find((p) => p.startsWith('sid='));
    const sessionId = sidPart ? decodeURIComponent(sidPart.slice(4)) : '';
    if (sessionId) {
      const session = await ctx.totpRepo.getSession(sessionId);
      if (!session) {
        throw new HttpInputError(401, 'UNAUTHORIZED', 'Sesión inválida o expirada');
      }
      if (session.cedula !== targetUserId) {
        throw new HttpInputError(
          403,
          'USER_MISMATCH',
          'La sesión no pertenece al usuario solicitado'
        );
      }
      return;
    }
  }

  const isTestEnv = process.env.NODE_ENV === 'test' || process.env.VITEST === 'true';
  const requireUserAuth = process.env.REQUIRE_USER_AUTH === 'true';
  const hasServiceKeyConfigured = Boolean(process.env.INTERNAL_SERVICE_KEY?.trim());
  const allowInsecureDev =
    process.env.ALLOW_INSECURE_USER_ROUTES === 'true' && process.env.NODE_ENV !== 'production';

  if (requireUserAuth || hasServiceKeyConfigured || (!isTestEnv && !allowInsecureDev)) {
    throw new HttpInputError(
      401,
      'UNAUTHORIZED',
      'Se requiere Authorization Bearer válido o clave interna de servicio para operar sobre este usuario'
    );
  }
}
