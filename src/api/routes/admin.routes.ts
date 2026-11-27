import { RateLimiter } from '../middleware/rate-limit.middleware.js';
import { AnomalyHeuristicService } from '../services/anomaly-heuristic.service.js';
import {
  HttpInputError,
  MAX_USER_ID_LENGTH,
  assertJsonContentTypeIfBodyPresent,
  checkAdminAccess,
  handleRouteError,
  normalizeNonEmptyString,
  parseJsonBody,
  sendJson,
  type RouteContext,
  type RouteRequestInfo,
} from './route-context.js';

/**
 * Manejador de dominio para telemetría heurística, auditoría persistente, limpieza y revocación administrativa.
 */
export async function handleAdminRoutes(
  { req, res, url, pathname, method }: RouteRequestInfo,
  ctx: RouteContext
): Promise<boolean> {
  if (!pathname.startsWith('/auth/2fa/admin/') && !pathname.startsWith('/auth/2fa/security/')) {
    return false;
  }

  // 16. GET /auth/2fa/security/telemetry
  if (pathname === '/auth/2fa/security/telemetry' && method === 'GET') {
    try {
      checkAdminAccess(req);
      sendJson(req, res, 200, ctx.anomalyService.getTelemetrySummary());
    } catch (err) {
      handleRouteError(req, res, err, 'GET /auth/2fa/security/telemetry');
    }
    return true;
  }

  // 17. GET /auth/2fa/security/risk?userId=...
  if (pathname === '/auth/2fa/security/risk' && method === 'GET') {
    try {
      checkAdminAccess(req);
      const rawUserId = url.searchParams.get('userId');
      const userId = normalizeNonEmptyString(rawUserId, 'userId', MAX_USER_ID_LENGTH);
      const clientIp = RateLimiter.extractClientIp(req);
      const assessment = ctx.anomalyService.evaluateActor(userId, clientIp);

      sendJson(req, res, 200, {
        userHash: AnomalyHeuristicService.anonymizeIdentifier(userId),
        ...assessment,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'GET /auth/2fa/security/risk');
    }
    return true;
  }

  // 24. GET /auth/2fa/admin/audit-logs
  if (pathname === '/auth/2fa/admin/audit-logs' && method === 'GET') {
    try {
      checkAdminAccess(req);
      const rawLimit = url.searchParams.get('limit');
      const limit = rawLimit !== null ? Number(rawLimit) : 50;
      if (rawLimit !== null && (!Number.isFinite(limit) || limit < 1 || limit > 200)) {
        throw new HttpInputError(
          400,
          'INVALID_INPUT',
          "El parámetro 'limit' debe estar entre 1 y 200"
        );
      }
      const [summary, logs] = await Promise.all([
        ctx.totpRepo.getAuditSummary(),
        ctx.totpRepo.getAuditLogs(limit),
      ]);
      sendJson(req, res, 200, { success: true, summary, logs });
    } catch (err) {
      handleRouteError(req, res, err, 'GET /auth/2fa/admin/audit-logs');
    }
    return true;
  }

  // 24b. POST /auth/2fa/admin/cleanup
  if (pathname === '/auth/2fa/admin/cleanup' && method === 'POST') {
    try {
      checkAdminAccess(req);
      assertJsonContentTypeIfBodyPresent(req);
      const result = await ctx.maintenanceService.runCleanup();
      sendJson(req, res, 200, { success: true, ...result });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/admin/cleanup');
    }
    return true;
  }

  // 25. GET /auth/2fa/admin/users
  if (pathname === '/auth/2fa/admin/users' && method === 'GET') {
    try {
      checkAdminAccess(req);
      const rawLimit = url.searchParams.get('limit');
      const limit = rawLimit !== null ? Number(rawLimit) : 50;
      if (rawLimit !== null && (!Number.isFinite(limit) || limit < 1 || limit > 200)) {
        throw new HttpInputError(
          400,
          'INVALID_INPUT',
          "El parámetro 'limit' debe estar entre 1 y 200"
        );
      }
      const users = await ctx.totpRepo.listUsersSummary(limit);
      sendJson(req, res, 200, { success: true, total: users.length, users });
    } catch (err) {
      handleRouteError(req, res, err, 'GET /auth/2fa/admin/users');
    }
    return true;
  }

  // 26. POST /auth/2fa/admin/revoke-token
  if (pathname === '/auth/2fa/admin/revoke-token' && method === 'POST') {
    try {
      checkAdminAccess(req);
      const body = await parseJsonBody<{
        token?: unknown;
        jti?: unknown;
        userId?: unknown;
        reason?: unknown;
      }>(req);

      const reason =
        body.reason !== undefined
          ? normalizeNonEmptyString(body.reason, 'reason', 128)
          : 'ADMIN_REVOKED';

      let jti: string;
      let userIdForHash = 'unknown';
      let expiresAt: string | null = null;

      if (body.token !== undefined) {
        const token = normalizeNonEmptyString(body.token, 'token', 4096);
        const verified = ctx.jwtService.verifySessionToken(token);
        if (!verified.valid || !verified.payload) {
          throw new HttpInputError(
            400,
            'INVALID_TOKEN',
            'El JWT proporcionado no es válido para revocar'
          );
        }
        jti = verified.payload.jti;
        userIdForHash = verified.payload.sub;
        expiresAt = new Date(verified.payload.exp * 1000).toISOString();
      } else {
        jti = normalizeNonEmptyString(body.jti, 'jti', 128);
        if (body.userId !== undefined) {
          userIdForHash = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
        }
      }

      const userHash = AnomalyHeuristicService.anonymizeIdentifier(userIdForHash);
      await ctx.totpRepo.revokeToken({ jti, userHash, reason, expiresAt });
      await ctx.recordSecurityEvent({
        userId: userIdForHash,
        clientIp: RateLimiter.extractClientIp(req),
        endpoint: '/auth/2fa/admin/revoke-token',
        outcome: 'TOKEN_REVOKED',
      });

      sendJson(req, res, 200, { success: true, revoked: true, jti, userHash });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/admin/revoke-token');
    }
    return true;
  }

  // 27. POST /auth/2fa/admin/revoke-user
  if (pathname === '/auth/2fa/admin/revoke-user' && method === 'POST') {
    try {
      checkAdminAccess(req);
      const body = await parseJsonBody<{ userId?: unknown; reason?: unknown }>(req);
      const userId = normalizeNonEmptyString(body.userId, 'userId', MAX_USER_ID_LENGTH);
      const reason =
        body.reason !== undefined
          ? normalizeNonEmptyString(body.reason, 'reason', 128)
          : 'ADMIN_USER_REVOKED';

      const disabled = await ctx.totpRepo.disableTotp(userId);
      await ctx.totpRepo.revokeUserSessions(userId, reason);
      await ctx.recordSecurityEvent({
        userId,
        clientIp: RateLimiter.extractClientIp(req),
        endpoint: '/auth/2fa/admin/revoke-user',
        outcome: 'USER_REVOKED',
      });

      sendJson(req, res, 200, {
        success: true,
        userHash: AnomalyHeuristicService.anonymizeIdentifier(userId),
        disabled,
        sessionsRevoked: true,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/admin/revoke-user');
    }
    return true;
  }

  return false;
}
