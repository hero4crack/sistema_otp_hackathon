import { RateLimiter } from '../middleware/rate-limit.middleware.js';
import {
  handleRouteError,
  normalizeNonEmptyString,
  parseJsonBody,
  sendJson,
  type RouteContext,
  type RouteRequestInfo,
} from './route-context.js';

/**
 * Manejador de dominio para clave pública Ed25519 y verificación de tokens JWT de sesión.
 */
export async function handleTokenRoutes(
  { req, res, pathname, method }: RouteRequestInfo,
  ctx: RouteContext
): Promise<boolean> {
  if (pathname !== '/auth/2fa/public-key' && !pathname.startsWith('/auth/2fa/token/')) {
    return false;
  }

  // 14. GET /auth/2fa/public-key
  if (pathname === '/auth/2fa/public-key' && method === 'GET') {
    sendJson(req, res, 200, ctx.jwtService.getPublicKeyInfo());
    return true;
  }

  // 15. POST /auth/2fa/token/verify
  if (pathname === '/auth/2fa/token/verify' && method === 'POST') {
    try {
      const body = await parseJsonBody<{ token?: unknown }>(req);
      const clientIp = RateLimiter.extractClientIp(req);
      if (
        !(await ctx.enforceRateLimit(
          req,
          res,
          'token-verify',
          clientIp,
          clientIp,
          '/auth/2fa/token/verify',
          { maxUserAttempts: 30, maxIpAttempts: 60 }
        ))
      ) {
        return true;
      }

      const authHeader = req.headers.authorization;
      let candidateToken: unknown = body.token;

      if (
        candidateToken === undefined &&
        typeof authHeader === 'string' &&
        authHeader.startsWith('Bearer ')
      ) {
        candidateToken = authHeader.slice(7);
      }

      const token = normalizeNonEmptyString(candidateToken, 'token', 4096);
      const verifyResult = ctx.jwtService.verifySessionToken(token);

      if (verifyResult.valid && verifyResult.payload) {
        const isRevoked = await ctx.totpRepo.isSessionRevoked(
          verifyResult.payload.jti,
          verifyResult.payload.sub,
          verifyResult.payload.iat
        );
        if (isRevoked) {
          sendJson(req, res, 401, {
            success: false,
            error: 'TOKEN_REVOKED',
            valid: false,
            reason: 'TOKEN_REVOKED',
          });
          return true;
        }
      }

      if (!verifyResult.valid) {
        sendJson(req, res, 401, {
          success: false,
          error: verifyResult.reason || 'INVALID_TOKEN',
          ...verifyResult,
        });
        return true;
      }

      sendJson(req, res, 200, {
        success: true,
        ...verifyResult,
      });
    } catch (err) {
      handleRouteError(req, res, err, 'POST /auth/2fa/token/verify');
    }
    return true;
  }

  return false;
}
