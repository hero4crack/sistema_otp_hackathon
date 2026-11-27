import { createHash } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { initializeDatabase } from '../src/db/client.js';
import { TwoFactorRoutes } from '../src/api/routes/two-factor.routes.js';

let initPromise: Promise<TwoFactorRoutes> | null = null;

function ensureVercelRuntimeDefaults(): void {
  if (process.env.TRUST_PROXY === undefined) {
    process.env.TRUST_PROXY = 'true';
  }
  if (!process.env.TOTP_ENCRYPTION_KEY?.trim()) {
    const seed =
      process.env.KEY_TURSO || process.env.TURSO_AUTH_TOKEN || 'soberania-vercel-totp-key';
    process.env.TOTP_ENCRYPTION_KEY = createHash('sha256').update(`totp:${seed}`).digest('hex');
  }
  if (!process.env.JWT_PRIVATE_KEY_PEM || !process.env.JWT_PUBLIC_KEY_PEM) {
    process.env.ALLOW_EPHEMERAL_JWT_KEYS = 'true';
  }
  if (!process.env.AUDIT_LOG_HMAC_KEY?.trim()) {
    const seed =
      process.env.TOTP_ENCRYPTION_KEY || process.env.KEY_TURSO || 'soberania-vercel-audit-key';
    process.env.AUDIT_LOG_HMAC_KEY = createHash('sha256').update(`audit:${seed}`).digest('hex');
  }
}

function getRoutes(): Promise<TwoFactorRoutes> {
  if (!initPromise) {
    ensureVercelRuntimeDefaults();
    initPromise = initializeDatabase()
      .then(() => new TwoFactorRoutes())
      .catch((err) => {
        initPromise = null;
        throw err;
      });
  }
  return initPromise;
}

export default async function handler(req: IncomingMessage, res: ServerResponse): Promise<void> {
  try {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');

    const routes = await getRoutes();
    const handled = await routes.handleRequest(req, res);
    if (handled) return;

    res.statusCode = 404;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'NOT_FOUND' }));
  } catch (err) {
    console.error('Error interno en función Vercel TOTP:', err instanceof Error ? err.message : String(err));
    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
    }
    res.end(JSON.stringify({ error: 'INTERNAL_SERVER_ERROR' }));
  }
}
