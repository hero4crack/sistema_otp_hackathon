import type { IncomingMessage, ServerResponse } from 'node:http';
import { initializeDatabase } from '../src/db/client.js';
import { TwoFactorRoutes } from '../src/api/routes/two-factor.routes.js';

let initPromise: Promise<TwoFactorRoutes> | null = null;

function getRoutes(): Promise<TwoFactorRoutes> {
  if (!initPromise) {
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
