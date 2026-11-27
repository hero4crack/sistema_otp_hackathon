import { createServer } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import 'dotenv/config';
import { initializeDatabase } from '../db/client.js';
import { TwoFactorRoutes } from './routes/two-factor.routes.js';

const PORT = Number(process.env.PORT) || 3000;

export async function createTotpServer() {
  await initializeDatabase();
  const routes = new TwoFactorRoutes();

  const server = createServer(async (req, res) => {
    try {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('Referrer-Policy', 'no-referrer');

      // 1. Manejo de rutas API /auth/2fa/*
      const handled = await routes.handleRequest(req, res);
      if (handled) return;

      // 2. Servir interfaces Web desde src/ui/
      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const staticPageMap: Record<string, string> = {
        '/': 'index.html',
        '/index.html': 'index.html',
        '/api-key': 'api-key.html',
        '/api-key.html': 'api-key.html',
      };
      const targetFile = staticPageMap[url.pathname];
      if (targetFile) {
        const uiPath = join(process.cwd(), 'src', 'ui', targetFile);
        if (existsSync(uiPath)) {
          const html = readFileSync(uiPath, 'utf-8');
          res.setHeader('Content-Type', 'text/html; charset=utf-8');
          res.statusCode = 200;
          res.end(html);
          return;
        }
      }

      // 3. 404 Not Found
      res.statusCode = 404;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'NOT_FOUND' }));
    } catch (err) {
      console.error('Error interno en servidor TOTP:', err instanceof Error ? err.message : String(err));
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'INTERNAL_SERVER_ERROR' }));
    }
  });

  return server;
}

// Iniciar automáticamente si se ejecuta como script principal
const isMainScript =
  process.argv[1]?.endsWith('server.ts') || process.argv[1]?.endsWith('server.js');

if (isMainScript) {
  createTotpServer().then((server) => {
    server.listen(PORT, () => {
      console.log('====================================================');
      console.log('🛡️ Servidor TOTP (2FA) RFC 6238 Inicializado');
      console.log(`🌐 Acceso Web: http://localhost:${PORT}`);
      console.log(`🔑 Consola API Key: http://localhost:${PORT}/api-key`);
      console.log(`📡 Endpoints REST: /auth/2fa/setup, /verify, /countdown, etc.`);
      console.log('====================================================');
    });
  });
}
