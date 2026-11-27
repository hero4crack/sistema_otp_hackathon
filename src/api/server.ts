import { createServer, type Server } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import type { Client } from '@libsql/client';
import 'dotenv/config';
import { CryptoService } from '../core/crypto.service.js';
import { initializeDatabase } from '../db/client.js';
import { TotpRepository } from '../db/totp.repository.js';
import { TotpEngine } from '../../motor-totp/index.js';
import { TwoFactorRoutes } from './routes/two-factor.routes.js';
import { SimulatorRoutes } from './routes/simulator.routes.js';
import { JwtService } from './services/jwt.service.js';
import { AnomalyHeuristicService } from './services/anomaly-heuristic.service.js';
import type { ApiMaintenanceService } from './services/maintenance.service.js';

const PORT = Number(process.env.PORT) || 3000;
const serverMaintenanceMap = new WeakMap<Server, ApiMaintenanceService>();

export const HTTP_SERVER_TIMEOUTS = {
  requestTimeoutMs: 30_000,
  headersTimeoutMs: 10_000,
  keepAliveTimeoutMs: 5_000,
} as const;

export const HTML_CONTENT_SECURITY_POLICY =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

export function registerGracefulShutdown(
  server: Server,
  options?: {
    onShutdownStart?: () => void;
    onExit?: (code: number) => void;
    forceTimeoutMs?: number;
  }
): () => void {
  let shuttingDown = false;
  const onExit = options?.onExit ?? ((code: number) => process.exit(code));
  const forceTimeoutMs = options?.forceTimeoutMs ?? 5_000;

  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    serverMaintenanceMap.get(server)?.stop();
    options?.onShutdownStart?.();

    const forceTimer = setTimeout(() => {
      onExit(1);
    }, forceTimeoutMs);
    forceTimer.unref?.();

    server.close(() => {
      clearTimeout(forceTimer);
      onExit(0);
    });
    server.closeIdleConnections?.();
  };

  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);

  const detach = () => {
    process.off('SIGTERM', shutdown);
    process.off('SIGINT', shutdown);
  };
  server.once('close', detach);

  return detach;
}

export interface CreateTotpServerOptions {
  dbClient?: Client;
  totpRepo?: TotpRepository;
  engine?: TotpEngine;
  jwtService?: JwtService;
  anomalyService?: AnomalyHeuristicService;
  adminApiKey?: string;
}

export interface TotpServerContext {
  server: Server;
  routes: TwoFactorRoutes;
  totpRepo: TotpRepository;
  engine: TotpEngine;
  jwtService: JwtService;
  anomalyService: AnomalyHeuristicService;
  dbClient?: Client;
}

export async function createTotpServer(
  options: CreateTotpServerOptions = {}
): Promise<Server> {
  const ctx = await createTotpServerWithContext(options);
  return ctx.server;
}

export async function createTotpServerWithContext(
  options: CreateTotpServerOptions = {}
): Promise<TotpServerContext> {
  CryptoService.validateMasterKey();
  AnomalyHeuristicService.validateAuditHmacKey();
  await initializeDatabase(options.dbClient);
  const totpRepo = options.totpRepo ?? new TotpRepository(options.dbClient);
  const engine =
    options.engine ??
    new TotpEngine({
      issuer: process.env.APP_ISSUER || 'MiAplicacion',
      window: 1,
      rpId: process.env.WEBAUTHN_RP_ID?.trim() || 'localhost',
    });
  const jwtService = options.jwtService ?? new JwtService();
  const anomalyService = options.anomalyService ?? new AnomalyHeuristicService();
  const routes = new TwoFactorRoutes(
    totpRepo,
    engine,
    jwtService,
    anomalyService,
    undefined,
    options.adminApiKey
  );
  const simulatorRoutes = new SimulatorRoutes();
  const maintenance = routes.getMaintenanceService();
  try {
    await maintenance.purgeExpiredRevokedTokens();
  } catch (err) {
    console.warn(
      'Purga inicial de revoked_tokens diferida:',
      err instanceof Error ? err.message : String(err)
    );
  }
  maintenance.start();

  const server = createServer(async (req, res) => {
    try {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('Referrer-Policy', 'no-referrer');

      // 1. Manejo de rutas API /auth/2fa/* y /health
      const handled = await routes.handleRequest(req, res);
      if (handled) return;

      // 2. Servir interfaces Web y recursos estáticos desde src/ui/
      let url: URL;
      try {
        url = new URL(req.url || '/', 'http://localhost');
      } catch {
        res.statusCode = 400;
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(
          JSON.stringify({
            success: false,
            error: 'INVALID_INPUT',
            message: 'URL de petición inválida',
          })
        );
        return;
      }

      const rawPathname = url.pathname;
      const pathname = rawPathname.length > 1 ? rawPathname.replace(/\/+$/, '') : rawPathname;

      // Servir assets estáticos (/assets/*)
      if (pathname.startsWith('/assets/')) {
        const assetName = pathname.replace(/^\/assets\//, '');
        // Evitar directory traversal
        const safeAssetName = assetName.replace(/(\.\.[\/\\])+/g, '');
        const assetPath = join(process.cwd(), 'src', 'ui', 'assets', safeAssetName);
        if (existsSync(assetPath)) {
          const ext = safeAssetName.split('.').pop()?.toLowerCase();
          const mimeTypes: Record<string, string> = {
            png: 'image/png',
            jpg: 'image/jpeg',
            jpeg: 'image/jpeg',
            svg: 'image/svg+xml',
            webp: 'image/webp',
            ico: 'image/x-icon',
          };
          const contentType = mimeTypes[ext || ''] || 'application/octet-stream';
          const fileBuffer = readFileSync(assetPath);
          res.setHeader('Content-Type', contentType);
          res.setHeader('Cache-Control', 'public, max-age=3600');
          res.statusCode = 200;
          res.end(fileBuffer);
          return;
        }
      }
      const staticPageMap: Record<string, string> = {
        '/': 'index.html',
        '/index.html': 'index.html',
        '/api-key': 'api-key.html',
        '/api-key.html': 'api-key.html',
        '/simulador': 'simulador.html',
        '/simulador.html': 'simulador.html',
      };
      const targetFile = staticPageMap[pathname];
      if (targetFile) {
        const uiPath = join(process.cwd(), 'src', 'ui', targetFile);
        if (existsSync(uiPath)) {
          const method = req.method || 'GET';
          if (method !== 'GET' && method !== 'HEAD') {
            res.statusCode = 405;
            res.setHeader('Allow', 'GET, HEAD, OPTIONS');
            res.setHeader('Cache-Control', 'no-store');
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
            res.end(
              JSON.stringify({
                success: false,
                error: 'METHOD_NOT_ALLOWED',
                message: `Método ${method} no permitido para ${pathname}`,
              })
            );
            return;
          }

          const html = readFileSync(uiPath, 'utf-8');
          res.setHeader('Content-Type', 'text/html; charset=utf-8');
          res.setHeader('Content-Security-Policy', HTML_CONTENT_SECURITY_POLICY);
          res.setHeader('Cache-Control', 'no-store');
          res.statusCode = 200;
          res.end(method === 'HEAD' ? undefined : html);
          return;
        }
      }

      // 3. API simulador
      const handledSimulator = await simulatorRoutes.handleRequest(req, res);
      if (handledSimulator) return;

      // 4. 404 Not Found
      res.statusCode = 404;
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          success: false,
          error: 'NOT_FOUND',
          message: 'Recurso o endpoint no encontrado',
        })
      );
    } catch (err) {
      console.error('Error interno en servidor TOTP:', err instanceof Error ? err.message : String(err));
      res.statusCode = 500;
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          success: false,
          error: 'INTERNAL_SERVER_ERROR',
          message: 'Error interno del servidor',
        })
      );
    }
  });

  server.requestTimeout = HTTP_SERVER_TIMEOUTS.requestTimeoutMs;
  server.headersTimeout = HTTP_SERVER_TIMEOUTS.headersTimeoutMs;
  server.keepAliveTimeout = HTTP_SERVER_TIMEOUTS.keepAliveTimeoutMs;
  serverMaintenanceMap.set(server, maintenance);

  server.on('close', () => {
    maintenance.stop();
  });

  const context: TotpServerContext = {
    server,
    routes,
    totpRepo,
    engine,
    jwtService,
    anomalyService,
    dbClient: options.dbClient,
  };
  return context;
}

// Iniciar automáticamente si se ejecuta como script principal
const isMainScript =
  process.argv[1]?.endsWith('server.ts') || process.argv[1]?.endsWith('server.js');

if (isMainScript) {
  // Start server using the wrapper that returns a Server instance
  createTotpServer().then((server) => {
    registerGracefulShutdown(server);
    server.listen(PORT, () => {
      console.log('Server object:', server);

      console.log('🛡️ Servidor TOTP (2FA) RFC 6238 Inicializado');
      console.log(`🌐 Acceso Web: http://localhost:${PORT}`);
      console.log(`🔑 Consola API Key: http://localhost:${PORT}/api-key`);
      console.log(`📡 Endpoints REST: /auth/2fa/setup, /verify, /countdown, etc.`);
      console.log('Server object:', server);

    });
  }).catch((err) => {
    console.error('Error al iniciar el servidor:', err);
  });

}
