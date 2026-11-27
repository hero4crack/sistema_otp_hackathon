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

const PORT = Number(process.env.PORT) || 3000;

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
  await initializeDatabase(options.dbClient);
  const totpRepo = options.totpRepo ?? new TotpRepository(options.dbClient);
  const engine =
    options.engine ??
    new TotpEngine({
      issuer: process.env.APP_ISSUER || 'MiAplicacion',
      window: 1,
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

      // 1. Manejo de rutas API /auth/2fa/*
      const handled = await routes.handleRequest(req, res);
      if (handled) return;

      // 2. Servir interfaces Web y recursos estáticos desde src/ui/
      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);

      // Servir assets estáticos (/assets/*)
      if (url.pathname.startsWith('/assets/')) {
        const assetName = url.pathname.replace(/^\/assets\//, '');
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

      // 3. API simulador
      const handledSimulator = await simulatorRoutes.handleRequest(req, res);
      if (handledSimulator) return;

      // 4. 404 Not Found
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
