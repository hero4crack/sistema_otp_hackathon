import type { IncomingMessage, ServerResponse } from 'node:http';
import { TotpRepository } from '../../db/totp.repository.js';
import { RateLimiter } from '../middleware/rate-limit.middleware.js';
import {
  TotpEngine,
  type BiometricCredentialRecord,
  type NfcPhysicalKey,
} from '../../../motor-totp/index.js';
import { JwtService } from '../services/jwt.service.js';
import {
  AnomalyHeuristicService,
  type AuthEventOutcome,
} from '../services/anomaly-heuristic.service.js';
import { SystemValidator } from '../../validator/system-validator.js';
import { ApiMaintenanceService } from '../services/maintenance.service.js';
import {
  HttpInputError,
  handleRouteError,
  sendJson,
  setSecurityHeaders,
  type DomainRouteHandler,
  type RateLimitOptions,
  type RouteContext,
  type RouteRequestInfo,
} from './route-context.js';
import { handleTotpRoutes } from './totp.routes.js';
import { handleBiometricRoutes } from './biometric.routes.js';
import { handleNfcRoutes } from './nfc.routes.js';
import { handleTokenRoutes } from './token.routes.js';
import { handleAdminRoutes } from './admin.routes.js';
import { handleAuthRoutes } from './auth.routes.js';

const DOMAIN_HANDLERS: readonly DomainRouteHandler[] = [
  handleAuthRoutes,
  handleTotpRoutes,
  handleBiometricRoutes,
  handleNfcRoutes,
  handleTokenRoutes,
  handleAdminRoutes,
];

const ALLOWED_METHODS_BY_PATH: ReadonlyMap<string, readonly string[]> = new Map([
  ['/health', ['GET', 'OPTIONS']],
  ['/auth/2fa/setup', ['POST', 'OPTIONS']],
  ['/auth/2fa/verify-setup', ['POST', 'OPTIONS']],
  ['/auth/2fa/verify', ['POST', 'OPTIONS']],
  ['/auth/2fa/verify-backup', ['POST', 'OPTIONS']],
  ['/auth/2fa/status', ['GET', 'OPTIONS']],
  ['/auth/2fa/countdown', ['GET', 'OPTIONS']],
  ['/auth/2fa/scan-qr', ['POST', 'OPTIONS']],
  ['/auth/2fa/scan-ocr', ['POST', 'OPTIONS']],
  ['/auth/2fa/biometric/challenge', ['POST', 'OPTIONS']],
  ['/auth/2fa/biometric/verify', ['POST', 'OPTIONS']],
  ['/auth/2fa/biometrics/register', ['POST', 'OPTIONS']],
  ['/auth/2fa/biometrics/challenge', ['POST', 'OPTIONS']],
  ['/auth/2fa/biometrics/verify', ['POST', 'OPTIONS']],
  ['/auth/2fa/public-key', ['GET', 'OPTIONS']],
  ['/auth/2fa/token/verify', ['POST', 'OPTIONS']],
  ['/auth/2fa/nfc/register', ['POST', 'OPTIONS']],
  ['/auth/2fa/nfc/keys', ['GET', 'OPTIONS']],
  ['/auth/2fa/nfc/remove', ['POST', 'OPTIONS']],
  ['/auth/2fa/nfc/challenge', ['POST', 'OPTIONS']],
  ['/auth/2fa/nfc/verify', ['POST', 'OPTIONS']],
  ['/auth/2fa/nfc/parse-ndef', ['POST', 'OPTIONS']],
  ['/auth/2fa/nfc/relay/send', ['POST', 'OPTIONS']],
  ['/auth/2fa/nfc/relay/poll', ['GET', 'OPTIONS']],
  ['/auth/2fa/nfc/relay/status', ['GET', 'OPTIONS']],
  ['/auth/2fa/security/telemetry', ['GET', 'OPTIONS']],
  ['/auth/2fa/security/risk', ['GET', 'OPTIONS']],
  ['/auth/2fa/admin/audit-logs', ['GET', 'OPTIONS']],
  ['/auth/2fa/admin/cleanup', ['POST', 'OPTIONS']],
  ['/auth/2fa/admin/users', ['GET', 'OPTIONS']],
  ['/auth/2fa/admin/revoke-token', ['POST', 'OPTIONS']],
  ['/auth/2fa/admin/revoke-user', ['POST', 'OPTIONS']],
]);

/**
 * Fachada coordinadora de rutas REST `/auth/2fa/*` y `/health` delegando cada dominio
 * a su manejador especializado con dependencias compartidas inyectadas.
 */
export class TwoFactorRoutes {
  private readonly maintenanceService: ApiMaintenanceService;
  private readonly routeContext: RouteContext;

  constructor(
    private totpRepo: TotpRepository = new TotpRepository(),
    private engine: TotpEngine = new TotpEngine({
      issuer: process.env.APP_ISSUER || 'MiAplicacion',
      window: 1,
    }),
    private jwtService: JwtService = new JwtService(),
    private anomalyService: AnomalyHeuristicService = new AnomalyHeuristicService(),
    maintenanceService?: ApiMaintenanceService,
    private readonly adminApiKey?: string
  ) {
    this.maintenanceService =
      maintenanceService ?? new ApiMaintenanceService({ anomalyService: this.anomalyService });

    this.routeContext = {
      totpRepo: this.totpRepo,
      engine: this.engine,
      jwtService: this.jwtService,
      anomalyService: this.anomalyService,
      maintenanceService: this.maintenanceService,
      recordSecurityEvent: (params) => this.recordSecurityEvent(params),
      enforceRateLimit: (req, res, scope, userId, clientIp, endpoint, limits) =>
        this.enforceRateLimit(req, res, scope, userId, clientIp, endpoint, limits),
      hydrateUserBiometrics: (userId) => this.hydrateUserBiometrics(userId),
      hydrateUserNfcKeys: (userId) => this.hydrateUserNfcKeys(userId),
      prepareBiometricChallenge: (challengeId) => this.prepareBiometricChallenge(challengeId),
      prepareNfcChallenge: (challengeId) => this.prepareNfcChallenge(challengeId),
    };
  }

  getMaintenanceService(): ApiMaintenanceService {
    return this.maintenanceService;
  }

  private async hydrateUserBiometrics(userId: string): Promise<BiometricCredentialRecord[]> {
    const credentials = await this.totpRepo.getBiometricCredentials(userId);
    for (const credential of credentials) {
      this.engine.biometricGuard.hydrateCredential(credential);
    }
    return credentials;
  }

  private async hydrateUserNfcKeys(userId: string): Promise<NfcPhysicalKey[]> {
    const keys = await this.totpRepo.getNfcKeys(userId);
    for (const key of keys) {
      this.engine.nfcManager.hydrateKey(key);
    }
    return keys;
  }

  private async prepareBiometricChallenge(challengeId?: string): Promise<void> {
    if (!challengeId) return;
    const persisted = await this.totpRepo.consumeBiometricChallenge(challengeId);
    if (persisted) {
      this.engine.biometricGuard.hydrateChallenge(persisted);
    } else {
      this.engine.biometricGuard.removeChallenge(challengeId);
    }
  }

  private async prepareNfcChallenge(challengeId?: string): Promise<void> {
    if (!challengeId) return;
    const persisted = await this.totpRepo.consumeNfcChallenge(challengeId);
    if (persisted) {
      this.engine.nfcManager.hydrateChallenge(persisted);
    } else {
      this.engine.nfcManager.removeChallenge(challengeId);
    }
  }

  private async recordSecurityEvent(params: {
    userId: string;
    clientIp: string;
    endpoint: string;
    outcome: AuthEventOutcome;
  }) {
    const assessment = this.anomalyService.analyzeAndRecord(params);
    await this.totpRepo.saveAuditLog({
      userHash: AnomalyHeuristicService.anonymizeIdentifier(params.userId),
      ipHash: AnomalyHeuristicService.anonymizeIdentifier(params.clientIp),
      endpoint: params.endpoint,
      outcome: params.outcome,
      riskLevel: assessment.riskLevel,
    });
    return assessment;
  }

  private async enforceRateLimit(
    req: IncomingMessage,
    res: ServerResponse,
    scope: string,
    userId: string,
    clientIp: string,
    endpoint: string,
    limits?: RateLimitOptions
  ): Promise<boolean> {
    const rateCheck = RateLimiter.checkRequestLimits({
      scope,
      userId,
      clientIp,
      maxUserAttempts: limits?.maxUserAttempts ?? 5,
      maxIpAttempts: limits?.maxIpAttempts ?? 30,
      windowMs: limits?.windowMs ?? 60000,
    });
    if (rateCheck.allowed) {
      return true;
    }

    const risk = await this.recordSecurityEvent({
      userId,
      clientIp,
      endpoint,
      outcome: 'RATE_LIMITED',
    });

    res.setHeader('Retry-After', String(rateCheck.retryAfterSeconds));
    sendJson(req, res, 429, {
      success: false,
      error: 'RATE_LIMITED',
      valid: false,
      reason: 'RATE_LIMITED',
      blockedScope: rateCheck.blockedScope,
      retryAfterSeconds: rateCheck.retryAfterSeconds,
      penaltyLevel: rateCheck.penaltyLevel,
      riskLevel: risk.riskLevel,
    });
    return false;
  }

  async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    let url: URL;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      handleRouteError(
        req,
        res,
        new HttpInputError(400, 'INVALID_INPUT', 'URL de petición inválida'),
        'TwoFactorRoutes.handleRequest'
      );
      return true;
    }

    const rawPathname = url.pathname;
    const pathname = rawPathname.length > 1 ? rawPathname.replace(/\/+$/, '') : rawPathname;
    const method = req.method || 'GET';

    if (method === 'OPTIONS') {
      setSecurityHeaders(req, res);
      res.statusCode = 204;
      res.end();
      return true;
    }

    // Sonda ligera de salud para despliegue en caliente
    if (pathname === '/health' && method === 'GET') {
      sendJson(req, res, 200, {
        status: 'ok',
        uptimeSeconds: Math.floor(process.uptime()),
      });
      return true;
    }

    const requestInfo: RouteRequestInfo = { req, res, url, pathname, method };
    for (const handleDomain of DOMAIN_HANDLERS) {
      if (await handleDomain(requestInfo, this.routeContext)) {
        return true;
      }
    }

    // 28. GET/POST /auth/2fa/validate-system (Ejecuta la validación integral de cumplimiento Mincyt 100 Pts)
    if (pathname === '/auth/2fa/validate-system' && (method === 'GET' || method === 'POST')) {
      try {
        const report = await SystemValidator.runFullValidation();
        sendJson(req, res, 200, {
          success: report.overallPassed,
          report,
        });
      } catch (err) {
        handleRouteError(req, res, err, 'GET /auth/2fa/validate-system');
      }
      return true;
    }

    const allowedMethods = ALLOWED_METHODS_BY_PATH.get(pathname);
    if (allowedMethods) {
      res.setHeader('Allow', allowedMethods.join(', '));
      sendJson(req, res, 405, {
        success: false,
        error: 'METHOD_NOT_ALLOWED',
        message: `Método ${method} no permitido para ${pathname}`,
      });
      return true;
    }

    return false;
  }
}
