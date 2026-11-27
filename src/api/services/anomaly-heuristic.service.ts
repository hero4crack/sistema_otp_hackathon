import { createHmac } from 'node:crypto';

export type AuthEventOutcome =
  | 'SUCCESS'
  | 'INVALID_TOKEN'
  | 'REPLAY_DETECTED'
  | 'BIOMETRIC_FAILED'
  | 'NFC_FAILED'
  | 'NFC_CLONE_DETECTED'
  | 'INVALID_CODE'
  | 'RATE_LIMITED'
  | 'TOKEN_REVOKED'
  | 'USER_REVOKED'
  | 'NOT_CONFIGURED'
  | 'SETUP_CONFLICT';

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type AnomalySignal =
  | 'BURST_FAILURES'
  | 'DISTRIBUTED_BRUTE_FORCE'
  | 'IP_USER_SPRAY'
  | 'REPLAY_ATTACK_PATTERN'
  | 'BIOMETRIC_TAMPERING'
  | 'NFC_CLONE_RISK'
  | 'HIGH_FAILURE_RATIO';

export interface AuthTelemetryEvent {
  userId: string;
  clientIp: string;
  endpoint: string;
  outcome: AuthEventOutcome;
  timestamp: number;
}

export interface RiskAssessment {
  riskScore: number;
  riskLevel: RiskLevel;
  signals: AnomalySignal[];
  evaluatedAt: string;
}

export interface AnonymizedAlert {
  userHash: string;
  ipHash: string;
  endpoint: string;
  outcome: AuthEventOutcome;
  riskScore: number;
  riskLevel: RiskLevel;
  signals: AnomalySignal[];
  timestamp: string;
}

export interface TelemetrySummary {
  windowMinutes: number;
  totalEvents: number;
  successCount: number;
  failureCount: number;
  replayCount: number;
  rateLimitedCount: number;
  uniqueUsersTracked: number;
  uniqueIpsTracked: number;
  recentAlerts: AnonymizedAlert[];
}

export interface AnomalyHeuristicOptions {
  windowMs?: number;
  maxEvents?: number;
  maxAlerts?: number;
}

export interface HeuristicCleanupStats {
  removedEvents: number;
  removedAlerts: number;
}

export interface HeuristicStats {
  eventsCount: number;
  alertsCount: number;
  maxEvents: number;
  maxAlerts: number;
  windowMs: number;
}

/**
 * Motor Heurístico Local de Detección de Anomalías (Soberano, cero envío de datos a terceros).
 * Analiza patrones de ráfaga, fuerza bruta distribuida, spray de IPs y repetición TOTP.
 */
export class AnomalyHeuristicService {
  private static readonly DEFAULT_WINDOW_MS = 10 * 60 * 1000; // 10 minutos
  private static readonly BURST_WINDOW_MS = 60 * 1000; // 1 minuto
  private static readonly DEFAULT_MAX_EVENTS = 2000;
  private static readonly DEFAULT_MAX_ALERTS = 50;
  private static readonly DEFAULT_CLEANUP_INTERVAL_MS = 60 * 1000;

  private readonly events: AuthTelemetryEvent[] = [];
  private readonly alerts: AnonymizedAlert[] = [];
  private readonly windowMs: number;
  private readonly maxEvents: number;
  private readonly maxAlerts: number;
  private cleanupTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: number | AnomalyHeuristicOptions = {}) {
    AnomalyHeuristicService.getAuditHmacKey();
    if (typeof options === 'number') {
      this.windowMs = options;
      this.maxEvents = AnomalyHeuristicService.DEFAULT_MAX_EVENTS;
      this.maxAlerts = AnomalyHeuristicService.DEFAULT_MAX_ALERTS;
    } else {
      this.windowMs = options.windowMs ?? AnomalyHeuristicService.DEFAULT_WINDOW_MS;
      this.maxEvents = Math.max(1, Math.floor(options.maxEvents ?? AnomalyHeuristicService.DEFAULT_MAX_EVENTS));
      this.maxAlerts = Math.max(1, Math.floor(options.maxAlerts ?? AnomalyHeuristicService.DEFAULT_MAX_ALERTS));
    }
  }

  /**
   * Valida al arranque que la clave HMAC de anonimización esté configurada fuera de entorno de pruebas.
   */
  static validateAuditHmacKey(): void {
    AnomalyHeuristicService.getAuditHmacKey();
  }

  private static getAuditHmacKey(): string {
    const envKey = process.env.AUDIT_LOG_HMAC_KEY?.trim();
    if (envKey) {
      return envKey;
    }

    const isTestEnv = process.env.NODE_ENV === 'test' || process.env.VITEST === 'true';
    if (isTestEnv) {
      return 'audit-hmac-test-key-local-only';
    }

    throw new Error(
      'AUDIT_LOG_HMAC_KEY es obligatoria fuera de entorno de test para anonimizar identificadores de auditoría (genere localmente con: openssl rand -hex 32 o node -e "console.log(require(\'node:crypto\').randomBytes(32).toString(\'hex\'))")'
    );
  }

  /**
   * Anonimiza identificadores (userId / IP) mediante HMAC-SHA256 truncado con clave de entorno.
   */
  static anonymizeIdentifier(raw: string): string {
    const key = AnomalyHeuristicService.getAuditHmacKey();
    return createHmac('sha256', key).update(raw.trim().toLowerCase()).digest('hex').slice(0, 12);
  }

  /**
   * Poda eventos y alertas expirados fuera de la ventana temporal y acota ambos arreglos en memoria.
   */
  prune(now: number = Date.now()): HeuristicCleanupStats {
    const cutoff = now - this.windowMs;
    const prevEventsLen = this.events.length;
    const prevAlertsLen = this.alerts.length;

    let writeIdx = 0;
    for (let i = 0; i < this.events.length; i++) {
      if (this.events[i].timestamp >= cutoff) {
        this.events[writeIdx++] = this.events[i];
      }
    }
    this.events.length = writeIdx;

    if (this.events.length > this.maxEvents) {
      this.events.sort((a, b) => a.timestamp - b.timestamp);
      this.events.splice(0, this.events.length - this.maxEvents);
    }

    let alertWriteIdx = 0;
    for (let i = 0; i < this.alerts.length; i++) {
      const alertTs = Date.parse(this.alerts[i].timestamp);
      if (Number.isNaN(alertTs) || alertTs >= cutoff) {
        this.alerts[alertWriteIdx++] = this.alerts[i];
      }
    }
    this.alerts.length = alertWriteIdx;

    if (this.alerts.length > this.maxAlerts) {
      this.alerts.length = this.maxAlerts;
    }

    return {
      removedEvents: prevEventsLen - this.events.length,
      removedAlerts: prevAlertsLen - this.alerts.length,
    };
  }

  private pruneOldEvents(now: number): void {
    this.prune(now);
  }

  /**
   * Inicia limpieza periódica no bloqueante (`.unref()`) de eventos y alertas vencidos.
   */
  startAutoCleanup(intervalMs: number = AnomalyHeuristicService.DEFAULT_CLEANUP_INTERVAL_MS): void {
    this.stopAutoCleanup();
    const safeInterval = Math.max(50, Math.floor(intervalMs));
    this.cleanupTimer = setInterval(() => {
      this.prune();
    }, safeInterval);
    this.cleanupTimer.unref?.();
  }

  stopAutoCleanup(): void {
    if (this.cleanupTimer !== null) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
  }

  isAutoCleanupActive(): boolean {
    return this.cleanupTimer !== null;
  }

  getStats(): HeuristicStats {
    return {
      eventsCount: this.events.length,
      alertsCount: this.alerts.length,
      maxEvents: this.maxEvents,
      maxAlerts: this.maxAlerts,
      windowMs: this.windowMs,
    };
  }

  /**
   * Registra un evento de autenticación y devuelve su evaluación heurística de riesgo en tiempo real.
   */
  analyzeAndRecord(input: Omit<AuthTelemetryEvent, 'timestamp'> & { timestamp?: number }): RiskAssessment {
    const now = input.timestamp ?? Date.now();
    this.prune(now);

    const event: AuthTelemetryEvent = {
      userId: input.userId,
      clientIp: input.clientIp,
      endpoint: input.endpoint,
      outcome: input.outcome,
      timestamp: now,
    };
    this.events.push(event);
    if (this.events.length > this.maxEvents) {
      this.events.splice(0, this.events.length - this.maxEvents);
    }

    const assessment = this.evaluateActor(input.userId, input.clientIp, now);

    if (
      input.outcome !== 'SUCCESS' &&
      (assessment.riskLevel === 'HIGH' || assessment.riskLevel === 'CRITICAL')
    ) {
      this.alerts.unshift({
        userHash: AnomalyHeuristicService.anonymizeIdentifier(input.userId),
        ipHash: AnomalyHeuristicService.anonymizeIdentifier(input.clientIp),
        endpoint: input.endpoint,
        outcome: input.outcome,
        riskScore: assessment.riskScore,
        riskLevel: assessment.riskLevel,
        signals: assessment.signals,
        timestamp: assessment.evaluatedAt,
      });
      if (this.alerts.length > this.maxAlerts) {
        this.alerts.length = this.maxAlerts;
      }
    }

    return assessment;
  }

  /**
   * Calcula el puntaje heurístico de riesgo (0-100) para un par (userId, clientIp).
   */
  evaluateActor(userId: string, clientIp: string, now: number = Date.now()): RiskAssessment {
    this.pruneOldEvents(now);

    const burstCutoff = now - AnomalyHeuristicService.BURST_WINDOW_MS;
    const userEvents = this.events.filter((e) => e.userId === userId);
    const ipEvents = this.events.filter((e) => e.clientIp === clientIp);

    const recentFailures = userEvents.filter(
      (e) => e.timestamp >= burstCutoff && e.outcome !== 'SUCCESS'
    );
    const ipFailures = ipEvents.filter((e) => e.outcome !== 'SUCCESS');

    let score = 0;
    const signals: AnomalySignal[] = [];

    // 1. Ráfaga de fallos en 60s
    if (recentFailures.length >= 3) {
      signals.push('BURST_FAILURES');
      score += Math.min(35, recentFailures.length * 8);
    }

    // 2. Fuerza bruta distribuida: >=3 IPs distintas fallando contra el mismo usuario
    const distinctFailingIps = new Set(
      userEvents.filter((e) => e.outcome !== 'SUCCESS').map((e) => e.clientIp)
    );
    if (distinctFailingIps.size >= 3) {
      signals.push('DISTRIBUTED_BRUTE_FORCE');
      score += 30;
    }

    // 3. Spray / Credential stuffing: 1 IP fallando contra >=4 usuarios distintos
    const distinctTargetedUsers = new Set(ipFailures.map((e) => e.userId));
    if (distinctTargetedUsers.size >= 4) {
      signals.push('IP_USER_SPRAY');
      score += 25;
    }

    // 4. Patrón de ataque de repetición TOTP
    const hasReplay = userEvents.some((e) => e.outcome === 'REPLAY_DETECTED');
    if (hasReplay) {
      signals.push('REPLAY_ATTACK_PATTERN');
      score += 25;
    }

    // 5. Manipulación biométrica
    const hasBiometricTamper = userEvents.some((e) => e.outcome === 'BIOMETRIC_FAILED');
    if (hasBiometricTamper) {
      signals.push('BIOMETRIC_TAMPERING');
      score += 20;
    }

    // 5b. Intento de clonación o fallo de firma en llave física NFC
    const hasNfcClone = userEvents.some((e) => e.outcome === 'NFC_CLONE_DETECTED');
    if (hasNfcClone) {
      signals.push('NFC_CLONE_RISK');
      score += 35;
    }

    // 6. Tasa de fallo elevada sobre el actor
    const totalActorFailures = userEvents.filter((e) => e.outcome !== 'SUCCESS').length;
    if (userEvents.length >= 4 && totalActorFailures / userEvents.length > 0.8) {
      signals.push('HIGH_FAILURE_RATIO');
      score += 15;
    }

    const boundedScore = Math.min(100, score);
    const riskLevel: RiskLevel =
      boundedScore >= 75
        ? 'CRITICAL'
        : boundedScore >= 50
          ? 'HIGH'
          : boundedScore >= 25
            ? 'MEDIUM'
            : 'LOW';

    return {
      riskScore: boundedScore,
      riskLevel,
      signals,
      evaluatedAt: new Date(now).toISOString(),
    };
  }

  /**
   * Genera métricas agregadas y alertas anonimizadas para auditoría y consola administrativa.
   */
  getTelemetrySummary(now: number = Date.now()): TelemetrySummary {
    this.pruneOldEvents(now);

    let successCount = 0;
    let failureCount = 0;
    let replayCount = 0;
    let rateLimitedCount = 0;
    const users = new Set<string>();
    const ips = new Set<string>();

    for (const ev of this.events) {
      users.add(AnomalyHeuristicService.anonymizeIdentifier(ev.userId));
      ips.add(AnomalyHeuristicService.anonymizeIdentifier(ev.clientIp));
      if (ev.outcome === 'SUCCESS') {
        successCount += 1;
      } else {
        failureCount += 1;
        if (ev.outcome === 'REPLAY_DETECTED') replayCount += 1;
        if (ev.outcome === 'RATE_LIMITED') rateLimitedCount += 1;
      }
    }

    return {
      windowMinutes: Math.round(this.windowMs / 60000),
      totalEvents: this.events.length,
      successCount,
      failureCount,
      replayCount,
      rateLimitedCount,
      uniqueUsersTracked: users.size,
      uniqueIpsTracked: ips.size,
      recentAlerts: [...this.alerts],
    };
  }

  clear(): void {
    this.events.length = 0;
    this.alerts.length = 0;
  }
}
