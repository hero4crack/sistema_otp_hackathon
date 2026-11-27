import type { OtpAlgorithm } from '../../motor-totp/index.js';

export type EventSource = 'cliente' | 'api' | 'totp' | 'sesion' | 'sqlite';

export type EventState = 'en_curso' | 'correcto' | 'rechazado' | 'error' | 'omitido';

export interface TraceEvent {
  runId: string;
  stepId: string;
  source: EventSource;
  event: string;
  state: EventState;
  elapsedMs: number;
  message: string;
  method?: string;
  path?: string;
  httpStatus?: number;
  code?: string;
}

export type StepVerdictStatus = 'APROBADO' | 'FALLIDO' | 'NO_EJECUTADO';

export interface ScenarioStepResult {
  id: string;
  nombre: string;
  metodo: 'GET' | 'POST';
  ruta: string;
  httpEsperado: number;
  httpRecibido: number | null;
  duracionMs: number | null;
  estado: StepVerdictStatus;
  desenlaceAcceso?: string;
  codigoError?: string;
  detalle: string;
}

export interface TotpScenarioRunResult {
  escenario: 'usuario-totp';
  runId: string;
  userId: string;
  aprobados: number;
  fallidos: number;
  noEjecutados: number;
  totalEsperado: number;
  exitoTotal: boolean;
  duracionTotalMs: number;
  pasos: ScenarioStepResult[];
}

export interface ApiKeyScenarioRunResult {
  escenario: 'api-key';
  runId: string;
  aprobados: number;
  fallidos: number;
  noEjecutados: number;
  totalEsperado: number;
  exitoTotal: boolean;
  duracionTotalMs: number;
  pasos: ScenarioStepResult[];
}

export type IntegrationScenarioRunResult = TotpScenarioRunResult | ApiKeyScenarioRunResult;

export interface CountdownHealthCheck {
  ok: boolean;
  status: number;
  period?: number;
  remainingSeconds?: number;
}

export interface IntegrationSimulatorStatus {
  modo: 'aislado';
  baseDatos: string;
  datosFicticios: true;
  observadorDisponible: boolean;
  observadorModulos: string[];
  countdownCheck: CountdownHealthCheck;
  ejecutando: boolean;
  ultimoResultado: IntegrationScenarioRunResult | null;
}

export interface TotpStepTrace {
  epochSeconds: number;
  period: number;
  digits: number;
  algorithm: OtpAlgorithm;
  step: number;
  counterHex: string;
  secretBase32: string;
  secretHex: string;
  secretBytesLength: number;
  secretBitsLength: number;
  hmacHex: string;
  offset: number;
  truncatedBytesHex: string;
  binary31Bit: number;
  binary31BitHex: string;
  code: string;
}

export interface TotpWindowEntry {
  label: 'T - 1 (Anterior)' | 'T (Actual)' | 'T + 1 (Siguiente)';
  delta: -1 | 0 | 1;
  step: number;
  code: string;
}

export interface TotpSimulationSnapshot {
  trace: TotpStepTrace;
  remainingSeconds: number;
  progress: number;
  windowTolerance: TotpWindowEntry[];
  expiredSample: {
    step: number;
    delta: number;
    code: string;
    secondsAgo: number;
  };
}

export interface TotpSimulatorVerifyResult {
  valid: boolean;
  status: 'VALID' | 'EXPIRED' | 'INVALID';
  reason?: 'INVALID_TOKEN' | 'INVALID_SECRET' | 'EXPIRED_TOKEN';
  delta?: number;
  verifiedStep?: number;
  expiredStep?: number;
  secondsAgo?: number;
  currentStep: number;
  message: string;
}
