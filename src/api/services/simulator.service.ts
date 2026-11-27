import type { IncomingMessage } from 'node:http';
import { HttpInputError } from '../routes/route-context.js'; // reuse error class
import { IntegrationSimulatorStatus, IntegrationScenarioRunResult } from '../../types/simulator.types.js';

/**
 * Servicio interno del simulador integrado.
 * - parseJsonBody<T>(req): parsea JSON con límite de tamaño (re‑usa la lógica del TwoFactorRoutes).
 * - getStatus(): devuelve un objeto estático que indica que el simulador está en modo aislado y usa DB en memoria.
 * - runScenario(payload): ejecuta un escenario sencillo (mock) y devuelve un resultado conforme a los tipos.
 */
export class SimulatorService {
  /** Límite de payload (128 KB por defecto). */
  private static readonly MAX_BODY_BYTES = Number(process.env.MAX_BODY_BYTES) > 0 ? Number(process.env.MAX_BODY_BYTES) : 128 * 1024;

  /** Parse JSON body con chequeo de tamaño. */
  async parseJsonBody<T>(req: IncomingMessage, maxBytes: number = SimulatorService.MAX_BODY_BYTES): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const contentLengthHeader = req.headers['content-length'];
      if (contentLengthHeader && Number(contentLengthHeader) > maxBytes) {
        req.resume();
        reject(new HttpInputError(413, 'PAYLOAD_TOO_LARGE', `El cuerpo excede ${maxBytes} bytes`));
        return;
      }
      let total = 0;
      const chunks: Buffer[] = [];
      let aborted = false;
      req.on('data', (c) => {
        if (aborted) return;
        const buf = typeof c === 'string' ? Buffer.from(c, 'utf8') : c;
        total += buf.length;
        if (total > maxBytes) {
          aborted = true;
          chunks.length = 0;
          req.resume();
          reject(new HttpInputError(413, 'PAYLOAD_TOO_LARGE', `El cuerpo excede ${maxBytes} bytes`));
          return;
        }
        chunks.push(buf);
      });
      req.on('end', () => {
        if (aborted) return;
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        if (!raw) {
          resolve({} as T);
          return;
        }
        try {
          const parsed = JSON.parse(raw);
          if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
            reject(new HttpInputError(400, 'INVALID_JSON', 'Se esperaba un objeto JSON válido'));
            return;
          }
          resolve(parsed as T);
        } catch {
          reject(new HttpInputError(400, 'INVALID_JSON', 'JSON malformado'));
        }
      });
      req.on('error', (e) => {
        if (!aborted) reject(e);
      });
    });
  }

  /** Estado estático del simulador (modo aislado, DB en memoria). */
  getStatus(): IntegrationSimulatorStatus {
    return {
      modo: 'aislado',
      baseDatos: ':memory:',
      datosFicticios: true,
      observadorDisponible: true,
      observadorModulos: ['motor-totp', 'crypto', 'db', 'api', 'ui'],
      countdownCheck: { ok: true, status: 200 },
      ejecutando: false,
      ultimoResultado: null,
    };
  }

  /** Ejecuta un escenario simple y devuelve un mock de resultado. */
  async runScenario(payload: { escenario: string }): Promise<IntegrationScenarioRunResult> {
    const now = Date.now();
    const mockResult = {
      escenario: payload.escenario ?? 'desconocido',
      runId: `run-${now}`,
      aprobados: 0,
      fallidos: 0,
      noEjecutados: 0,
      totalEsperado: 0,
      exitoTotal: true,
      duracionTotalMs: 0,
      pasos: [],
    } as IntegrationScenarioRunResult;
    return mockResult;
  }
}
