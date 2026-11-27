import type { IncomingMessage, ServerResponse } from 'node:http';
import { SimulatorService } from '../services/simulator.service.js';

/**
 * Rutas del simulador integrado.
 * Exponemos:
 *   GET  /api/simulator/status   -> estado del simulador (modo aislado, DB en memoria, etc.)
 *   POST /api/simulator/run      -> ejecuta un escenario (usuario‑totp o api‑key) y devuelve el resultado.
 */
export class SimulatorRoutes {
  private readonly service: SimulatorService;

  constructor(service?: SimulatorService) {
    this.service = service ?? new SimulatorService();
  }

  /** Maneja una petición que empiece por /api/simulator/. Devuelve true si la petición fue procesada. */
  async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    let url: URL;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      return false;
    }
    if (!url.pathname.startsWith('/api/simulator/')) {
      return false; // no es ruta del simulador
    }

    // ---------------------------------------------------------------------
    //  GET /api/simulator/status
    // ---------------------------------------------------------------------
    if (url.pathname === '/api/simulator/status' && req.method === 'GET') {
      const status = this.service.getStatus();
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.statusCode = 200;
      res.end(JSON.stringify(status));
      return true;
    }

    // ---------------------------------------------------------------------
    //  POST /api/simulator/run
    // ---------------------------------------------------------------------
    if (url.pathname === '/api/simulator/run' && req.method === 'POST') {
      try {
        const payload = await this.service.parseJsonBody<{ escenario: string }>(req);
        const result = await this.service.runScenario(payload);
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.statusCode = 200;
        res.end(JSON.stringify(result));
      } catch (err: any) {
        const status = err?.statusCode ?? 400;
        const code = err?.code ?? 'BAD_REQUEST';
        const message = err?.message ?? 'Solicitud incorrecta';
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.statusCode = status;
        res.end(JSON.stringify({ error: code, message }));
      }
      return true;
    }

    // ---------------------------------------------------------------------
    //  Ruta desconocida bajo /api/simulator
    // ---------------------------------------------------------------------
    res.statusCode = 404;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'SIMULATOR_NOT_FOUND' }));
    return true;
  }
}
