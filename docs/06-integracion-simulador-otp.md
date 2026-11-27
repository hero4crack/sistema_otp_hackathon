# 🔀 Integración del Simulador Didáctico y Simulador de Integración E2E en `reto_otp`

## 1. Análisis Comparativo de Ambos Proyectos

| Dimensión | Sistema Madre (`reto_otp` en `origin/main`) | Módulo Aislado (`simulador_otp`) | Decisión de Integración |
| :--- | :--- | :--- | :--- |
| **Propósito** | Servicio soberano TOTP/2FA RFC 6238 + JWT Ed25519 + Biometría + NFC + Auditoría SQLite | Cliente de pruebas de integración con observador en tiempo real (T1–T5 y K1–K6) | Integrar dentro de `reto_otp` un **Simulador Unificado** en `/simulador` con dos modos: *Laboratorio Didáctico RFC 6238* e *Integración E2E & Trazas* |
| **Motor Criptográfico** | `motor-totp/` (`TotpEngine`, `Rfc6238Engine`, `isValidBase32`) | Implementación propia duplicada de `decodeBase32` y `generateClientTotp` | **Cero duplicación:** reutilizar `TotpEngine.generateToken` y `isValidBase32` directamente de `motor-totp/` |
| **Base de Datos** | `@libsql/client` (`src/db/client.ts`), esquema en `schema.sql` (`user_totp`, `backup_codes`, `audit_logs`, `revoked_tokens`, `revoked_users`) | Copia espejo `.runtime-reto-otp/` con `TURSO_DATABASE_URL=file::memory:` | Soportar inyección de cliente SQLite en memoria aislado (`createIsolatedMemoryClient()`) en `createTotpServerWithContext()` sin copiar archivos ni contaminar `data/totp.db` |
| **Observabilidad y Seguridad** | `AnomalyHeuristicService` + `RateLimiter` dual + `TotpRepository.saveAuditLog` | `DemoObserver` (`AsyncLocalStorage`) + `redactor.ts` + `cliente-http.ts` loopback | Incorporar `TraceRedactorService`, `SimulatorHttpClientService` y `DemoObserver` acotado a la instancia aislada (sin mutación global de prototipos) |
| **Rutas API** | `/auth/2fa/*` (`setup`, `verify-setup`, `verify`, `status`, `countdown`, `token/verify`, `admin/*`) | Servidor local separado en `:4173` con `/api/estado`, `/api/ejecutar`, `/api/eventos` (SSE) | Unificar en `SimulatorRoutes` bajo `/api/simulator/*` y `/api/simulator/integration/*` con validación de origen local |
| **Interfaz Web** | `src/ui/index.html` (Autenticador) y `src/ui/api-key.html` (Consola API Key) | `ui/index.html` con botones para Recorrido A y Recorrido B | Integrar en `src/ui/simulador.html` conservando las 5 paletas (`data-theme`) y componentes visuales de `src/ui/index.html`, enlazado desde `/` y `/api-key` |

---

## 2. Resolución de Diferencias de Contrato y Esquema

1. **Aislamiento de `ADMIN_API_KEY`:** `TwoFactorRoutes.checkAdminAccess(req, expectedKey?)` acepta una clave inyectada por instancia para las pruebas de integración K1–K6 sin sobrescribir `process.env.ADMIN_API_KEY` de la instancia principal.
2. **Contratos compartidos intactos:** `src/types/auth.types.ts` permanece sin alteraciones para preservar compatibilidad con todos los módulos; los nuevos contratos viven en `src/types/simulator.types.ts`.
3. **Separación de datos:** Los recorridos T1–T5 y K1–K6 ejecutados desde el simulador utilizan una base de datos `:memory:` desechable e identificadores ficticios (`demo-<hex>@local.invalid`), sin escribir registros de prueba en `data/totp.db`.
