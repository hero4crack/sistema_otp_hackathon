# 🌐 Módulo 3: API Backend REST & Middlewares

**Responsable:** Integrante 3  
**Módulos Clave:**
- `src/api/routes/two-factor.routes.ts`
- `src/api/middleware/rate-limit.middleware.ts`
- `src/api/server.ts`

---

## 🎯 Responsabilidades del Módulo

1. **Rutas REST `/auth/2fa/*`:**
   - `POST /auth/2fa/setup`: Genera el secreto cifrado, códigos de respaldo y el QR code.
   - `POST /auth/2fa/verify-setup`: Valida el primer token e inicia la activación (`is_enabled: 1`).
   - `POST /auth/2fa/verify`: Valida el código TOTP en inicios de sesión con rechazo anti-replay.
   - `POST /auth/2fa/verify-backup`: Valida y consume códigos de emergencia de un solo uso.
   - `GET /auth/2fa/status`: Consulta el estado actual de activación y códigos restantes.

2. **Middleware de Rate Limiting (`RateLimiter`):**
   - Límite de 5 intentos por minuto por usuario/IP para prevenir ataques de fuerza bruta en `/verify`.
   - Reinicio del contador ante verificaciones exitosas.

3. **Servidor HTTP:**
   - Servidor nativo Node.js sin dependencias pesadas innecesarias.
   - Soporte CORS y manejo estructurado de errores en formato JSON.
