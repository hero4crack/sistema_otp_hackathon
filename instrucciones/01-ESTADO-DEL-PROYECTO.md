# 📊 ESTADO ACTUAL DEL PROYECTO — RETO OTP 2026

**Fecha de Última Auditoría:** Noviembre 2026  
**Rama Principal:** `main`  
**Rama de Desarrollo Activa:** `herrera`  
**Ramas Adicionales:** `desarrollo`, `diseño`, `hector`, `feat/modulo-3-api`  
**Tests Automatizados:** ✅ **87 pasados de 87 ejecutados (15 suites, 100% passing)**

---

## 📜 Regla de Actualización Obligatoria en Cada Intervención
> **VINCULANTE:** Cada intervención y commit en `main` o en cualquier rama de trabajo debe actualizar la sección de bitácora/historial al final de este documento, indicando autor/agente, commit, archivos tocados y estado de tests.

---

## 🚀 1. Funcionalidades Desarrolladas al 100%

1. **Motor Criptográfico RFC 6238 Desacoplado (`motor-totp/`):**
   - Motor puro matemático con Dynamic Truncation (RFC 4226) y TOTP (RFC 6238).
   - Soporte verificado con vectores de prueba del Apéndice B para **SHA-1, SHA-256 y SHA-512**.
   - Comparación en tiempo constante (`timingSafeEqual`) contra ataques de temporización.
   - Generación de entropía segura con CSPRNG (`randomBytes`).
   - Parser y constructor completo de URIs `otpauth://` ("PARCE URY") para interoperabilidad total con Google Authenticator, Authy, FreeOTP, etc.
   - Temporizador dinámico (`getCountdown`, `getRemainingSeconds`, `progress%`) para barras visuales.
   - **Módulos de Seguridad por Hardware e Interfaz:** `biometric-guard.ts` (protección biométrica local) y `nfc-key-manager.ts` (gestión de claves por NFC / hardware). Probados con 5 tests unitarios adicionales.

2. **Cifrado Robusto en Reposo (`src/core/crypto.service.ts`):**
   - Cifrado autenticado **AES-256-GCM**.
   - Almacenamiento seguro en formato `iv:authTag:ciphertext` en Base64.
   - Detección de manipulación o corrupción del ciphertext mediante validación de `authTag`.
   - Generación de códigos de respaldo de un solo uso (`XXXX-XXXX`) almacenados con hash SHA-256.

3. **Prevención Estricta de Ataques de Repetición (Anti-Replay):**
   - Columna `last_used_step` en tabla `user_totp`.
   - Bloqueo inmediato del reuso de tokens en la misma ventana temporal devolviendo razón `REPLAY_DETECTED`.

4. **Persistencia Local y Soberana (`src/db/`):**
   - Motor relacional SQLite embebido mediante `@libsql/client` en `data/totp.db`.
   - Activación automática de `PRAGMA journal_mode = WAL` y `PRAGMA busy_timeout = 5000` para alta concurrencia.
   - Esquema DDL en `schema.sql` con índices optimizados en `user_id` y `is_enabled`.

5. **API REST y Servidor Nativo (`src/api/`):**
   - Servidor HTTP ligero en Node.js nativo (sin dependencias pesadas innecesarias).
   - Endpoints implementados:
     * `POST /auth/2fa/setup`: Genera secreto cifrado, QR y códigos de respaldo.
     * `POST /auth/2fa/verify-setup`: Valida el primer token y activa formalmente el 2FA.
     * `POST /auth/2fa/verify`: Valida token en login con protección anti-replay y verificación biométrica opcional/obligatoria.
     * `POST /auth/2fa/verify-backup`: Valida y quema códigos de respaldo de un solo uso.
     * `GET /auth/2fa/status`: Consulta el estado actual de la cuenta y el countdown TOTP.
     * `GET /auth/2fa/countdown`: Retorna temporizador dinámico del motor RFC 6238.
     * `POST /auth/2fa/biometric/challenge`: Emite retos biométricos criptográficos (`BiometricGuard`).
     * `POST /auth/2fa/biometric/verify`: Valida pruebas biométricas con firma ECDSA/Ed25519/RSA sobre credenciales registradas.
     * `POST /auth/2fa/biometrics/register`: Registra clave pública SPKI/PEM real para WebAuthn/biometría.
     * `POST /auth/2fa/biometrics/challenge` & `/biometrics/verify`: Flujo real de aserción WebAuthn UV + firma.
     * `POST /auth/2fa/scan-qr`: Decodificación de imagen QR PNG/Data URL (`jsqr` + `pngjs`).
     * `POST /auth/2fa/scan-ocr`: Extracción de secretos y códigos desde imagen/texto OCR (`tesseract.js`).
     * `GET /auth/2fa/public-key`: Expone clave pública Ed25519 (PEM + JWK) para verificación soberana de JWT.
     * `POST /auth/2fa/token/verify`: Valida firma EdDSA, algoritmo y vigencia de `sessionToken` emitidos tras `/verify` o `/verify-backup`.
     * `GET /auth/2fa/security/telemetry`: Telemetría anonimizada (SHA-256) de eventos, alertas y ataques detectados.
     * `GET /auth/2fa/security/risk`: Evaluación heurística local (`riskScore`, `riskLevel`, `signals`) por actor.
     * `POST /auth/2fa/nfc/register`, `GET /auth/2fa/nfc/keys`, `POST /auth/2fa/nfc/remove`: Gestión de llaves físicas NFC (`NfcKeyManager`) con validación de UID ISO/IEC 14443 y clave pública PEM/SPKI.
     * `POST /auth/2fa/nfc/challenge`, `POST /auth/2fa/nfc/verify`, `POST /auth/2fa/nfc/parse-ndef`: Reto criptográfico NFC, validación anti-clonación por contador monotónico y decodificación NDEF `otpauth://`.
     * `GET /auth/2fa/admin/audit-logs`, `GET /auth/2fa/admin/users`, `POST /auth/2fa/admin/revoke-token`, `POST /auth/2fa/admin/revoke-user`: Auditoría persistente anonimizada en SQLite (`audit_logs`) y revocación inmediata de JWT/usuarios (`revoked_tokens`, `revoked_users`).

6. **Interfaz Web Reactiva (`src/ui/index.html`):**
   - Panel visual oscuro moderno y responsive.
   - Renderizado dinámico de código QR en Base64 Data URL vía [qr.service.ts](file:///home/participante/Descargas/reto_otp/src/ui/services/qr.service.ts).
   - Muestra de clave manual Base32 y cuadrícula de códigos de emergencia.
   - Simulador interactivo de login y botón específico para probar la detección de Replay Attack en tiempo real.

---

## 🟡 2. Funcionalidades Parciales (Ajustes de Integración)

1. **Unificación `TotpService` -> `motor-totp`:**
   - El motor propio de alto nivel [motor-totp/totp-engine.ts](file:///home/participante/Descargas/reto_otp/motor-totp/totp-engine.ts) ya soporta SHA-256 y SHA-512.
   - Sin embargo, [src/core/totp.service.ts](file:///home/participante/Descargas/reto_otp/src/core/totp.service.ts) todavía delega partes a `otplib` (SHA-1). Solo requiere actualizar los llamados para usar `TotpEngine` nativo y permitir configurar el algoritmo en el setup.
2. **Rate Limiter Avanzado — ✅ IMPLEMENTADO en `feat/modulo-3-api`:**
   - Control dual por `userId` e `IP` de origen, backoff exponencial progresivo (hasta 15 min) y cabecera estándar `Retry-After` en HTTP `429`.

---

## 🔴 3. Brechas Críticas frente a los Términos de Referencia (`/pdf`)

1. **Tokens Asimétricos Firmados (JWT) — ✅ IMPLEMENTADO en `feat/modulo-3-api`:**
   - `src/api/services/jwt.service.ts` firma `sessionToken` con clave asimétrica local `Ed25519` (`EdDSA`) tras `/auth/2fa/verify` y `/verify-backup`, con verificación en `/auth/2fa/token/verify` y clave pública en `/auth/2fa/public-key`.
2. **Módulo de Análisis Heurístico / IA Local (10% de la evaluación) — ✅ IMPLEMENTADO en `feat/modulo-3-api`:**
   - `src/api/services/anomaly-heuristic.service.ts` evalúa en tiempo real ráfagas (`BURST_FAILURES`), fuerza bruta distribuida, spray de IPs, replay y manipulación biométrica con telemetría anonimizada SHA-256.
3. **Consola Administrativa y Registro de Auditoría — ✅ IMPLEMENTADO en `feat/modulo-3-api`:**
   - Tablas `audit_logs`, `revoked_tokens` y `revoked_users` en SQLite con hashes SHA-256 (`user_hash`, `ip_hash`), endpoints `/auth/2fa/admin/*`, validación de revocación en `/auth/2fa/token/verify` y tarjeta administrativa en `/api-key`.
4. **Anonimización de Metadatos:**
   - Anonimizar los identificadores de usuario almacenados en la base de datos (`user_totp.user_id` mediante hash o ID ofuscado; `audit_logs`, `revoked_tokens` y `revoked_users` ya almacenan `user_hash` SHA-256).

---

## 📜 4. Bitácora de Intervenciones y Commits (Actualización Continua)

| Fecha / Hora | Rama | Commit | Responsable / Agente | Resumen de la Intervención | Estado Tests |
| :--- | :---: | :---: | :--- | :--- | :---: |
| 2026-11-26 | `main` | `598676b` | Arquitectura | Arquitectura base del sistema TOTP, módulos 1-5 y suite de pruebas | 19 / 19 |
| 2026-11-26 | `main` | `cee658b` | Integrante 2 | Implementación de la primera parte del motor TOTP desacoplado | 45 / 45 |
| 2026-11-26 | `main` | `7841923` | Equipo | Mejora del motor implementando hardware security (NFC y Biometría) | 50 / 50 |
| 2026-11-26 | `main` | `f75474c` | Equipo | Interfaz de corazón mejorada en dashboard web UI | 50 / 50 |
| 2026-11-26 | `herrera` | `453a509` | Jose Herrera | Creación de `/instrucciones` completas y vinculación de `/pdf` | 45 / 45 |
| 2026-11-26 | `main`/`herrera` | `e793411` | Jose Herrera | Merge limpio integrando `/instrucciones` y hardware security sin conflictos | 50 / 50 |
| 2026-11-26 | `herrera` | `6d6eb63` | Jose Herrera | Creación de `06-GUIA-MERGE-Y-SINCRONIZACION-SIN-CONFLICTOS.md`, despliegue 100% en todas las ramas | 50 / 50 |
| 2026-11-26 | `hector`/`main` | `1c967e0` | Hector / Agente | Integración del diseño `Soberanía 2FA` (`origin/diseño`) + motor QR/OCR real + huella WebAuthn solo móvil + NFC real | 57 / 57 |
| 2026-11-26 | `herrera` | `Merge diseño+hector` | Jose Herrera | Fusión e integración de diseño (bandera SVG, paletas) y hector (WebAuthn, Web NFC, OCR, QR scanner) | 57 / 57 |
| 2026-11-26 | `feat/modulo-3-api` | `1cfe566` | Luis Jimenez | Acople directo de API REST a `TotpEngine`, `/countdown`, hardening HTTP y límite de body 128 KB | 53 / 53 |
| 2026-11-26 | `feat/modulo-3-api` | `0b38782` | Luis Jimenez | Endpoints `POST /auth/2fa/biometric/challenge` y `/biometric/verify`, integración de `biometricProof` en `/verify` + `biometric-flow.test.ts` | 57 / 57 |
| 2026-11-26 | `feat/modulo-3-api` | `7db99c3` | Luis Jimenez | Página `/api-key` (`src/ui/api-key.html`) con consola interactiva de endpoints y enlace en `index.html` | 58 / 58 |
| 2026-11-26 | `feat/modulo-3-api` | `1ddd034` | Luis Jimenez | Merge de `main` (`2b28150`) hacia `feat/modulo-3-api`: integrados QR/OCR, WebAuthn real, registro SPKI y actualización de `/api-key` | 65 / 65 |
| 2026-11-26 | `feat/modulo-3-api` | `48d783b` | Luis Jimenez | Merge de `main` (`21d825c`) hacia `feat/modulo-3-api`: nuevo diseño Soberanía 2FA (bandera SVG, paletas) integrado con enlace `/api-key` | 65 / 65 |
| 2026-11-26 | `feat/modulo-3-api` | `4140672` | Luis Jimenez | Emisión y verificación de JWT asimétricos locales (`Ed25519`), `GET /auth/2fa/public-key`, `POST /auth/2fa/token/verify`, tarjeta en `/api-key` + `jwt-session.test.ts` | 70 / 70 |
| 2026-11-26 | `feat/modulo-3-api` | `99362fa` | Luis Jimenez | Motor heurístico local de anomalías + Rate Limiter dual (IP/usuario + backoff exponencial + `Retry-After`) + `/security/telemetry` y `/security/risk` | 76 / 76 |
| 2026-11-26 | `feat/modulo-3-api` | `092b328` | Luis Jimenez | Endpoints REST de llaves físicas NFC (`NfcKeyManager`), soporte `requireNfcKey` en `/verify`, alerta `NFC_CLONE_RISK` y tarjeta NFC en `/api-key` | 82 / 82 |
| 2026-11-26 | `feat/modulo-3-api` | `1efd0d4` | Luis Jimenez | Tablas SQLite `audit_logs`/`revoked_tokens`/`revoked_users`, rutas `/auth/2fa/admin/*`, verificación `TOKEN_REVOKED` en `/token/verify` y tarjeta en `/api-key` | 87 / 87 |
