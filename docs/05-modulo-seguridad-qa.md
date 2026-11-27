# 🧪 Módulo 5: Seguridad, QA & Pruebas Automatizadas

**Responsable:** Integrante 5  
**Módulos Clave:**
- `tests/unit/crypto.service.test.ts`
- `tests/unit/totp.service.test.ts`
- `tests/unit/rate-limit.test.ts`
- `tests/integration/database.test.ts`
- `tests/integration/full-flow.test.ts`

---

## 🎯 Responsabilidades del Módulo

1. **Pruebas Unitarias (`tests/unit/`):**
   - Cifrado y descifrado AES-256-GCM; detección de tags de autenticación manipulados.
   - Generación de secretos Base32, validación de ventana temporal TOTP y formato de tokens.
   - Rate limiting: bloqueo tras 5 intentos y reinicio tras éxito.

2. **Pruebas de Integración (`tests/integration/`):**
   - Persistencia real en libSQL: almacenamiento de secretos cifrados y consumo atómico de códigos de respaldo.
   - **Flujo de Integración Completo (Criterio Global de Aceptación):**
     1. `setup` -> Genera QR y secretos en BD.
     2. Verificación de cero texto plano en base de datos.
     3. `verify-setup` -> Activa el 2FA con token válido.
     4. `verify` -> Inicia sesión correctamente.
     5. Replay Attack -> Rechazo con `REPLAY_DETECTED` ante segundo intento con el mismo token.
     6. Backup code -> Consumo exitoso de código y rechazo ante reutilización (`INVALID_CODE`).
     7. Rate Limit -> Retorno de status `429` ante ráfagas de intentos fallidos.
