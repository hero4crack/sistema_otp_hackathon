# 🤖 Reglas Maestras de Arquitectura y Orquestación — AGENT.md

> 🧭 **REGLA VINCULANTE PARA TODA INTERVENCIÓN (MAIN Y TODAS LAS RAMAS):**  
> 1. Toda intervención y todo agente/IA debe leer obligatoriamente el directorio [`/instrucciones`](./instrucciones/00-LEEME-PRIMERO-IA.md) antes de analizar o escribir código (ahorro de tokens y alineación de equipo).  
> 2. **Cada intervención y cada commit debe actualizar los archivos de `/instrucciones`** (bitácora de `01-ESTADO-DEL-PROYECTO.md`), documentando qué se hizo, el estado de los tests (`npm test`) y próximos pasos.  
> 3. Para cualquier integración o merge hacia `main`, seguir obligatoriamente [`instrucciones/06-GUIA-MERGE-Y-SINCRONIZACION-SIN-CONFLICTOS.md`](./instrucciones/06-GUIA-MERGE-Y-SINCRONIZACION-SIN-CONFLICTOS.md).

**Proyecto:** Sistema de Autenticación TOTP (2FA) en TypeScript  
**Estándar:** RFC 6238  
**Compatibilidad:** Google Authenticator, Authy, 1Password, Bitwarden  

---

## 1. Principios de Seguridad No Negociables

1. **Cero Secretos en Texto Plano:**
   - Queda estrictamente prohibido guardar secretos TOTP o claves maestras sin cifrar en la base de datos libSQL o archivos de log.
   - Todo secreto se cifra con AES-256-GCM usando la clave `TOTP_ENCRYPTION_KEY` y se almacena en formato `iv:authTag:ciphertext` en Base64.
   - Los códigos de respaldo solo se almacenan como hashes SHA-256 normalizados.

2. **Prevención Estricta de Replay Attacks:**
   - La tabla `user_totp` almacena la columna `last_used_step`.
   - Si un token es verificado con éxito, su paso temporal calculado se registra en `last_used_step`.
   - Cualquier intento posterior de reutilizar un código generado en ese mismo paso (o uno anterior) debe ser rechazado inmediatamente con la razón `REPLAY_DETECTED`.

3. **Ventana de Sincronización:**
   - La tolerancia temporal (`window`) en `TotpService` está fijada en máximo `1` paso (±30 segundos).

4. **Multiplataforma y Cero Dependencias de Contenedores:**
   - El proyecto ejecuta nativamente en Windows y Linux mediante Node.js y `tsx`.
   - Rutas manipuladas exclusivamente con `node:path`.

---

## 2. Contratos Compartidos (`src/types/auth.types.ts`)

Todos los módulos deben acoplarse única y exclusivamente mediante estos contratos:
- `UserTotpRecord`
- `BackupCodeRecord`
- `TotpSetupResponse`
- `TotpVerifyRequest`
- `TotpVerifyResult`
- `VerifyBackupCodeRequest`
- `VerifyBackupCodeResult`

---

## 3. División de Módulos del Equipo

| Módulo | Archivo de Instrucciones | Responsable |
| :--- | :--- | :--- |
| **Módulo 1: Base de Datos** | `docs/01-modulo-base-de-datos.md` | Integrante 1 |
| **Módulo 2: Núcleo TOTP & Cripto** | `docs/02-modulo-nucleo-totp.md` | Integrante 2 |
| **Módulo 3: API REST & Rate Limit** | `docs/03-modulo-api-backend.md` | Integrante 3 |
| **Módulo 4: UI & Servicio QR** | `docs/04-modulo-interfaz-usuario.md` | Integrante 4 |
| **Módulo 5: Seguridad & QA** | `docs/05-modulo-seguridad-qa.md` | Integrante 5 |
