# 🏗️ ARQUITECTURA TÉCNICA Y FLUJOS DEL SISTEMA

Este documento detalla el diseño modular del sistema para que cualquier desarrollador o IA comprenda las interacciones entre capas sin necesidad de explorar los archivos fuente.

---

## 🏛️ Diagrama de Arquitectura Modular

```mermaid
flowchart TD
    subgraph UI ["Capa de Presentación / Cliente (Módulo 4)"]
        HTML["Dashboard Web (src/ui/index.html)"]
        QR["Servicio de Generación QR (src/ui/services/qr.service.ts)"]
        Mobile["Apps TOTP Estándar (Google Auth, Authy, FreeOTP)"]
    end

    subgraph API ["Capa API REST & Seguridad (Módulo 3)"]
        Server["Servidor HTTP Nativo (src/api/server.ts)"]
        Routes["Rutas /auth/2fa/* (src/api/routes/two-factor.routes.ts)"]
        RateLimit["Middleware Rate Limiter (src/api/middleware/rate-limit.middleware.ts)"]
    end

    subgraph Core ["Núcleo Criptográfico & TOTP (Módulo 2)"]
        TotpSvc["TotpService (src/core/totp.service.ts)"]
        CryptoSvc["CryptoService AES-256-GCM (src/core/crypto.service.ts)"]
        MotorTotp["Motor TOTP Puro RFC 6238 (motor-totp/)"]
    end

    subgraph Data ["Capa de Persistencia Soberana (Módulo 1)"]
        Repo["TotpRepository (src/db/totp.repository.ts)"]
        Client["libSQL Client con WAL (src/db/client.ts)"]
        SQLite[("Base de Datos Local SQLite: data/totp.db")]
    end

    HTML -->|Fetch REST| Server
    Server --> Routes
    Routes --> RateLimit
    Routes --> TotpSvc
    Routes --> CryptoSvc
    Routes --> Repo
    TotpSvc --> MotorTotp
    TotpSvc --> QR
    QR --> HTML
    Mobile -->|Escanea URI| QR
    Repo --> Client
    Client --> SQLite
```

---

## 🔄 Flujo de Trabajo Paso a Paso

### 1. Enrolamiento (`POST /auth/2fa/setup`)
1. El usuario envía su `userId` (ej. `usuario@ejemplo.com`).
2. Se genera un secreto Base32 criptográficamente seguro (CSPRNG con 160 bits de entropía).
3. Se cifra inmediatamente con **AES-256-GCM** usando la clave maestra local (`TOTP_ENCRYPTION_KEY`). **Nunca se guarda en texto plano**.
4. Se construyen 8 códigos de emergencia de un solo uso (`XXXX-XXXX`) y se guarda su hash SHA-256.
5. Se genera la URI `otpauth://totp/...` y su respectivo código QR Data URL.
6. El registro se guarda en `user_totp` con `is_enabled = 0` (pendiente de confirmación).

### 2. Activación (`POST /auth/2fa/verify-setup`)
1. El usuario introduce el primer código de 6 dígitos generado por su app autenticadora.
2. El sistema descifra el secreto almacenado, valida la autenticidad con `authTag` y comprueba el token en la ventana actual.
3. Si es válido, actualiza el registro con `is_enabled = 1`. A partir de este momento el 2FA es obligatorio.

### 3. Verificación de Login (`POST /auth/2fa/verify`)
1. El middleware de rate limiting verifica que el usuario no haya superado 5 intentos por minuto.
2. Se recupera el registro y se descifra el secreto.
3. Se calcula el paso temporal actual (`currentStep = Math.floor(epoch / 30)`).
4. Se verifica el token dentro de la ventana de tolerancia `[-1, 0, 1]` (±30s).
5. **Comprobación Anti-Replay:**
   - Si `verifiedStep <= record.last_used_step`, la petición se **rechaza inmediatamente con razón `REPLAY_DETECTED`**.
6. Si es válido, se actualiza `last_used_step = verifiedStep` en la base de datos y se resetea el rate limiter.

### 4. Canje de Código de Respaldo (`POST /auth/2fa/verify-backup`)
1. Si el usuario pierde su dispositivo, envía un código en formato `XXXX-XXXX`.
2. Se normaliza (eliminando guiones y espacios) y se calcula su hash SHA-256.
3. Se busca en la tabla `backup_codes` donde `used_at IS NULL`.
4. Si coincide, se marca de forma atómica con `used_at = datetime('now')` para que jamás pueda ser reutilizado.

---

## 🔒 Formato de Cifrado AES-256-GCM

El secreto cifrado se persiste con la siguiente estructura delimitada por `:` en Base64:
```text
[IV de 12 bytes] : [AuthTag de 16 bytes] : [Ciphertext]
```
- **IV (Vector de Inicialización):** Generado aleatoriamente para cada registro (`randomBytes(12)`).
- **AuthTag:** Garantiza la integridad y autenticidad del mensaje; si un solo bit es modificado en la base de datos, el descifrado falla automáticamente.
- **Ciphertext:** Secreto Base32 cifrado.
