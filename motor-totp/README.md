# 🚀 Motor TOTP (RFC 6238) & PARSER URI — `motor-totp`

Directorio desacoplado del motor criptográfico de autenticación de dos factores (2FA / TOTP) y análisis de URIs `otpauth://` ("PARCE URY").

Diseñado específicamente para el equipo de **5 integrantes** del reto OTP, proveyendo a cada integrante una interfaz clara, tipada y sin secretos en texto plano.

---

## 📁 Estructura del Módulo `motor-totp`

```text
motor-totp/
├── types.ts            # Contratos TypeScript (ParsedOtpUri, BiometricProof, NfcPhysicalKey, etc.)
├── base32.ts           # Codificador y decodificador Base32 bajo RFC 4648
├── uri-parser.ts       # Parser y Creador de URIs ("PARCE URY" / otpauth://)
├── rfc6238-engine.ts   # Motor matemático puro RFC 6238 (HMAC-SHA1/256/512, Truncation)
├── biometric-guard.ts  # Protección biométrica obligatoria (retos y verificación WebAuthn/Enclave)
├── nfc-key-manager.ts  # Gestión de llaves físicas NFC con contador monotónico anti-clonación
├── totp-engine.ts      # Clase unificada de alto nivel TotpEngine / MotorTotp
├── index.ts            # Punto de entrada público (exporta todo)
└── README.md           # Esta documentación técnica para los 5 integrantes
```

---

## 🔑 Capacidades Principales

1. **Parser de URIs (`parseOtpUri` / `TotpEngine.parseUri`):**
   - Extrae de manera segura el protocolo `otpauth:`, tipo (`totp` / `hotp`), etiqueta (`label`), cuenta (`account`), emisor (`issuer`), secreto Base32 (`secret`), algoritmo (`SHA1`, `SHA256`, `SHA512`), dígitos (`digits`), período (`period`) y contador (`counter`).
   - Normaliza caracteres URL-encoded (`%40` -> `@`, `%3A` -> `:`).

2. **Creador de URIs (`createOtpUri` / `TotpEngine.createUri`):**
   - Construye URIs estándar compatibles con Google Authenticator, Authy, 1Password y Bitwarden.

3. **Motor Criptográfico RFC 6238 (`Rfc6238Engine` / `TotpEngine`):**
   - Cumple al 100% con los vectores de prueba oficiales de **RFC 6238 Apéndice B** (SHA-1, SHA-256 y SHA-512).
   - Dynamic Truncation (RFC 4226).
   - Generación de secretos Base32 criptográficamente seguros (`randomBytes`).
   - Verificación con ventana temporal configurable (`window: 1` = ±30s).
   - Comparación en tiempo constante (`timingSafeEqual`) para prevenir ataques de temporización (timing attacks).
   - Prevención activa de ataques de repetición (`REPLAY_DETECTED` si `verifiedStep <= lastUsedStep`).

4. **Temporizador para UI (`getCountdown` / `getRemainingSeconds`):**
   - Retorna segundos restantes (`30` -> `0`) y porcentaje de progreso (`0%` -> `100%`) para barras de recarga visuales.

5. **Interoperabilidad Total:**
   - 100% compatible de forma cruzada con `otplib` y Google Authenticator.

6. **Protección Biométrica Obligatoria (`BiometricGuard`):**
   - Retos criptográficos de un solo uso con `userVerification: 'required'`.
   - Bloquea la verificación TOTP con `BIOMETRICS_REQUIRED` si `requireBiometrics: true` y no se valida la biometría.

7. **Soporte para Llaves Físicas NFC (`NfcKeyManager`):**
   - Registro y autenticación de llaves físicas (`YubiKey 5 NFC`, `Titan Security Key`, etc.) con `transports: ['nfc']`.
   - Prevención anti-clonación mediante contador monotónico estricto (`NFC_CLONE_DETECTED`).
   - Lectura de URIs `otpauth://` desde payloads NDEF (`NfcKeyManager.parseNdefOtpUri`).

8. **Vista de Primera Pantalla (`getFirstScreenView`):**
   - Entrega en un solo objeto todo lo que debe mostrarse en la primera pantalla del agregado de claves 2FA: QR/URI `otpauth://`, clave manual Base32, temporizador, estado de biometría obligatoria, llaves NFC vinculadas y checklist de activación.

---

## 👥 Guía Rápida para los 5 Integrantes del Equipo

### 👤 Integrante 1: Base de Datos (`src/db/`)
> **Responsabilidad:** Almacenar de forma persistente y segura el estado del usuario y mitigar repeticiones.

```typescript
import { TotpEngine } from '../motor-totp/index.js';

// 1. Obtener el paso actual para registrarlo o consultarlo
const currentStep = TotpEngine.getCurrentStep();

// 2. Al verificar un token exitoso, guarda 'verifiedStep' en 'last_used_step':
// UPDATE user_totp SET last_used_step = ? WHERE user_id = ?
```

---

### 👤 Integrante 2: Núcleo TOTP & Criptografía (`src/core/`)
> **Responsabilidad:** Enlazar el cifrado AES-256-GCM con el motor TOTP.

```typescript
import { TotpEngine, parseOtpUri } from '../motor-totp/index.js';
import { CryptoService } from './crypto.service.js';

// 1. Generar nuevo secreto en texto claro
const plainSecret = TotpEngine.generateSecret();

// 2. Cifrarlo antes de guardar en Base de Datos (Cero texto plano)
const encryptedSecret = CryptoService.encrypt(plainSecret);

// 3. Al verificar: descifrar secreto y llamar al motor
const decryptedSecret = CryptoService.decrypt(encryptedSecret);
const result = TotpEngine.verifyToken(token, decryptedSecret, {
  lastUsedStep: userRecord.lastUsedStep,
  window: 1,
});
```

---

### 👤 Integrante 3: API Backend REST (`src/api/`)
> **Responsabilidad:** Endpoints `/auth/2fa/setup` y `/auth/2fa/verify`.

```typescript
import { TotpEngine } from '../../motor-totp/index.js';

// Endpoint POST /auth/2fa/setup
const engine = new TotpEngine({ issuer: 'MiEmpresa' });
const setup = engine.setupTotp('alice@empresa.com');
// Retorna: setup.otpauthUrl, setup.manualEntryKey

// Endpoint POST /auth/2fa/verify
const verification = engine.verify(token, decryptedSecret, user.lastUsedStep);
if (!verification.valid) {
  if (verification.reason === 'REPLAY_DETECTED') {
    return res.status(409).json({ error: 'Token ya utilizado en esta ventana' });
  }
  return res.status(401).json({ error: 'Token inválido' });
}
```

---

### 👤 Integrante 4: Interfaz de Usuario y QR (`src/ui/`)
> **Responsabilidad:** Generación visual del código QR y temporizador dinámico.

```typescript
import { TotpEngine, parseOtpUri } from '../../motor-totp/index.js';
import QRCode from 'qrcode';

// 1. Convertir la URI generada por el motor en imagen QR Data URL
const qrDataUrl = await QRCode.toDataURL(setup.otpauthUrl);

// 2. Consultar el temporizador para animar la barra de expiración (30 segundos)
const { remainingSeconds, progress } = TotpEngine.getCountdown(30);
console.log(`Faltan ${remainingSeconds}s (${progress}% transcurrido)`);

// 3. Si el usuario ingresa una URI manual en la UI, parsearla:
const info = parseOtpUri(userInputUri);
console.log(info.account, info.issuer, info.secret);
```

---

### 👤 Integrante 5: Seguridad, QA y Testing (`tests/`)
> **Responsabilidad:** Pruebas unitarias, vectores matemáticos y ataques simulados.

```bash
# Ejecutar todas las pruebas con Vitest
npm test

# Ejecutar específicamente las pruebas del nuevo motor
npx vitest run tests/unit/motor-totp
```

---

## 🧪 Pruebas Automatizadas Incluidas

- `tests/unit/motor-totp-uri.test.ts`: Validación exhaustiva del parser y creador de URIs `otpauth://`.
- `tests/unit/motor-totp-rfc6238.test.ts`: Verificación de vectores oficiales RFC 6238 Apéndice B (SHA-1, SHA-256, SHA-512) y prevención de Replay Attacks.
- `tests/unit/motor-totp-engine.test.ts`: Flujo completo unificado, interoperabilidad con `otplib` y temporizadores de cuenta regresiva.
