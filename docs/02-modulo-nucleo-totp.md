# ⚙️ Módulo 2: Núcleo TOTP y Criptografía

**Responsable:** Integrante 2  
**Módulos Clave:**
- `src/core/crypto.service.ts`
- `src/core/totp.service.ts`

---

## 🎯 Responsabilidades del Módulo

1. **Criptografía AES-256-GCM (`CryptoService`):**
   - Cifrado autenticado de secretos TOTP en formato estricto `iv:authTag:ciphertext` en Base64.
   - Derivación y validación de la clave maestra `TOTP_ENCRYPTION_KEY` de 32 bytes (64 caracteres hex).
   - Descifrado seguro con validación estricta de `authTag` para detectar cualquier manipulación o corrupción.
   - Hashing SHA-256 normalizado para códigos de respaldo de emergencia (`hashBackupCode`).
   - Generador de códigos de un solo uso en formato `XXXX-XXXX`.

2. **Servicio TOTP bajo RFC 6238 (`TotpService`):**
   - Generación de secretos aleatorios compatibles con Base32 (`otplib`).
   - Generación de URIs estándar `otpauth://totp/...` para Google Authenticator.
   - Configuración estricta de ventana temporal (`window: 1`, paso de 30 segundos, 6 dígitos).
   - Detección y prevención activa de **Replay Attacks**: cálculo del paso verificado contra `lastUsedStep`.
