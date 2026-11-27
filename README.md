# Nombre del Proyecto: SOBERANIA 2FA

## Participantes
- Jose Herrera
- Luis Jimenez
- Hector Marulanda
- Jose Medina
- Eliel Serven

# Descripción del proyecto
# Alcance
# Requerimeintos del sistema
# Paso a paso de la Instalacion 
# Requerimientos 


# 🛡️ Sistema de Autenticación TOTP (2FA) en TypeScript — RFC 6238

> 💡 **Para el Equipo e Inteligencias Artificiales (Ahorro de Tokens y Regla de Actualización):**  
> - Antes de explorar el código fuente completo, consulta el directorio [`/instrucciones`](./instrucciones/00-LEEME-PRIMERO-IA.md) para conocer el estado del proyecto, roles, checklist del Mincyt y arquitectura.  
> - **Regla obligatoria:** Toda intervención debe leer `/instrucciones` primero y actualizar la bitácora con cada commit.  
> - Para hacer merge entre ramas sin conflictos, sigue la [Guía de Merge sin Conflictos](./instrucciones/06-GUIA-MERGE-Y-SINCRONIZACION-SIN-CONFLICTOS.md).

Sistema empresarial de autenticación en dos pasos (2FA) compatible con **Google Authenticator**, **Authy** y aplicaciones TOTP estándar bajo la especificación [RFC 6238](https://www.rfc-editor.org/info/rfc6238/).

---

## 🚀 Características Principales

- **Cero Secretos en Texto Plano:** Cifrado autenticado AES-256-GCM (`iv:authTag:ciphertext`) para todos los secretos almacenados.
- **Prevención de Ataques de Repetición (Anti-Replay):** Control de `lastUsedStep` para invalidar inmediatamente códigos ya utilizados dentro de la misma ventana temporal.
- **Ventana de Tolerancia Estricta:** Tolerancia de 1 paso (±30 segundos) para mitigar desfases de reloj sin degradar la seguridad.
- **Códigos de Respaldo de Emergencia:** Generación de 8 códigos de un solo uso en formato `XXXX-XXXX`, almacenados de forma segura con hash SHA-256.
- **Persistencia con libSQL / Turso:** Compatible de forma nativa tanto con archivos locales SQLite (`file:./data/totp.db`) como con bases de datos distribuidas en la nube con Turso (`libsql://...`).
- **Generación de Códigos QR:** Renderizado automático de QR Data URLs para escaneo directo desde dispositivos móviles.
- **Rate Limiting:** Protección anti-fuerza bruta en los endpoints de verificación.
- **Dashboard Web Interactivo:** Interfaz reactiva para configuración, escaneo QR, verificación de login, simulación de replay attack y canje de códigos de respaldo.

---

## 🛠️ Stack Tecnológico

| Capa | Tecnología | Propósito |
| :--- | :--- | :--- |
| **Lenguaje** | TypeScript / Node.js LTS | Tipado estricto y contratos compartidos |
| **Protocolo TOTP** | `otplib` | Generación de secretos Base32, URIs `otpauth://` y verificación |
| **Criptografía** | Node.js `crypto` | Cifrado AES-256-GCM y hashing SHA-256 |
| **Base de Datos** | `@libsql/client` (Turso / SQLite) | Persistencia local y remota |
| **Generación QR** | `qrcode` | Renderizado de imágenes QR en Data URL |
| **Testing** | `vitest` | Pruebas unitarias y de integración de extremo a extremo |

---

## 📁 Estructura del Proyecto

```text
totp-2fa-system/
├── src/
│   ├── types/                  # Contratos TypeScript compartidos
│   │   └── auth.types.ts
│   ├── db/                     # Módulo 1: Base de Datos (libSQL / Turso)
│   │   ├── client.ts
│   │   ├── schema.sql
│   │   └── totp.repository.ts
│   ├── core/                   # Módulo 2: Núcleo TOTP y Criptografía
│   │   ├── crypto.service.ts
│   │   └── totp.service.ts
│   ├── api/                    # Módulo 3: Endpoints REST y Middlewares
│   │   ├── routes/
│   │   │   └── two-factor.routes.ts
│   │   ├── middleware/
│   │   │   └── rate-limit.middleware.ts
│   │   └── server.ts
│   └── ui/                     # Módulo 4: Interfaz de Usuario y QR
│       ├── services/
│       │   └── qr.service.ts
│       └── index.html
├── tests/                      # Módulo 5: Seguridad, Unitarias e Integración
│   ├── unit/
│   │   ├── crypto.service.test.ts
│   │   ├── totp.service.test.ts
│   │   └── rate-limit.test.ts
│   └── integration/
│       ├── database.test.ts
│       └── full-flow.test.ts
├── docs/                       # Guías de integración por módulo
│   ├── 01-modulo-base-de-datos.md
│   ├── 02-modulo-nucleo-totp.md
│   ├── 03-modulo-api-backend.md
│   ├── 04-modulo-interfaz-usuario.md
│   └── 05-modulo-seguridad-qa.md
├── .env.example
├── package.json
└── tsconfig.json
```

---

## ⚡ Instalación y Ejecución

### 1. Prerrequisitos
- Node.js LTS (v20 o v22)
- npm v9+

### 2. Instalación de dependencias
```bash
npm install
```

### 3. Configuración del entorno
```bash
cp .env.example .env
```
Parámetros en `.env`:
- `PORT`: Puerto HTTP (por defecto `3000`).
- `APP_ISSUER`: Nombre de la aplicación visible en Google Authenticator (ej. `MiAplicacion`).
- `TURSO_DATABASE_URL`: Ruta a la base de datos (por defecto `file:./data/totp.db`).
- `TOTP_ENCRYPTION_KEY`: Clave hexadecimal de 64 caracteres (32 bytes) para AES-256-GCM.

### 4. Modo Desarrollo
```bash
npm run dev
```
Abre tu navegador en [http://localhost:3000](http://localhost:3000) para acceder al panel visual de 2FA.

### 5. Compilación y Pruebas
```bash
# Verificación estricta de TypeScript
npm run build

# Ejecutar suite de pruebas unitarias e integración (19 tests)
npm test
```

---

## 📡 Endpoints de la API REST

| Método | Endpoint | Descripción |
| :--- | :--- | :--- |
| `POST` | `/auth/2fa/setup` | Genera secreto, QR y códigos de respaldo (estado pendiente) |
| `POST` | `/auth/2fa/verify-setup` | Valida el primer token y activa formalmente el 2FA |
| `POST` | `/auth/2fa/verify` | Valida un token TOTP en el inicio de sesión (con protección anti-replay) |
| `POST` | `/auth/2fa/verify-backup` | Canjea un código de respaldo de un solo uso |
| `GET`  | `/auth/2fa/status?userId=...` | Consulta el estado del segundo factor de un usuario |
