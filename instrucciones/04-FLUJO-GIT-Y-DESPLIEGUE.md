# 🌿 GUÍA DE FLUJO GIT, COMANDOS Y COLABORACIÓN

Esta guía asegura que todo el equipo pueda sincronizar el repositorio sin sufrir conflictos de mezcla (merge conflicts).

---

## 🌳 Política de Ramas

- **`main`**: Rama de producción estable. Contiene el código probado y la documentación oficial para todo el equipo.
- **`desarrollo`**: Rama de integración grupal general.
- **`herrera`**: **Rama de trabajo activa dedicada.** Cualquier desarrollo realizado en esta sesión se confirma y sube a esta rama de forma continua, evitando pisar el código de otros integrantes.

---

## 📥 ¿Cómo debe sincronizar el equipo el repositorio?

Cualquier integrante del equipo que desee descargar la última versión y las instrucciones actualizadas debe ejecutar:

```bash
# 1. Obtener los últimos cambios del servidor remoto
git fetch origin

# 2. Situarse en la rama main (o su rama de trabajo)
git checkout main

# 3. Traer los cambios limpios
git pull origin main
```

Si desean revisar o basarse en el trabajo desarrollado en la rama `herrera`:
```bash
git checkout herrera
git pull origin herrera
```

---

## ⚡ Comandos de Desarrollo y Validación

```bash
# Instalar dependencias
npm install

# Ejecutar la suite completa de pruebas automatizadas (45 tests)
npm test

# Ejecutar las pruebas del motor TOTP matemático desacoplado
npx vitest run tests/unit/motor-totp

# Iniciar servidor en modo desarrollo
npm run dev

# Verificar compilación TypeScript sin emitir código
npm run build
```

---

## 🛡️ Política de Secretos y Variables de Entorno (`.env`)

- El archivo `.env` está en `.gitignore` y **NUNCA debe ser commiteado al repositorio**.
- Para nuevos despliegues, copiar el archivo de ejemplo:
  ```bash
  cp .env.example .env
  ```
- Variables clave:
  * `PORT`: Puerto HTTP (por defecto `3000`).
  * `APP_ISSUER`: Nombre institucional que aparecerá en el autenticador móvil (ej. `Soberania2FA`).
  * `TURSO_DATABASE_URL`: Ruta local a la base SQLite (`file:./data/totp.db`).
  * `TOTP_ENCRYPTION_KEY`: Clave maestra de 64 caracteres hex (32 bytes) para AES-256-GCM.
