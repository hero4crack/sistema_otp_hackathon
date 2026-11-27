# 🗄️ Módulo 1: Base de Datos (libSQL / Turso)

**Responsable:** Integrante 1  
**Módulos Clave:**
- `src/db/client.ts`
- `src/db/schema.sql`
- `src/db/totp.repository.ts`

---

## 🎯 Responsabilidades del Módulo

1. **Conexión libSQL / Turso:**
   - Proveer cliente de base de datos desacoplado compatible con SQLite local (`file:./data/totp.db` o `:memory:`) y Turso Cloud (`libsql://...`).
   - Gestión automática de directorio local para bases de datos SQLite en disco.
   - Activación de `WAL` mode y `busy_timeout` para evitar bloqueos concurrentes.

2. **Esquema Relacional DDL (`src/db/schema.sql`):**
   - Tabla `user_totp`: Almacena `user_id`, `encrypted_secret`, `is_enabled`, `last_used_step`, `created_at`, `updated_at`.
   - Tabla `backup_codes`: Almacena códigos de respaldo con clave foránea en cascada `ON DELETE CASCADE`.
   - Índices de alto rendimiento en `user_id` y estado de activación.

3. **Repositorio `TotpRepository`:**
   - `saveUserTotp(record: UserTotpRecord): Promise<void>`
   - `getUserTotp(userId: string): Promise<UserTotpRecord | null>`
   - `enableTotp(userId: string): Promise<boolean>`
   - `disableTotp(userId: string): Promise<boolean>`
   - `updateLastUsedStep(userId: string, step: number): Promise<void>`
   - `saveBackupCodes(codes: BackupCodeRecord[]): Promise<void>`
   - `getBackupCodes(userId: string): Promise<BackupCodeRecord[]>`
   - `consumeBackupCode(userId: string, codeHash: string): Promise<boolean>`
   - `deleteUserTotp(userId: string): Promise<boolean>`
