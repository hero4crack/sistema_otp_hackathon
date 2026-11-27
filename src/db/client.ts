import { createClient, type Client } from '@libsql/client';
import { readFileSync, existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, isAbsolute } from 'node:path';
import 'dotenv/config';
import { createMysqlLibsqlClient } from './mysql-adapter.js';

let dbInstance: Client | null = null;

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const DEFAULT_TURSO_URL = 'libsql://soberania-herrejose.aws-ap-northeast-1.turso.io';

export function getDatabaseUrl(): string {
  if (process.env.TURSO_DATABASE_URL) {
    return process.env.TURSO_DATABASE_URL;
  }
  if (process.env.KEY_TURSO && process.env.VITEST !== 'true') {
    return DEFAULT_TURSO_URL;
  }
  if (process.env.VERCEL) {
    return 'file:/tmp/totp.db';
  }
  return 'file:./data/totp.db';
}

/**
 * Crea un cliente SQLite en memoria completamente aislado de la instancia global
 * para ejecuciones efímeras del simulador y pruebas de integración.
 */
export function createIsolatedMemoryClient(): Client {
  return createClient({
    url: 'file::memory:',
  });
}

export function isMysqlEnabled(): boolean {
  if (process.env.VITEST === 'true' && process.env.TEST_MYSQL !== 'true') {
    return false;
  }
  if (process.env.KEY_TURSO || process.env.TURSO_DATABASE_URL?.trim().toLowerCase().startsWith('libsql://')) {
    return false;
  }
  const driver = process.env.DB_DRIVER?.trim().toLowerCase();
  const url = (process.env.DATABASE_URL || process.env.TURSO_DATABASE_URL || '').trim().toLowerCase();
  return driver === 'mysql' || url.startsWith('mysql://');
}

export function getDbClient(customUrl?: string, customAuthToken?: string): Client {
  if (!customUrl && !customAuthToken && dbInstance) {
    return dbInstance;
  }

  if (!customUrl && !customAuthToken && isMysqlEnabled()) {
    const client = createMysqlLibsqlClient({
      host: process.env.MYSQL_HOST || '127.0.0.1',
      port: Number(process.env.MYSQL_PORT) || 3306,
      user: process.env.MYSQL_USER || 'admin',
      password: process.env.MYSQL_PASSWORD || '12345678',
      database: process.env.MYSQL_DATABASE || 'reto_otp',
    });
    dbInstance = client;
    return client;
  }

  const url = customUrl || getDatabaseUrl();
  const authToken =
    customAuthToken || process.env.KEY_TURSO || process.env.TURSO_AUTH_TOKEN || undefined;

  // Si es un archivo local relativo, asegurar que el directorio exista
  if (url.startsWith('file:')) {
    const filePath = url.replace(/^file:/, '');
    if (filePath !== ':memory:') {
      const fullPath = isAbsolute(filePath) ? filePath : join(process.cwd(), filePath);
      const dir = dirname(fullPath);
      if (!existsSync(dir)) {
        mkdirSync(dir, { recursive: true });
      }
    }
  }

  const client = createClient({
    url,
    authToken,
  });

  if (!customUrl && !customAuthToken) {
    dbInstance = client;
  }

  return client;
}

export function closeDbClient(): void {
  if (dbInstance) {
    try {
      dbInstance.close();
    } catch {
      // Ignorar errores en cierre
    }
    dbInstance = null;
  }
}

export async function initializeDatabase(client?: Client): Promise<Client> {
  const db = client || getDbClient();

  if ((db as unknown as { protocol?: string }).protocol === 'mysql') {
    await initializeMysqlSchema(db);
    return db;
  }

  const dbUrl = getDatabaseUrl();
  const isRemoteLibsql =
    !client && (dbUrl.startsWith('libsql://') || dbUrl.startsWith('https://'));

  if (isRemoteLibsql) {
    // Verificación rápida en 1-2 consultas para evitar recrear tablas en cada cold start de Vercel
    try {
      await db.execute('SELECT 1 FROM institutions LIMIT 1');
      await db.execute('SELECT institution_id, is_active FROM users LIMIT 1');
      await db.execute('SELECT institution_id, auth_method FROM sessions LIMIT 1');
      return db;
    } catch {
      // Continuar con inicialización/migración del esquema en Turso
    }
  } else {
    // Optimización de concurrencia, integridad referencial y tolerancia a locks para SQLite local
    const pragmas = [
      'PRAGMA journal_mode = WAL',
      'PRAGMA synchronous = NORMAL',
      'PRAGMA busy_timeout = 5000',
      'PRAGMA foreign_keys = ON',
    ];
    for (const pragma of pragmas) {
      try {
        await db.execute(pragma);
      } catch {
        // Los pragmas locales no aplican en conexiones HTTP remotas a Turso
      }
    }
  }

  // Migraciones seguras para bases de datos SQLite/Turso existentes antes de crear índices
  const preIndexMigrations = [
    `ALTER TABLE users ADD COLUMN institution_id TEXT NOT NULL DEFAULT 'inst_default'`,
    `ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1`,
    `ALTER TABLE sessions ADD COLUMN institution_id TEXT NOT NULL DEFAULT 'inst_default'`,
    `ALTER TABLE sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'totp'`,
    `ALTER TABLE biometric_credentials ADD COLUMN sign_count INTEGER NOT NULL DEFAULT 0`,
  ];
  for (const migration of preIndexMigrations) {
    try {
      await db.execute(migration);
    } catch {
      // La tabla aún no existe o la columna ya existe
    }
  }

  const localSchemaPath = join(__dirname, 'schema.sql');
  const cwdSchemaPath = join(process.cwd(), 'src/db/schema.sql');
  const schemaPath = existsSync(localSchemaPath) ? localSchemaPath : cwdSchemaPath;
  if (existsSync(schemaPath)) {
    const rawSql = readFileSync(schemaPath, 'utf-8');
    const cleanSql = rawSql.replace(/--.*$/gm, '');
    const statements = cleanSql
      .split(';')
      .map((st) => st.trim())
      .filter((st) => st.length > 0);

    if (isRemoteLibsql) {
      await db.batch(statements, 'write');
    } else {
      for (const statement of statements) {
        for (let attempt = 0; attempt < 6; attempt++) {
          try {
            await db.execute(statement);
            break;
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (msg.includes('SQLITE_BUSY') && attempt < 5) {
              await new Promise((resolve) => setTimeout(resolve, 30 * (attempt + 1)));
              continue;
            }
            throw err;
          }
        }
      }
    }
  }

  return db;
}

async function initializeMysqlSchema(db: Client): Promise<void> {
  const statements = [
    `CREATE TABLE IF NOT EXISTS audit_logs (
      id VARCHAR(64) PRIMARY KEY,
      user_hash VARCHAR(64) NOT NULL,
      ip_hash VARCHAR(64) NOT NULL,
      endpoint VARCHAR(128) NOT NULL,
      outcome VARCHAR(64) NOT NULL,
      risk_level VARCHAR(32) NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS revoked_tokens (
      jti VARCHAR(128) PRIMARY KEY,
      user_hash VARCHAR(64) NOT NULL,
      reason VARCHAR(128) NOT NULL,
      revoked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      expires_at VARCHAR(64) NULL
    )`,
    `CREATE TABLE IF NOT EXISTS revoked_users (
      user_hash VARCHAR(64) PRIMARY KEY,
      revoked_before_epoch BIGINT NOT NULL,
      reason VARCHAR(128) NOT NULL,
      updated_at VARCHAR(64) NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS nfc_keys (
      id VARCHAR(64) PRIMARY KEY,
      user_id VARCHAR(64) NOT NULL,
      name VARCHAR(128) NOT NULL,
      nfc_uid VARCHAR(64) NOT NULL,
      credential_id VARCHAR(255) NOT NULL,
      public_key_pem TEXT NOT NULL,
      counter BIGINT NOT NULL DEFAULT 0,
      transports VARCHAR(255) NOT NULL,
      created_at VARCHAR(64) NOT NULL,
      last_used_at VARCHAR(64) NULL
    )`,
    `CREATE TABLE IF NOT EXISTS nfc_challenges (
      challenge_id VARCHAR(128) PRIMARY KEY,
      user_id VARCHAR(64) NOT NULL,
      nonce VARCHAR(255) NOT NULL,
      allow_credential_ids TEXT NOT NULL,
      transports VARCHAR(255) NOT NULL,
      user_verification VARCHAR(32) NOT NULL,
      created_at BIGINT NOT NULL,
      expires_at BIGINT NOT NULL
    )`,
    `INSERT IGNORE INTO institutions (id, rif, name, rp_id, is_active)
     VALUES ('inst_default', 'G-00000000-0', 'Institución Local', 'localhost', 1)`,
  ];

  for (const sql of statements) {
    await db.execute(sql);
  }

  // Asegurar default en users/sessions.institution_id y liberar FK en user_totp/backup_codes para registros pendientes
  const optionalAlters = [
    `ALTER TABLE users MODIFY COLUMN institution_id VARCHAR(64) NOT NULL DEFAULT 'inst_default'`,
    `ALTER TABLE sessions MODIFY COLUMN institution_id VARCHAR(64) NOT NULL DEFAULT 'inst_default'`,
    `ALTER TABLE user_totp DROP FOREIGN KEY user_totp_ibfk_1`,
    `ALTER TABLE backup_codes DROP FOREIGN KEY backup_codes_ibfk_1`,
  ];
  for (const sql of optionalAlters) {
    try {
      await db.execute(sql);
    } catch {
      // Ignorar si ya fue aplicado
    }
  }
}
