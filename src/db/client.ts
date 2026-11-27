import { createClient, type Client } from '@libsql/client';
import { readFileSync, existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, isAbsolute } from 'node:path';
import 'dotenv/config';

let dbInstance: Client | null = null;

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export function getDatabaseUrl(): string {
  return process.env.TURSO_DATABASE_URL || 'file:./data/totp.db';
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

export function getDbClient(customUrl?: string, customAuthToken?: string): Client {
  if (!customUrl && !customAuthToken && dbInstance) {
    return dbInstance;
  }

  const url = customUrl || getDatabaseUrl();
  const authToken = customAuthToken || process.env.TURSO_AUTH_TOKEN || undefined;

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

  const schemaPath = join(__dirname, 'schema.sql');
  if (existsSync(schemaPath)) {
    const rawSql = readFileSync(schemaPath, 'utf-8');
    const cleanSql = rawSql.replace(/--.*$/gm, '');
    const statements = cleanSql
      .split(';')
      .map((st) => st.trim())
      .filter((st) => st.length > 0);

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

  return db;
}
