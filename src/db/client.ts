import { createClient, type Client } from '@libsql/client';
import { readFileSync, existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, isAbsolute } from 'node:path';
import 'dotenv/config';

let dbInstance: Client | null = null;

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export function getDatabaseUrl(): string {
  if (process.env.TURSO_DATABASE_URL) {
    return process.env.TURSO_DATABASE_URL;
  }
  // En Vercel el sistema de archivos del proyecto es de solo lectura; usar /tmp como fallback efímero
  if (process.env.VERCEL) {
    return 'file:/tmp/totp.db';
  }
  return 'file:./data/totp.db';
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

  // Optimización de concurrencia para SQLite local
  try {
    await db.execute('PRAGMA journal_mode = WAL');
    await db.execute('PRAGMA busy_timeout = 5000');
  } catch {
    // Los pragmas no aplican en conexiones HTTP remotas a Turso
  }

  const schemaCandidates = [
    join(__dirname, 'schema.sql'),
    join(process.cwd(), 'src', 'db', 'schema.sql'),
  ];
  const schemaPath = schemaCandidates.find((candidate) => existsSync(candidate));
  if (schemaPath) {
    const rawSql = readFileSync(schemaPath, 'utf-8');
    const cleanSql = rawSql.replace(/--.*$/gm, '');
    const statements = cleanSql
      .split(';')
      .map((st) => st.trim())
      .filter((st) => st.length > 0);

    for (const statement of statements) {
      await db.execute(statement);
    }
  }

  return db;
}
