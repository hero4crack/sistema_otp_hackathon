import { createClient } from '@libsql/client';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import 'dotenv/config';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const TURSO_URL =
  process.env.TURSO_DATABASE_URL || 'libsql://soberania-herrejose.aws-ap-northeast-1.turso.io';
const TURSO_TOKEN = process.env.KEY_TURSO || process.env.TURSO_AUTH_TOKEN;

function splitSqlStatements(sql: string): string[] {
  return sql
    .replace(/--.*$/gm, '')
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

async function main(): Promise<void> {
  if (!TURSO_TOKEN) {
    console.error(
      'Error: La variable de entorno KEY_TURSO no está definida. Exporta KEY_TURSO antes de ejecutar la migración.'
    );
    process.exit(1);
  }

  const client = createClient({
    url: TURSO_URL,
    authToken: TURSO_TOKEN,
  });

  try {
    const schemaSql = readFileSync(join(__dirname, '../src/db/schema.sql'), 'utf-8');
    const seedSql = readFileSync(join(__dirname, '../src/db/turso-seed.sql'), 'utf-8');

    const schemaStatements = splitSqlStatements(schemaSql);
    const seedStatements = splitSqlStatements(seedSql);

    console.log(`Conectando a Turso: ${TURSO_URL}`);
    console.log(`Ejecutando ${schemaStatements.length} sentencias de esquema...`);
    for (const stmt of schemaStatements) {
      await client.execute(stmt);
    }

    console.log(`Ejecutando ${seedStatements.length} sentencias de datos iniciales...`);
    for (const stmt of seedStatements) {
      await client.execute(stmt);
    }

    const tables = [
      'institutions',
      'users',
      'user_totp',
      'backup_codes',
      'audit_logs',
      'sessions',
      'pending_registrations',
      'revoked_tokens',
      'revoked_users',
      'biometric_credentials',
      'biometric_challenges',
      'nfc_keys',
      'nfc_challenges',
    ];

    console.log('Verificación de tablas en Turso:');
    for (const table of tables) {
      const res = await client.execute(`SELECT COUNT(*) AS count FROM ${table}`);
      console.log(`  - ${table}: ${res.rows[0]?.count ?? 0} registros`);
    }

    console.log('Migración a Turso completada exitosamente.');
  } finally {
    client.close();
  }
}

main().catch((err) => {
  console.error('Error durante la migración a Turso:', err);
  process.exit(1);
});
