import mysql, { type Pool, type PoolConnection, type ResultSetHeader, type RowDataPacket } from 'mysql2/promise';
import type { Client, InArgs, InStatement, ResultSet, Row, Transaction } from '@libsql/client';

const ISO_TIMESTAMP_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

function normalizeSqlForMysql(sql: string): string {
  return sql
    .replace(/\bINSERT\s+OR\s+REPLACE\s+INTO\b/gi, 'REPLACE INTO')
    .replace(/\bdatetime\(\s*'now'\s*\)/gi, 'CURRENT_TIMESTAMP');
}

function normalizeArgForMysql(val: unknown): unknown {
  if (val === undefined) return null;
  if (typeof val === 'string' && ISO_TIMESTAMP_REGEX.test(val)) {
    return val.slice(0, 19).replace('T', ' ');
  }
  return val;
}

function normalizeArgsForMysql(args?: InArgs): unknown[] {
  if (!args) return [];
  if (Array.isArray(args)) {
    return args.map(normalizeArgForMysql);
  }
  return Object.values(args).map(normalizeArgForMysql);
}

function toLibsqlResultSet(rows: unknown): ResultSet {
  if (Array.isArray(rows)) {
    const mappedRows = (rows as RowDataPacket[]).map((r) => ({ ...r }) as unknown as Row);
    return {
      columns: mappedRows.length > 0 ? Object.keys(mappedRows[0]) : [],
      columnTypes: [],
      rows: mappedRows,
      rowsAffected: 0,
      lastInsertRowid: undefined,
      toJSON: () => mappedRows,
    };
  }
  const header = rows as ResultSetHeader;
  return {
    columns: [],
    columnTypes: [],
    rows: [],
    rowsAffected: header.affectedRows ?? 0,
    lastInsertRowid: header.insertId ? BigInt(header.insertId) : undefined,
    toJSON: () => [],
  };
}

export interface MysqlConnectionConfig {
  host: string;
  port: number;
  user: string;
  password: string;
  database: string;
}

export function createMysqlLibsqlClient(config: MysqlConnectionConfig): Client {
  const pool: Pool = mysql.createPool({
    host: config.host,
    port: config.port,
    user: config.user,
    password: config.password,
    database: config.database,
    waitForConnections: true,
    connectionLimit: 10,
    dateStrings: true,
  });

  const executeOn = async (
    executor: Pick<Pool, 'query'> | Pick<PoolConnection, 'query'>,
    stmt: InStatement
  ): Promise<ResultSet> => {
    const rawSql = typeof stmt === 'string' ? stmt : stmt.sql;
    const rawArgs = typeof stmt === 'string' ? undefined : stmt.args;
    const sql = normalizeSqlForMysql(rawSql);
    const args = normalizeArgsForMysql(rawArgs);
    const [result] = await executor.query(sql, args);
    return toLibsqlResultSet(result);
  };

  const client = {
    protocol: 'mysql',
    closed: false,
    execute: (stmt: InStatement) => executeOn(pool, stmt),
    batch: async (stmts: InStatement[]) => {
      const conn = await pool.getConnection();
      try {
        await conn.beginTransaction();
        const results: ResultSet[] = [];
        for (const stmt of stmts) {
          results.push(await executeOn(conn, stmt));
        }
        await conn.commit();
        return results;
      } catch (err) {
        await conn.rollback();
        throw err;
      } finally {
        conn.release();
      }
    },
    transaction: async (): Promise<Transaction> => {
      const conn = await pool.getConnection();
      await conn.beginTransaction();
      let isClosed = false;

      const tx = {
        get closed() {
          return isClosed;
        },
        execute: (stmt: InStatement) => executeOn(conn, stmt),
        batch: async (stmts: InStatement[]) => {
          const results: ResultSet[] = [];
          for (const s of stmts) results.push(await executeOn(conn, s));
          return results;
        },
        executeMultiple: async () => {},
        commit: async () => {
          await conn.commit();
        },
        rollback: async () => {
          await conn.rollback();
        },
        close: () => {
          if (!isClosed) {
            isClosed = true;
            conn.release();
          }
        },
      };
      return tx as unknown as Transaction;
    },
    executeMultiple: async () => {},
    sync: async () => undefined,
    migrate: async () => [],
    reconnect: () => {},
    close: () => {
      if (!client.closed) {
        client.closed = true;
        void pool.end();
      }
    },
  };

  return client as unknown as Client;
}
