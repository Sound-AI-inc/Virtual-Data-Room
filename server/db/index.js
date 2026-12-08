'use strict';
/**
 * Database adapter.
 *
 * The app is written against a small promise-based query interface so the
 * storage engine can be replaced without rewriting the application:
 *   - PostgreSQL when DATABASE_URL starts with postgres://  (production)
 *   - SQLite (better-sqlite3) otherwise                     (dev / single node)
 *
 * All SQL in this codebase uses `?` placeholders; the pg driver rewrites them
 * to $1..$n. Boolean values are normalized to true/false on read for sqlite.
 */
const config = require('../config');

let driver = null; // 'sqlite' | 'pg'
let sqlite = null;
let pgPool = null;

function isPg() { return driver === 'pg'; }

function rewriteForPg(sql) {
  let i = 0;
  return sql.replace(/\?/g, () => `$${++i}`);
}

function normalizeParams(params) {
  return (params || []).map(p => {
    if (typeof p === 'boolean') return p ? 1 : 0; // sqlite has no boolean
    if (p === undefined) return null;
    return p;
  });
}

function normalizeRow(row) {
  if (!row) return row;
  for (const k of Object.keys(row)) {
    if (row[k] === 1 && /^(is_|must_|enabled|active|verified|revoked|deleted|require)/i.test(k)) row[k] = true;
    else if (row[k] === 0 && /^(is_|must_|enabled|active|verified|revoked|deleted|require)/i.test(k)) row[k] = false;
  }
  return row;
}

async function init(seed) {
  if (config.databaseUrl) {
    driver = 'pg';
    const { Pool } = require('pg');
    const schema = config.databaseSchema && `"${config.databaseSchema}"`;
    pgPool = new Pool({
      connectionString: config.databaseUrl,
      max: 5,
      connectionTimeoutMillis: 5000,
      onConnect: schema ? client => client.query('SET search_path TO ' + schema) : undefined,
    });
    pgPool.on('error', error => console.error('[db] idle PostgreSQL connection failed:', error.code || error.name));
    try {
      await tx(async conn => {
        await conn.query('SELECT pg_advisory_xact_lock(76538421)');
        if (schema) await conn.query('CREATE SCHEMA IF NOT EXISTS ' + schema);
        await runMigrationsPg(conn);
        await seed(conn);
      });
    } catch (error) {
      await pgPool.end();
      throw error;
    }
    console.log('[db] connected to PostgreSQL');
  } else {
    driver = 'sqlite';
    const Database = require('better-sqlite3');
    const fs = require('fs');
    fs.mkdirSync(require('path').dirname(config.sqlitePath), { recursive: true });
    sqlite = new Database(config.sqlitePath);
    try {
      sqlite.pragma('journal_mode = WAL');
      sqlite.pragma('foreign_keys = ON');
      runMigrationsSqlite();
      await tx(seed);
    } catch (error) {
      sqlite.close();
      throw error;
    }
    console.log('[db] connected to SQLite at ' + config.sqlitePath);
  }
}

async function pgQuery(executor, sql, params = []) {
  const result = await executor.query(rewriteForPg(sql), params);
  if (Array.isArray(result)) return []; // Multi-statement schema SQL.
  return result.rows.map(normalizeRow);
}

async function query(sql, params = []) {
  if (isPg()) return pgQuery(pgPool, sql, params);
  const stmt = sqlite.prepare(sql);
  const isSelect = /^\s*(select|pragma|with)/i.test(sql);
  if (isSelect) return stmt.all(...normalizeParams(params)).map(normalizeRow);
  const info = stmt.run(...normalizeParams(params));
  return { lastID: info.lastInsertRowid, changes: info.changes };
}

async function queryOne(sql, params = []) {
  if (isPg()) return (await pgQuery(pgPool, sql, params))[0] || null;
  return normalizeRow(sqlite.prepare(sql).get(...normalizeParams(params))) || null;
}

async function tx(fn) {
  if (driver === 'pg') {
    const client = await pgPool.connect();
    try {
      await client.query('BEGIN');
      const res = await fn({
        query: (sql, params) => pgQuery(client, sql, params),
        queryOne: async (sql, params) => (await pgQuery(client, sql, params))[0] || null,
      });
      await client.query('COMMIT');
      return res;
    } catch (e) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        console.error('[db] PostgreSQL rollback failed:', rollbackError.code || rollbackError.name);
      }
      throw e;
    } finally {
      client.release();
    }
  }
  sqlite.exec('BEGIN');
  try {
    const res = await fn({ query, queryOne });
    sqlite.exec('COMMIT');
    return res;
  } catch (e) {
    sqlite.exec('ROLLBACK');
    throw e;
  }
}

/* ------------------------------ migrations ------------------------------ */

function runMigrationsSqlite() {
  const fs = require('fs');
  const path = require('path');
  const file = path.join(__dirname, 'schema.sqlite.sql');
  sqlite.exec(fs.readFileSync(file, 'utf8'));
}

async function runMigrationsPg(conn) {
  const fs = require('fs');
  const path = require('path');
  const file = path.join(__dirname, 'schema.postgres.sql');
  await conn.query(fs.readFileSync(file, 'utf8'));
}

module.exports = { init, query, queryOne, tx, isPg, get driver() { return driver; } };
