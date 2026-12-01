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
let pgClient = null;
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

async function init() {
  if (config.databaseUrl && config.databaseUrl.startsWith('postgres')) {
    driver = 'pg';
    const { Pool } = require('pg');
    pgPool = new Pool({ connectionString: config.databaseUrl, max: 10, ssl: config.isProd ? { rejectUnauthorized: false } : false });
    pgClient = await pgPool.connect();
    await runMigrationsPg();
    console.log('[db] connected to PostgreSQL');
  } else {
    driver = 'sqlite';
    const Database = require('better-sqlite3');
    const fs = require('fs');
    fs.mkdirSync(require('path').dirname(config.sqlitePath), { recursive: true });
    sqlite = new Database(config.sqlitePath);
    sqlite.pragma('journal_mode = WAL');
    sqlite.pragma('foreign_keys = ON');
    runMigrationsSqlite();
    console.log('[db] connected to SQLite at ' + config.sqlitePath);
  }
}

async function query(sql, params = []) {
  if (driver === 'pg') {
    const res = await pgPool.query(rewriteForPg(sql), params.map(p => (p === undefined ? null : p)));
    return res.rows.map(normalizeRow);
  }
  const stmt = sqlite.prepare(sql);
  const isSelect = /^\s*(select|pragma|with)/i.test(sql);
  if (isSelect) return stmt.all(...normalizeParams(params)).map(normalizeRow);
  const info = stmt.run(...normalizeParams(params));
  return { lastID: info.lastInsertRowid, changes: info.changes };
}

async function queryOne(sql, params = []) {
  if (driver === 'pg') {
    const res = await pgPool.query(rewriteForPg(sql), params.map(p => (p === undefined ? null : p)));
    return res.rows[0] ? normalizeRow(res.rows[0]) : null;
  }
  const rows = sqlite.prepare(sql).all(...normalizeParams(params)).map(normalizeRow);
  return rows[0] || null;
}

async function tx(fn) {
  if (driver === 'pg') {
    const client = await pgPool.connect();
    try {
      await client.query('BEGIN');
      const res = await fn({
        query: async (sql, params = []) => {
          const r = await client.query(rewriteForPg(sql), params.map(p => (p === undefined ? null : p)));
          return r.rows.map(normalizeRow);
        },
        queryOne: async (sql, params = []) => {
          const r = await client.query(rewriteForPg(sql), params.map(p => (p === undefined ? null : p)));
          return r.rows[0] ? normalizeRow(r.rows[0]) : null;
        },
      });
      await client.query('COMMIT');
      return res;
    } catch (e) {
      await client.query('ROLLBACK');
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

async function runMigrationsPg() {
  const fs = require('fs');
  const path = require('path');
  const file = path.join(__dirname, 'schema.postgres.sql');
  await pgPool.query(fs.readFileSync(file, 'utf8'));
}

module.exports = { init, query, queryOne, tx, isPg, get driver() { return driver; } };
