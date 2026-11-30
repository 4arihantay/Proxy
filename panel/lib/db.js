'use strict';

// SQLite storage (node:sqlite, no external packages).
// SQLite is the source of truth for filter lists, entries, adapter mappings,
// gateways, sessions, audit trail and backups metadata. The .txt files in Sites/
// are regenerated exports of the lists table.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

let db = null;
let dbPath = '';
let transactionDepth = 0;
let savepointId = 0;

function open(dir) {
  fs.mkdirSync(dir, { recursive: true });
  dbPath = path.resolve(dir, 'atproxy.db');
  db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  db.exec('PRAGMA busy_timeout = 5000');
  try {
    migrate();
  } catch (err) {
    try { db.close(); } catch (closeErr) { /* preserve migration failure */ }
    db = null;
    throw err;
  }
  return db;
}

function transaction(fn) {
  if (typeof fn !== 'function') throw new TypeError('Transaction callback is required');
  if (transactionDepth) {
    const name = 'atproxy_sp_' + (++savepointId);
    handle().exec('SAVEPOINT ' + name);
    transactionDepth += 1;
    try {
      const result = fn();
      if (result && typeof result.then === 'function') throw new Error('Transactions must be synchronous');
      handle().exec('RELEASE SAVEPOINT ' + name);
      return result;
    } catch (err) {
      handle().exec('ROLLBACK TO SAVEPOINT ' + name);
      handle().exec('RELEASE SAVEPOINT ' + name);
      throw err;
    } finally {
      transactionDepth -= 1;
    }
  }
  handle().exec('BEGIN IMMEDIATE');
  transactionDepth += 1;
  try {
    const result = fn();
    if (result && typeof result.then === 'function') throw new Error('Transactions must be synchronous');
    handle().exec('COMMIT');
    return result;
  } catch (err) {
    try { handle().exec('ROLLBACK'); } catch (rollbackErr) { /* preserve original failure */ }
    throw err;
  } finally {
    transactionDepth -= 1;
  }
}

function tokenHash(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function opaqueSessionId() {
  return 'sess_' + crypto.randomBytes(18).toString('base64url');
}

function handle() {
  if (!db) throw new Error('Database is not open');
  return db;
}

const REQUIRED_TABLE_COLUMNS = {
  schema_meta: ['key', 'version'],
  settings: ['key', 'value'],
  lists: ['id', 'name', 'file', 'created_at', 'updated_at'],
  entries: ['id', 'list_id', 'value', 'normalized', 'kind', 'created_at'],
  adapters: ['filter_key', 'adapter', 'ip', 'previous_ip', 'updated_at'],
  sessions: ['token_hash', 'id', 'created_at', 'expires_at', 'ip', 'user_agent'],
  audit: ['id', 'ts', 'actor', 'action', 'target', 'detail'],
  backups: ['id', 'ts', 'file', 'target', 'reason', 'size'],
  attempts: ['ip', 'fails', 'locked_until', 'last_ts'],
  gateways: [
    'id', 'name', 'type', 'enabled', 'bind_ip', 'interface_index',
    'upstream_addr', 'username', 'password', 'lists', 'domains',
    'failover_direct', 'priority', 'created_at', 'updated_at'
  ],
  web_filters: [
    'id', 'name', 'mode', 'lists', 'blocked_lists', 'domains', 'wildcards',
    'blocked_domains', 'blocked_wildcards', 'cache_domains', 'cache_wildcards',
    'cache_ttl', 'cache_burst_ttl', 'cache_session_ttl', 'auto_lease',
    'outgoing_ip', 'interface_index', 'gateway_id', 'egress_pool_id', 'created_at', 'updated_at'
  ],
  egress_pools: [
    'id', 'name', 'strategy', 'enabled', 'members', 'created_at', 'updated_at'
  ],
  accounts: [
    'id', 'username', 'password_hash', 'ip_low', 'ip_high', 'networks', 'web_filter_id', 'web_filter_ids',
    'outgoing_ip', 'gateway_id', 'egress_pool_id', 'allowed_ports', 'allow_http', 'allow_socks', 'enabled', 'created_at', 'updated_at'
  ]
};

// Validate the final schema unconditionally: migration markers only describe
// migrations that ran, not whether an existing table still has its columns.
function validateDatabaseSchema(target) {
  if (!target || typeof target.prepare !== 'function') throw new TypeError('A database handle is required');
  const problems = [];
  for (const [table, requiredColumns] of Object.entries(REQUIRED_TABLE_COLUMNS)) {
    const relation = target.prepare("SELECT type FROM sqlite_master WHERE name = ?").get(table);
    if (!relation || relation.type !== 'table') {
      problems.push('missing required table: ' + table);
      continue;
    }
    const columns = new Set(target.prepare('PRAGMA table_info("' + table + '")').all().map((column) => column.name));
    const missing = requiredColumns.filter((column) => !columns.has(column));
    if (missing.length) problems.push(table + ' is missing required columns: ' + missing.join(', '));
  }
  if (problems.length) {
    const err = new Error('Invalid database schema: ' + problems.join('; '));
    err.code = 'invalid_database_schema';
    throw err;
  }
  return true;
}

function migrationVersion(target, key, version, apply) {
  const row = target.prepare('SELECT version FROM schema_meta WHERE key = ?').get(String(key));
  if (row && Number(row.version) >= version) return;
  apply();
  target.prepare('INSERT INTO schema_meta (key, version) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET version = excluded.version')
    .run(String(key), version);
}

// Also used against a temporary restore image. It deliberately accepts an
// explicit handle so preflight never mutates the live singleton connection.
function migrateDatabase(target) {
  if (!target || typeof target.exec !== 'function') throw new TypeError('A database handle is required');
  target.exec('PRAGMA foreign_keys = ON');
  target.exec('BEGIN IMMEDIATE');
  try {
    target.exec(`
      CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        version INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS lists (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        file TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        list_id INTEGER NOT NULL REFERENCES lists(id) ON DELETE CASCADE,
        value TEXT NOT NULL,
        normalized TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'domain',
        created_at TEXT NOT NULL,
        UNIQUE (list_id, normalized)
      );
      CREATE INDEX IF NOT EXISTS idx_entries_normalized ON entries(normalized);
      CREATE TABLE IF NOT EXISTS adapters (
        filter_key TEXT PRIMARY KEY,
        adapter TEXT NOT NULL DEFAULT '',
        ip TEXT NOT NULL DEFAULT '',
        previous_ip TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        id TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        ip TEXT NOT NULL DEFAULT '',
        user_agent TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        actor TEXT NOT NULL DEFAULT 'panel',
        action TEXT NOT NULL,
        target TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS backups (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        file TEXT NOT NULL,
        target TEXT NOT NULL DEFAULT '',
        reason TEXT NOT NULL DEFAULT '',
        size INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS attempts (
        ip TEXT PRIMARY KEY,
        fails INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER NOT NULL DEFAULT 0,
        last_ts TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS gateways (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        type TEXT NOT NULL DEFAULT 'direct',
        enabled INTEGER NOT NULL DEFAULT 1,
        bind_ip TEXT NOT NULL DEFAULT '',
        interface_index INTEGER NOT NULL DEFAULT 0,
        upstream_addr TEXT NOT NULL DEFAULT '',
        username TEXT NOT NULL DEFAULT '',
        password TEXT NOT NULL DEFAULT '',
        lists TEXT NOT NULL DEFAULT '',
        domains TEXT NOT NULL DEFAULT '',
        failover_direct INTEGER NOT NULL DEFAULT 0,
        priority INTEGER NOT NULL DEFAULT 100,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS web_filters (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        mode TEXT NOT NULL DEFAULT 'allow',
        lists TEXT NOT NULL DEFAULT '',
        blocked_lists TEXT NOT NULL DEFAULT '',
        domains TEXT NOT NULL DEFAULT '',
        wildcards TEXT NOT NULL DEFAULT '',
        blocked_domains TEXT NOT NULL DEFAULT '',
        blocked_wildcards TEXT NOT NULL DEFAULT '',
        cache_domains TEXT NOT NULL DEFAULT '',
        cache_wildcards TEXT NOT NULL DEFAULT '',
        cache_ttl INTEGER NOT NULL DEFAULT 60,
        outgoing_ip TEXT NOT NULL DEFAULT '0.0.0.0',
        interface_index INTEGER NOT NULL DEFAULT 0,
        gateway_id INTEGER NOT NULL DEFAULT 0,
        egress_pool_id INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS egress_pools (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        strategy TEXT NOT NULL DEFAULT 'sticky',
        enabled INTEGER NOT NULL DEFAULT 1,
        members TEXT NOT NULL DEFAULT '',
        created_at TEXT,
        updated_at TEXT
      );
      CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL DEFAULT '',
        ip_low TEXT NOT NULL DEFAULT '',
        ip_high TEXT NOT NULL DEFAULT '',
        networks TEXT NOT NULL DEFAULT '',
        web_filter_id INTEGER REFERENCES web_filters(id) ON DELETE SET NULL,
        web_filter_ids TEXT NOT NULL DEFAULT '',
        outgoing_ip TEXT NOT NULL DEFAULT '0.0.0.0',
        gateway_id INTEGER NOT NULL DEFAULT 0,
        egress_pool_id INTEGER NOT NULL DEFAULT 0,
        allowed_ports TEXT NOT NULL DEFAULT '80,443,8080,8443',
        allow_http INTEGER NOT NULL DEFAULT 1,
        allow_socks INTEGER NOT NULL DEFAULT 1,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);

    migrationVersion(target, 'web_filter_blocked_columns', 1, () => {
      const cols = target.prepare('PRAGMA table_info(web_filters)').all().map((c) => c.name);
      if (!cols.includes('blocked_domains')) target.exec('ALTER TABLE web_filters ADD COLUMN blocked_domains TEXT NOT NULL DEFAULT \'\'');
      if (!cols.includes('blocked_wildcards')) target.exec('ALTER TABLE web_filters ADD COLUMN blocked_wildcards TEXT NOT NULL DEFAULT \'\'');
    });

    // Named adapters are the durable egress identity: interface indices change
    // when VPN adapters reconnect or renumber, and an index-only binding then
    // silently points at the wrong NIC (or nothing). New bindings store the
    // adapter name next to the index so the engine can re-resolve it live.
    migrationVersion(target, 'egress_interface_names', 1, () => {
      const gwCols = target.prepare('PRAGMA table_info(gateways)').all().map((c) => c.name);
      if (!gwCols.includes('interface_name')) target.exec("ALTER TABLE gateways ADD COLUMN interface_name TEXT NOT NULL DEFAULT ''");
      const wfCols = target.prepare('PRAGMA table_info(web_filters)').all().map((c) => c.name);
      if (!wfCols.includes('interface_name')) target.exec("ALTER TABLE web_filters ADD COLUMN interface_name TEXT NOT NULL DEFAULT ''");
    });

    migrationVersion(target, 'session_token_hash', 1, () => {
      const cols = target.prepare('PRAGMA table_info(sessions)').all().map((c) => c.name);
      if (cols.includes('token') && !cols.includes('token_hash')) {
        const legacy = target.prepare('SELECT token, created_at, expires_at, ip, user_agent FROM sessions').all();
        target.exec('ALTER TABLE sessions RENAME TO sessions_legacy_raw');
        target.exec(`CREATE TABLE sessions (
          token_hash TEXT PRIMARY KEY,
          id TEXT NOT NULL UNIQUE,
          created_at TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          ip TEXT NOT NULL DEFAULT '',
          user_agent TEXT NOT NULL DEFAULT ''
        )`);
        const insert = target.prepare('INSERT INTO sessions (token_hash, id, created_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?)');
        for (const row of legacy) insert.run(tokenHash(row.token), opaqueSessionId(), row.created_at, row.expires_at, row.ip, row.user_agent);
        target.exec('DROP TABLE sessions_legacy_raw');
      } else if (!cols.includes('id')) {
        target.exec('ALTER TABLE sessions ADD COLUMN id TEXT');
        const update = target.prepare('UPDATE sessions SET id = ? WHERE token_hash = ?');
        for (const row of target.prepare('SELECT token_hash FROM sessions').all()) update.run(opaqueSessionId(), row.token_hash);
        target.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_id ON sessions(id)');
      }
    });

    migrationVersion(target, 'multi_gateway_and_networks_v1', 1, () => {
      const wfCols = target.prepare('PRAGMA table_info(web_filters)').all().map((c) => c.name);
      if (!wfCols.includes('blocked_lists')) target.exec("ALTER TABLE web_filters ADD COLUMN blocked_lists TEXT NOT NULL DEFAULT ''");
      if (!wfCols.includes('gateway_id')) target.exec('ALTER TABLE web_filters ADD COLUMN gateway_id INTEGER NOT NULL DEFAULT 0');
      const accCols = target.prepare('PRAGMA table_info(accounts)').all().map((c) => c.name);
      if (!accCols.includes('networks')) target.exec("ALTER TABLE accounts ADD COLUMN networks TEXT NOT NULL DEFAULT ''");
      if (!accCols.includes('gateway_id')) target.exec('ALTER TABLE accounts ADD COLUMN gateway_id INTEGER NOT NULL DEFAULT 0');
    });

    migrationVersion(target, 'filter_interface_and_multi_filters_v2', 1, () => {
      const wfCols = target.prepare('PRAGMA table_info(web_filters)').all().map((c) => c.name);
      if (!wfCols.includes('interface_index')) target.exec('ALTER TABLE web_filters ADD COLUMN interface_index INTEGER NOT NULL DEFAULT 0');
      const accCols = target.prepare('PRAGMA table_info(accounts)').all().map((c) => c.name);
      if (!accCols.includes('web_filter_ids')) target.exec("ALTER TABLE accounts ADD COLUMN web_filter_ids TEXT NOT NULL DEFAULT ''");
    });

    migrationVersion(target, 'filter_cache_domains_and_ttl_v1', 1, () => {
      const wfCols = target.prepare('PRAGMA table_info(web_filters)').all().map((c) => c.name);
      if (!wfCols.includes('cache_domains')) target.exec("ALTER TABLE web_filters ADD COLUMN cache_domains TEXT NOT NULL DEFAULT ''");
      if (!wfCols.includes('cache_wildcards')) target.exec("ALTER TABLE web_filters ADD COLUMN cache_wildcards TEXT NOT NULL DEFAULT ''");
      if (!wfCols.includes('cache_ttl')) target.exec("ALTER TABLE web_filters ADD COLUMN cache_ttl INTEGER NOT NULL DEFAULT 60");
    });

    migrationVersion(target, 'filter_auto_lease_v1', 1, () => {
      const wfCols = target.prepare('PRAGMA table_info(web_filters)').all().map((c) => c.name);
      if (!wfCols.includes('auto_lease')) target.exec("ALTER TABLE web_filters ADD COLUMN auto_lease INTEGER NOT NULL DEFAULT 1");
    });

    migrationVersion(target, 'filter_smart_lease_v1', 1, () => {
      const wfCols = target.prepare('PRAGMA table_info(web_filters)').all().map((c) => c.name);
      if (!wfCols.includes('cache_burst_ttl')) target.exec("ALTER TABLE web_filters ADD COLUMN cache_burst_ttl INTEGER NOT NULL DEFAULT 15");
      if (!wfCols.includes('cache_session_ttl')) target.exec("ALTER TABLE web_filters ADD COLUMN cache_session_ttl INTEGER NOT NULL DEFAULT 1800");
    });

    migrationVersion(target, 'egress_pool_v1', 1, () => {
      const wfCols = target.prepare('PRAGMA table_info(web_filters)').all().map((c) => c.name);
      if (!wfCols.includes('egress_pool_id')) target.exec('ALTER TABLE web_filters ADD COLUMN egress_pool_id INTEGER NOT NULL DEFAULT 0');
      const accCols = target.prepare('PRAGMA table_info(accounts)').all().map((c) => c.name);
      if (!accCols.includes('egress_pool_id')) target.exec('ALTER TABLE accounts ADD COLUMN egress_pool_id INTEGER NOT NULL DEFAULT 0');
    });

    validateDatabaseSchema(target);
    target.exec('COMMIT');
  } catch (err) {
    try { target.exec('ROLLBACK'); } catch (rollbackErr) { /* preserve original failure */ }
    throw err;
  }
}

function migrate() {
  migrateDatabase(handle());
}

const now = () => new Date().toISOString();

// ------------------------------------------------------------------ settings

function settingGet(key, fallback) {
  const row = handle().prepare('SELECT value FROM settings WHERE key = ?').get(String(key));
  if (!row) return fallback;
  try {
    return JSON.parse(row.value);
  } catch (err) {
    return row.value;
  }
}

function settingSet(key, value) {
  handle()
    .prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .run(String(key), JSON.stringify(value));
}

function settingsAll() {
  const out = {};
  for (const row of handle().prepare('SELECT key, value FROM settings').all()) {
    try {
      out[row.key] = JSON.parse(row.value);
    } catch (err) {
      out[row.key] = row.value;
    }
  }
  return out;
}

// --------------------------------------------------------------------- lists

function listAll() {
  return handle()
    .prepare(
      `SELECT l.id, l.name, l.file, l.created_at, l.updated_at,
              (SELECT COUNT(*) FROM entries e WHERE e.list_id = l.id) AS entries
       FROM lists l ORDER BY l.name COLLATE NOCASE`
    )
    .all();
}

function listByName(name) {
  return handle().prepare('SELECT * FROM lists WHERE name = ? COLLATE NOCASE').get(String(name));
}

function listById(id) {
  return handle().prepare('SELECT * FROM lists WHERE id = ?').get(Number(id));
}

function listCreate(name, file) {
  const stamp = now();
  const info = handle()
    .prepare('INSERT INTO lists (name, file, created_at, updated_at) VALUES (?, ?, ?, ?)')
    .run(String(name), String(file), stamp, stamp);
  return listById(Number(info.lastInsertRowid));
}

function listTouch(id) {
  handle().prepare('UPDATE lists SET updated_at = ? WHERE id = ?').run(now(), Number(id));
}

function listRename(id, name, file) {
  handle()
    .prepare('UPDATE lists SET name = ?, file = ?, updated_at = ? WHERE id = ?')
    .run(String(name), String(file), now(), Number(id));
  return listById(id);
}

function listDelete(id) {
  handle().prepare('DELETE FROM lists WHERE id = ?').run(Number(id));
}

function rewriteListColumn(value, oldFile, newFile, oldName) {
  return splitList(value).map((ref) => {
    if (ref.toLowerCase() === String(oldFile).toLowerCase() || ref.toLowerCase() === String(oldName).toLowerCase()) return newFile;
    return ref;
  }).join(', ');
}

function renameListReferences(oldFile, newFile, oldName, _newName) {
  const stamp = now();
  const updateFilter = handle().prepare('UPDATE web_filters SET lists = ?, blocked_lists = ?, updated_at = ? WHERE id = ?');
  for (const filter of handle().prepare('SELECT id, lists, blocked_lists FROM web_filters').all()) {
    updateFilter.run(
      rewriteListColumn(filter.lists, oldFile, newFile, oldName),
      rewriteListColumn(filter.blocked_lists, oldFile, newFile, oldName),
      stamp,
      filter.id
    );
  }
  const updateGw = handle().prepare('UPDATE gateways SET lists = ?, updated_at = ? WHERE id = ?');
  for (const gw of handle().prepare('SELECT id, lists FROM gateways').all()) {
    updateGw.run(rewriteListColumn(gw.lists, oldFile, newFile, oldName), stamp, gw.id);
  }
}

// ------------------------------------------------------------------- entries

function entryAdd(listId, value, normalized, kind) {
  const info = handle()
    .prepare(
      `INSERT OR IGNORE INTO entries (list_id, value, normalized, kind, created_at)
       VALUES (?, ?, ?, ?, ?)`
    )
    .run(Number(listId), String(value), String(normalized).toLowerCase(), String(kind || 'domain'), now());
  if (Number(info.changes) > 0) listTouch(listId);
  return Number(info.changes) > 0;
}

function entryRemove(listId, normalized) {
  const info = handle()
    .prepare('DELETE FROM entries WHERE list_id = ? AND normalized = ?')
    .run(Number(listId), String(normalized).toLowerCase());
  if (Number(info.changes) > 0) listTouch(listId);
  return Number(info.changes) > 0;
}

function entryExists(listId, normalized) {
  const row = handle()
    .prepare('SELECT 1 AS hit FROM entries WHERE list_id = ? AND normalized = ?')
    .get(Number(listId), String(normalized).toLowerCase());
  return !!row;
}

function entriesPage(listId, options) {
  const opts = Object.assign({ search: '', offset: 0, limit: 200 }, options || {});
  const search = String(opts.search || '').trim().toLowerCase();
  const limit = Math.min(Math.max(parseInt(opts.limit, 10) || 200, 1), 1000);
  const offset = Math.max(parseInt(opts.offset, 10) || 0, 0);
  if (search) {
    const like = '%' + search + '%';
    const total = handle()
      .prepare('SELECT COUNT(*) AS c FROM entries WHERE list_id = ? AND normalized LIKE ?')
      .get(Number(listId), like).c;
    const items = handle()
      .prepare(
        'SELECT id, value, normalized, kind, created_at FROM entries WHERE list_id = ? AND normalized LIKE ? ORDER BY normalized LIMIT ? OFFSET ?'
      )
      .all(Number(listId), like, limit, offset);
    return { items, total, offset, limit };
  }
  const total = handle().prepare('SELECT COUNT(*) AS c FROM entries WHERE list_id = ?').get(Number(listId)).c;
  const items = handle()
    .prepare('SELECT id, value, normalized, kind, created_at FROM entries WHERE list_id = ? ORDER BY normalized LIMIT ? OFFSET ?')
    .all(Number(listId), limit, offset);
  return { items, total, offset, limit };
}

function entriesAll(listId) {
  return handle()
    .prepare('SELECT id, value, normalized, kind, created_at FROM entries WHERE list_id = ? ORDER BY normalized')
    .all(Number(listId));
}

function entriesCount(listId) {
  return handle().prepare('SELECT COUNT(*) AS c FROM entries WHERE list_id = ?').get(Number(listId)).c;
}

function listsHaving(normalized, excludeListId) {
  return handle()
    .prepare(
      `SELECT DISTINCT l.name FROM entries e JOIN lists l ON l.id = e.list_id
       WHERE e.normalized = ? AND e.list_id <> ? ORDER BY l.name COLLATE NOCASE`
    )
    .all(String(normalized).toLowerCase(), Number(excludeListId || 0))
    .map((row) => row.name);
}

function duplicateReport(limit) {
  return handle()
    .prepare(
      `SELECT e.normalized AS value, COUNT(DISTINCT e.list_id) AS lists_count,
              GROUP_CONCAT(DISTINCT l.name) AS lists
       FROM entries e JOIN lists l ON l.id = e.list_id
       GROUP BY e.normalized HAVING COUNT(DISTINCT e.list_id) > 1
       ORDER BY lists_count DESC, e.normalized LIMIT ?`
    )
    .all(Number(limit) || 500)
    .map((row) => ({
      value: row.value,
      lists: String(row.lists || '').split(',').filter(Boolean)
    }));
}

function stats() {
  const lists = handle().prepare('SELECT COUNT(*) AS c FROM lists').get().c;
  const entries = handle().prepare('SELECT COUNT(*) AS c FROM entries').get().c;
  const filters = handle().prepare('SELECT COUNT(*) AS c FROM web_filters').get().c;
  const users = handle().prepare('SELECT COUNT(*) AS c FROM accounts').get().c;
  const gateways = handle().prepare('SELECT COUNT(*) AS c FROM gateways').get().c;
  const duplicates = handle()
    .prepare('SELECT COUNT(*) AS c FROM (SELECT normalized FROM entries GROUP BY normalized HAVING COUNT(DISTINCT list_id) > 1)')
    .get().c;
  let size = 0;
  try {
    size = fs.statSync(dbPath).size;
  } catch (err) { /* not created yet */ }
  return { path: dbPath, lists, entries, filters, users, gateways, duplicates, size };
}

// ------------------------------------------------------------------ adapters

function mappingAll() {
  const out = { filters: {}, listener: { adapter: '', ip: '' }, protocols: {} };
  for (const row of handle().prepare('SELECT * FROM adapters').all()) {
    if (row.filter_key === '@listener') out.listener = { adapter: row.adapter, ip: row.ip };
    else if (row.filter_key.startsWith('@protocol:')) out.protocols[row.filter_key.slice(10)] = row.ip;
    else out.filters[row.filter_key] = { adapter: row.adapter, ip: row.ip, previous: row.previous_ip };
  }
  return out;
}

function mappingSet(filterKey, adapter, ip, previousIp) {
  handle()
    .prepare(
      `INSERT INTO adapters (filter_key, adapter, ip, previous_ip, updated_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(filter_key) DO UPDATE SET adapter = excluded.adapter, ip = excluded.ip,
         previous_ip = CASE WHEN excluded.previous_ip = '' THEN adapters.previous_ip ELSE excluded.previous_ip END,
         updated_at = excluded.updated_at`
    )
    .run(String(filterKey), String(adapter || ''), String(ip || ''), String(previousIp == null ? '' : previousIp), now());
}

function mappingClear(filterKey) {
  handle().prepare('DELETE FROM adapters WHERE filter_key = ?').run(String(filterKey));
}

// --------------------------------------------------------------------- audit

function auditAdd(action, target, detail, actor) {
  handle()
    .prepare('INSERT INTO audit (ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)')
    .run(now(), String(actor || 'panel'), String(action), String(target || ''), String(detail || ''));
}

function auditList(limit) {
  return handle()
    .prepare('SELECT * FROM audit ORDER BY id DESC LIMIT ?')
    .all(Math.min(Math.max(parseInt(limit, 10) || 100, 1), 1000));
}

// auditPrune bounds the audit trail so a long-lived install never slows the
// dashboard or bloats backups. Rows older than maxAgeDays are removed; when
// the table is still larger than maxRows the oldest surplus rows go too.
function auditPrune(maxAgeDays, maxRows) {
  const days = Number(maxAgeDays) || 0;
  let removed = 0;
  if (days > 0) {
    const cutoff = new Date(Date.now() - days * 86400000).toISOString();
    removed += Number(handle().prepare('DELETE FROM audit WHERE ts < ?').run(cutoff).changes);
  }
  const cap = Number(maxRows) || 0;
  if (cap > 0) {
    const total = Number(handle().prepare('SELECT COUNT(*) AS n FROM audit').get().n) || 0;
    if (total > cap) {
      removed += Number(handle().prepare('DELETE FROM audit WHERE id <= (SELECT MAX(id) - ? FROM audit)').run(total - cap).changes);
    }
  }
  return removed;
}

// attemptPrune drops stale login-throttle rows that can no longer lock anyone.
function attemptPrune(maxAgeDays) {
  const days = Number(maxAgeDays) || 30;
  const cutoff = new Date(Date.now() - days * 86400000).toISOString();
  return Number(handle().prepare("DELETE FROM attempts WHERE last_ts < '' OR (last_ts < ? AND locked_until <= ?)").run(cutoff, Date.now()).changes);
}

// ------------------------------------------------------------------ sessions

function sessionAdd(token, expiresAt, ip, userAgent) {
  if (typeof token !== 'string' || token.length < 32 || token.length > 256) throw new Error('Invalid session token');
  const id = opaqueSessionId();
  handle()
    .prepare('INSERT INTO sessions (token_hash, id, created_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?)')
    .run(tokenHash(token), id, now(), Number(expiresAt), String(ip || ''), String(userAgent || '').slice(0, 250));
  return id;
}

function sessionGet(token) {
  if (typeof token !== 'string' || !token || token.length > 256) return null;
  const digest = tokenHash(token);
  const row = handle().prepare('SELECT * FROM sessions WHERE token_hash = ?').get(digest);
  if (!row) return null;
  if (Date.now() > Number(row.expires_at)) {
    handle().prepare('DELETE FROM sessions WHERE token_hash = ?').run(digest);
    return null;
  }
  return row;
}

// Raw bearer tokens are accepted only at this internal boundary and hashed once.
function sessionDelete(token) {
  if (typeof token !== 'string' || !token) return;
  handle().prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash(token));
}

function sessionDeleteById(id) {
  handle().prepare('DELETE FROM sessions WHERE id = ?').run(String(id || ''));
}

function sessionRevokeOthers(currentId) {
  return Number(handle().prepare('DELETE FROM sessions WHERE id <> ?').run(String(currentId || '')).changes);
}

function sessionRevokeAll() {
  return Number(handle().prepare('DELETE FROM sessions').run().changes);
}

function sessionPurge() {
  handle().prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());
}

function sessionAll() {
  return handle()
    .prepare('SELECT id, created_at, expires_at, ip, user_agent FROM sessions ORDER BY expires_at DESC')
    .all();
}

// ------------------------------------------------------------------ attempts

function attemptGet(ip) {
  return handle().prepare('SELECT * FROM attempts WHERE ip = ?').get(String(ip));
}

function attemptFail(ip, maxFails, lockMs) {
  const maximum = Math.max(1, Number(maxFails) || 5);
  const duration = Math.max(0, Number(lockMs) || 0);
  const stamp = Date.now();
  const nextFails = 'CASE WHEN attempts.locked_until > 0 AND attempts.locked_until <= ? THEN 1 ELSE attempts.fails + 1 END';
  handle()
    .prepare(
      `INSERT INTO attempts (ip, fails, locked_until, last_ts) VALUES (?, 1, ?, ?)
       ON CONFLICT(ip) DO UPDATE SET
         fails = ${nextFails},
         locked_until = CASE WHEN ${nextFails} >= ? THEN ? ELSE 0 END,
         last_ts = excluded.last_ts`
    )
    .run(String(ip), 1 >= maximum ? stamp + duration : 0, now(), stamp, stamp, maximum, stamp + duration);
  const row = attemptGet(ip);
  return { fails: Number(row.fails), lockedUntil: Number(row.locked_until) };
}

function attemptReset(ip) {
  handle().prepare('DELETE FROM attempts WHERE ip = ?').run(String(ip));
}

// ------------------------------------------------------------------ backups

function backupAdd(file, target, reason, size) {
  handle()
    .prepare('INSERT INTO backups (ts, file, target, reason, size) VALUES (?, ?, ?, ?, ?)')
    .run(now(), String(file), String(target || ''), String(reason || ''), Number(size) || 0);
}

function backupList() {
  return handle().prepare('SELECT * FROM backups ORDER BY id DESC LIMIT 200').all();
}

// backupRowsPrune removes metadata rows whose snapshot file no longer exists
// (deleted out of band) so the Maintenance list never shows ghost entries.
function backupRowsPrune(files) {
  const known = new Set(Array.from(files || []).map(String));
  let removed = 0;
  for (const row of handle().prepare('SELECT id, file FROM backups').all()) {
    if (!known.has(String(row.file))) {
      handle().prepare('DELETE FROM backups WHERE id = ?').run(row.id);
      removed++;
    }
  }
  return removed;
}

// ------------------------------------------------------------------ gateways

function splitList(val) {
  if (!val) return [];
  return String(val)
    .split(/[,\n\r;|]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function assertGatewayType(type) {
  const normalized = String(type || 'direct').trim().toLowerCase();
  if (normalized !== 'direct' && normalized !== 'http' && normalized !== 'socks5') {
    const err = new Error('Invalid gateway type');
    err.code = 'invalid_gateway_type';
    throw err;
  }
  return normalized;
}

function formatGateway(row, includeSecret) {
  if (!row) return null;
  const out = {
    id: row.id,
    name: row.name,
    type: assertGatewayType(row.type),
    enabled: !!row.enabled,
    bindIp: row.bind_ip || '',
    interfaceIndex: Number(row.interface_index) || 0,
    interfaceName: row.interface_name || '',
    upstreamAddr: row.upstream_addr || '',
    username: row.username || '',
    hasPassword: !!(row.password && row.password.length > 0),
    lists: splitList(row.lists),
    domains: splitList(row.domains),
    failoverDirect: !!row.failover_direct,
    priority: Number(row.priority) || 100,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
  if (includeSecret) out.password = row.password || '';
  return out;
}

function gatewaysAll() {
  return handle()
    .prepare('SELECT * FROM gateways ORDER BY priority ASC, id ASC')
    .all()
    .map((row) => formatGateway(row, false));
}

function gatewaysForEngine() {
  return handle()
    .prepare('SELECT * FROM gateways ORDER BY priority ASC, id ASC')
    .all()
    .map((row) => formatGateway(row, true));
}

function gatewayById(id) {
  const row = handle().prepare('SELECT * FROM gateways WHERE id = ?').get(Number(id));
  return formatGateway(row, false);
}

function gatewayByIdWithSecret(id) {
  const row = handle().prepare('SELECT * FROM gateways WHERE id = ?').get(Number(id));
  return formatGateway(row, true);
}

function gatewayByName(name) {
  const row = handle().prepare('SELECT * FROM gateways WHERE name = ? COLLATE NOCASE').get(String(name));
  return formatGateway(row, false);
}

function gatewayCreate(data) {
  const stamp = now();
  const name = String(data.name || '').trim();
  if (!name) throw new Error('Gateway name is required');
  const type = assertGatewayType(data.type);
  const enabled = data.enabled !== undefined ? (data.enabled ? 1 : 0) : 1;
  const bindIp = String(data.bindIp || data.bind_ip || '').trim();
  const interfaceIndex = Math.max(0, parseInt(data.interfaceIndex ?? data.interface_index ?? 0, 10) || 0);
  const interfaceName = String(data.interfaceName ?? data.interface_name ?? '').trim().slice(0, 128);
  const upstreamAddr = String(data.upstreamAddr || data.upstream_addr || '').trim();
  const username = String(data.username || '').trim();
  const password = String(data.password || '');
  const lists = Array.isArray(data.lists) ? data.lists.join(', ') : String(data.lists || '');
  const domains = Array.isArray(data.domains) ? data.domains.join(', ') : String(data.domains || '');
  const failoverDirect = data.failoverDirect || data.failover_direct ? 1 : 0;
  const priority = Number.isInteger(Number(data.priority)) && Number(data.priority) > 0 ? Number(data.priority) : 100;
  const info = handle()
    .prepare(
      `INSERT INTO gateways (name, type, enabled, bind_ip, interface_index, interface_name, upstream_addr, username, password, lists, domains, failover_direct, priority, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(name, type, enabled, bindIp, interfaceIndex, interfaceName, upstreamAddr, username, password, lists, domains, failoverDirect, priority, stamp, stamp);
  return gatewayById(Number(info.lastInsertRowid));
}

function gatewayUpdate(id, data) {
  const existing = handle().prepare('SELECT * FROM gateways WHERE id = ?').get(Number(id));
  if (!existing) return null;
  const name = data.name != null ? String(data.name).trim() : existing.name;
  const type = assertGatewayType(data.type !== undefined ? data.type : existing.type);
  const enabled = data.enabled !== undefined ? (data.enabled ? 1 : 0) : existing.enabled;
  const bindIp = data.bindIp !== undefined ? String(data.bindIp).trim() : data.bind_ip !== undefined ? String(data.bind_ip).trim() : existing.bind_ip;
  const interfaceIndex = data.interfaceIndex !== undefined
    ? Math.max(0, parseInt(data.interfaceIndex, 10) || 0)
    : data.interface_index !== undefined ? Math.max(0, parseInt(data.interface_index, 10) || 0) : existing.interface_index;
  // A changed interface index re-derives the stored name; an unchanged index
  // keeps its explicit name (healing across renumbering depends on it).
  const interfaceName = data.interfaceName !== undefined || data.interface_name !== undefined
    ? String(data.interfaceName ?? data.interface_name ?? '').trim().slice(0, 128)
    : Number(existing.interface_index) === interfaceIndex ? (existing.interface_name || '') : '';
  const upstreamAddr = data.upstreamAddr !== undefined
    ? String(data.upstreamAddr).trim()
    : data.upstream_addr !== undefined ? String(data.upstream_addr).trim() : existing.upstream_addr;
  const username = data.username !== undefined ? String(data.username).trim() : existing.username;
  const password = data.clearPassword ? '' : (data.password !== undefined && data.password !== '' ? String(data.password) : existing.password);
  const lists = data.lists !== undefined ? (Array.isArray(data.lists) ? data.lists.join(', ') : String(data.lists)) : existing.lists;
  const domains = data.domains !== undefined ? (Array.isArray(data.domains) ? data.domains.join(', ') : String(data.domains)) : existing.domains;
  const failoverDirect = data.failoverDirect !== undefined
    ? (data.failoverDirect ? 1 : 0)
    : data.failover_direct !== undefined ? (data.failover_direct ? 1 : 0) : existing.failover_direct;
  const priority = data.priority !== undefined
    ? (Number.isInteger(Number(data.priority)) && Number(data.priority) > 0 ? Number(data.priority) : 100)
    : existing.priority;
  handle()
    .prepare(
      `UPDATE gateways SET name = ?, type = ?, enabled = ?, bind_ip = ?, interface_index = ?, interface_name = ?, upstream_addr = ?,
       username = ?, password = ?, lists = ?, domains = ?, failover_direct = ?, priority = ?, updated_at = ? WHERE id = ?`
    )
    .run(name, type, enabled, bindIp, interfaceIndex, interfaceName, upstreamAddr, username, password, lists, domains, failoverDirect, priority, now(), Number(id));
  return gatewayById(Number(id));
}

function gatewayDelete(id) {
  const numId = Number(id);
  return transaction(() => {
    handle().prepare('UPDATE web_filters SET gateway_id = 0 WHERE gateway_id = ?').run(numId);
    handle().prepare('UPDATE accounts SET gateway_id = 0 WHERE gateway_id = ?').run(numId);
    const info = handle().prepare('DELETE FROM gateways WHERE id = ?').run(numId);
    return Number(info.changes) > 0;
  });
}

// --------------------------------------------------------------- web filters

function assertWebFilterMode(mode) {
  if (mode !== 'allow' && mode !== 'block' && mode !== 'route') {
    const err = new Error('Invalid stored web filter mode');
    err.code = 'invalid_stored_mode';
    throw err;
  }
  return mode;
}

function validateDatabaseModes(target) {
  for (const row of target.prepare('SELECT mode FROM web_filters').all()) assertWebFilterMode(row.mode);
  return true;
}

function formatWebFilter(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    mode: assertWebFilterMode(row.mode),
    lists: splitList(row.lists),
    blockedLists: splitList(row.blocked_lists),
    domains: splitList(row.domains),
    wildcards: splitList(row.wildcards),
    blockedDomains: splitList(row.blocked_domains),
    blockedWildcards: splitList(row.blocked_wildcards),
    cacheDomains: splitList(row.cache_domains),
    cacheWildcards: splitList(row.cache_wildcards),
    cacheTTL: Number(row.cache_ttl) > 0 ? Number(row.cache_ttl) : 60,
    cacheBurstTTL: Number(row.cache_burst_ttl) > 0 ? Number(row.cache_burst_ttl) : 15,
    cacheSessionTTL: Number(row.cache_session_ttl) > 0 ? Number(row.cache_session_ttl) : 1800,
    autoLease: row.auto_lease !== undefined ? Boolean(Number(row.auto_lease)) : true,
    outgoingIp: row.outgoing_ip || '0.0.0.0',
    interfaceIndex: Number(row.interface_index) || 0,
    interfaceName: row.interface_name || '',
    gatewayId: Number(row.gateway_id) > 0 ? Number(row.gateway_id) : 0,
    egressPoolId: Number(row.egress_pool_id) > 0 ? Number(row.egress_pool_id) : 0,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

// Reads a partial-update field without destroying the stored value when the
// caller genuinely omitted it. `null` and `undefined` mean "not submitted";
// an empty string/array is an explicit clear.
function resolvePoolId(data, keys) {
  for (const key of keys) {
    if (!data || !Object.prototype.hasOwnProperty.call(data, key) || data[key] === undefined || data[key] === null) continue;
    const raw = data[key];
    if (raw === '' || raw === 0) return 0;
    const numeric = typeof raw === 'string' && /^\d+$/.test(raw.trim()) ? Number(raw.trim()) : Number(raw);
    if (!Number.isInteger(numeric) || numeric < 0) {
      const err = new Error('Invalid egress pool id');
      err.code = 'invalid_egress_pool';
      throw err;
    }
    return numeric;
  }
  return null;
}

function webFiltersAll() {
  return handle()
    .prepare('SELECT * FROM web_filters ORDER BY id ASC')
    .all()
    .map(formatWebFilter);
}

function webFilterById(id) {
  const row = handle().prepare('SELECT * FROM web_filters WHERE id = ?').get(Number(id));
  return formatWebFilter(row);
}

function webFilterByName(name) {
  const row = handle().prepare('SELECT * FROM web_filters WHERE name = ? COLLATE NOCASE').get(String(name));
  return formatWebFilter(row);
}

function webFilterCreate(data) {
  const stamp = now();
  const name = String(data.name || '').trim();
  if (!name) throw new Error('Filter name is required');
  const mode = assertWebFilterMode(data.mode);
  const lists = Array.isArray(data.lists) ? data.lists.join(', ') : String(data.lists || '');
  const blockedLists = Array.isArray(data.blockedLists)
    ? data.blockedLists.join(', ')
    : String(data.blockedLists || data.blocked_lists || '');
  const domains = Array.isArray(data.domains) ? data.domains.join(', ') : String(data.domains || '');
  const wildcards = Array.isArray(data.wildcards) ? data.wildcards.join(', ') : String(data.wildcards || '');
  const blockedDomains = Array.isArray(data.blockedDomains) ? data.blockedDomains.join(', ') : String(data.blockedDomains || '');
  const blockedWildcards = Array.isArray(data.blockedWildcards) ? data.blockedWildcards.join(', ') : String(data.blockedWildcards || '');
  const cacheDomains = Array.isArray(data.cacheDomains) ? data.cacheDomains.join(', ') : String(data.cacheDomains || data.cache_domains || '');
  const cacheWildcards = Array.isArray(data.cacheWildcards) ? data.cacheWildcards.join(', ') : String(data.cacheWildcards || data.cache_wildcards || '');
  const cacheTTL = Math.max(5, Math.min(86400, Number(data.cacheTTL ?? data.cache_ttl ?? data.cacheTtl) || 60));
  const cacheBurstTTL = Math.max(5, Math.min(3600, Number(data.cacheBurstTTL ?? data.cache_burst_ttl) || 15));
  const cacheSessionTTL = Math.max(10, Math.min(86400, Number(data.cacheSessionTTL ?? data.cache_session_ttl) || 1800));
  const autoLease = data.autoLease !== undefined ? (data.autoLease ? 1 : 0) : data.auto_lease !== undefined ? (data.auto_lease ? 1 : 0) : 1;
  const outgoingIp = String(data.outgoingIp || data.outgoing_ip || '0.0.0.0').trim();
  const rawIfIndex = data.interfaceIndex != null ? data.interfaceIndex : data.interface_index;
  const interfaceIndex = Number.isInteger(Number(rawIfIndex)) && Number(rawIfIndex) >= 0 ? Number(rawIfIndex) : 0;
  const interfaceName = String(data.interfaceName ?? data.interface_name ?? '').trim().slice(0, 128);
  const gatewayId = Number(data.gatewayId ?? data.gateway_id ?? 0) > 0 ? Number(data.gatewayId ?? data.gateway_id) : 0;
  const requestedPool = resolvePoolId(data, ['egressPoolId', 'egress_pool_id']);
  const egressPoolId = requestedPool && requestedPool > 0 ? requestedPool : 0;
  if (egressPoolId && !poolById(egressPoolId)) {
    const err = new Error('Unknown egress pool id: ' + egressPoolId);
    err.code = 'invalid_egress_pool';
    throw err;
  }
  const info = handle()
    .prepare(
      `INSERT INTO web_filters (name, mode, lists, blocked_lists, domains, wildcards, blocked_domains, blocked_wildcards, cache_domains, cache_wildcards, cache_ttl, cache_burst_ttl, cache_session_ttl, auto_lease, outgoing_ip, interface_index, interface_name, gateway_id, egress_pool_id, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(name, mode, lists, blockedLists, domains, wildcards, blockedDomains, blockedWildcards, cacheDomains, cacheWildcards, cacheTTL, cacheBurstTTL, cacheSessionTTL, autoLease, outgoingIp, interfaceIndex, interfaceName, gatewayId, egressPoolId, stamp, stamp);
  return webFilterById(Number(info.lastInsertRowid));
}

function webFilterUpdate(id, data) {
  const existing = handle().prepare('SELECT * FROM web_filters WHERE id = ?').get(Number(id));
  if (!existing) return null;
  const name = data.name != null ? String(data.name).trim() : existing.name;
  // An explicitly submitted mode key is honoured even when it is null: "mode":
  // null is a corrupt payload, not a request to keep the stored value, and
  // silently inheriting the old mode is how a filter's policy used to drift.
  const mode = assertWebFilterMode(data.mode !== undefined ? data.mode : existing.mode);
  const lists = data.lists != null ? (Array.isArray(data.lists) ? data.lists.join(', ') : String(data.lists)) : existing.lists;
  const blockedLists = data.blockedLists != null
    ? (Array.isArray(data.blockedLists) ? data.blockedLists.join(', ') : String(data.blockedLists))
    : data.blocked_lists != null ? String(data.blocked_lists) : existing.blocked_lists;
  const domains = data.domains != null ? (Array.isArray(data.domains) ? data.domains.join(', ') : String(data.domains)) : existing.domains;
  const wildcards = data.wildcards != null ? (Array.isArray(data.wildcards) ? data.wildcards.join(', ') : String(data.wildcards)) : existing.wildcards;
  const blockedDomains = data.blockedDomains != null
    ? (Array.isArray(data.blockedDomains) ? data.blockedDomains.join(', ') : String(data.blockedDomains))
    : existing.blocked_domains;
  const blockedWildcards = data.blockedWildcards != null
    ? (Array.isArray(data.blockedWildcards) ? data.blockedWildcards.join(', ') : String(data.blockedWildcards))
    : existing.blocked_wildcards;
  const cacheDomains = data.cacheDomains != null
    ? (Array.isArray(data.cacheDomains) ? data.cacheDomains.join(', ') : String(data.cacheDomains))
    : data.cache_domains != null ? String(data.cache_domains) : existing.cache_domains != null ? String(existing.cache_domains) : '';
  const cacheWildcards = data.cacheWildcards != null
    ? (Array.isArray(data.cacheWildcards) ? data.cacheWildcards.join(', ') : String(data.cacheWildcards))
    : data.cache_wildcards != null ? String(data.cache_wildcards) : existing.cache_wildcards != null ? String(existing.cache_wildcards) : '';
  // An unsubmitted timer keeps the stored value. Only a submitted value that is
  // genuinely out of range falls back to the default.
  const cacheTTL = data.cacheTTL != null || data.cache_ttl != null || data.cacheTtl != null
    ? (Number(data.cacheTTL != null ? data.cacheTTL : (data.cache_ttl != null ? data.cache_ttl : data.cacheTtl)) > 0
      ? Number(data.cacheTTL != null ? data.cacheTTL : (data.cache_ttl != null ? data.cache_ttl : data.cacheTtl))
      : (Number(existing.cache_ttl) || 60))
    : (Number(existing.cache_ttl) || 60);
  const cacheBurstTTL = data.cacheBurstTTL != null || data.cache_burst_ttl != null
    ? (Number(data.cacheBurstTTL != null ? data.cacheBurstTTL : data.cache_burst_ttl) > 0
      ? Number(data.cacheBurstTTL != null ? data.cacheBurstTTL : data.cache_burst_ttl) : 15)
    : (Number(existing.cache_burst_ttl) || 15);
  const cacheSessionTTL = data.cacheSessionTTL != null || data.cache_session_ttl != null
    ? (Number(data.cacheSessionTTL != null ? data.cacheSessionTTL : data.cache_session_ttl) > 0
      ? Number(data.cacheSessionTTL != null ? data.cacheSessionTTL : data.cache_session_ttl) : 1800)
    : (Number(existing.cache_session_ttl) || 1800);
  const autoLease = data.autoLease !== undefined && data.autoLease !== null
    ? (data.autoLease ? 1 : 0)
    : data.auto_lease !== undefined && data.auto_lease !== null ? (data.auto_lease ? 1 : 0) : (existing.auto_lease !== undefined ? Number(existing.auto_lease) : 1);
  const outgoingIp = data.outgoingIp != null || data.outgoing_ip != null
    ? String(data.outgoingIp != null ? data.outgoingIp : data.outgoing_ip).trim()
    : existing.outgoing_ip;
  const rawIfIndex = data.interfaceIndex != null ? data.interfaceIndex : data.interface_index;
  const interfaceIndex = rawIfIndex !== undefined
    ? (Number.isInteger(Number(rawIfIndex)) && Number(rawIfIndex) >= 0 ? Number(rawIfIndex) : Number(existing.interface_index) || 0)
    : Number(existing.interface_index) || 0;
  const interfaceName = data.interfaceName !== undefined || data.interface_name !== undefined
    ? String(data.interfaceName ?? data.interface_name ?? '').trim().slice(0, 128)
    : (existing.interface_index !== undefined && Number(existing.interface_index) === interfaceIndex) ? (existing.interface_name || '') : '';
  const gatewayId = data.gatewayId !== undefined && data.gatewayId !== null
    ? (Number(data.gatewayId) > 0 ? Number(data.gatewayId) : 0)
    : data.gateway_id !== undefined && data.gateway_id !== null ? (Number(data.gateway_id) > 0 ? Number(data.gateway_id) : 0) : Number(existing.gateway_id) || 0;
  const requestedPool = resolvePoolId(data, ['egressPoolId', 'egress_pool_id']);
  const egressPoolId = requestedPool === null ? (Number(existing.egress_pool_id) || 0) : (requestedPool > 0 ? requestedPool : 0);
  if (egressPoolId && !poolById(egressPoolId)) {
    const err = new Error('Unknown egress pool id: ' + egressPoolId);
    err.code = 'invalid_egress_pool';
    throw err;
  }
  handle()
    .prepare('UPDATE web_filters SET name = ?, mode = ?, lists = ?, blocked_lists = ?, domains = ?, wildcards = ?, blocked_domains = ?, blocked_wildcards = ?, cache_domains = ?, cache_wildcards = ?, cache_ttl = ?, cache_burst_ttl = ?, cache_session_ttl = ?, auto_lease = ?, outgoing_ip = ?, interface_index = ?, interface_name = ?, gateway_id = ?, egress_pool_id = ?, updated_at = ? WHERE id = ?')
    .run(name, mode, lists, blockedLists, domains, wildcards, blockedDomains, blockedWildcards, cacheDomains, cacheWildcards, cacheTTL, cacheBurstTTL, cacheSessionTTL, autoLease, outgoingIp, interfaceIndex, interfaceName, gatewayId, egressPoolId, now(), Number(id));
  return webFilterById(Number(id));
}

function webFilterAccounts(id) {
  const numId = Number(id);
  const rows = handle().prepare('SELECT id, username, web_filter_id, web_filter_ids FROM accounts').all();
  return rows
    .filter((row) => Number(row.web_filter_id) === numId || splitList(row.web_filter_ids).map(Number).includes(numId))
    .map((row) => ({ id: row.id, username: row.username }));
}

// Deleting a filter must never leave a dangling id behind: accounts keep working
// with "no filter" instead of hard-failing every later engine generation.
// Returns { removed, unassignedAccounts } so the caller can report the change.
function webFilterDelete(id) {
  const numId = Number(id);
  return transaction(() => {
    const affected = webFilterAccounts(numId);
    const info = handle().prepare('DELETE FROM web_filters WHERE id = ?').run(numId);
    if (Number(info.changes) > 0) scrubWebFilterReference(numId, affected);
    return { removed: Number(info.changes) > 0, unassignedAccounts: affected };
  });
}

function scrubWebFilterReference(filterId, knownAffected) {
  const numId = Number(filterId);
  const affected = knownAffected || webFilterAccounts(numId);
  const clearSingle = handle().prepare('UPDATE accounts SET web_filter_id = NULL, updated_at = ? WHERE id = ?');
  const clearMulti = handle().prepare('UPDATE accounts SET web_filter_ids = ?, updated_at = ? WHERE id = ?');
  const stamp = now();
  for (const account of affected) {
    const row = handle().prepare('SELECT web_filter_ids FROM accounts WHERE id = ?').get(account.id);
    if (!row) continue;
    const kept = splitList(row.web_filter_ids).filter((ref) => Number(ref) !== numId).join(', ');
    clearSingle.run(stamp, account.id);
    clearMulti.run(kept, stamp, account.id);
  }
  return affected;
}

// --------------------------------------------------------------- egress pools

const POOL_STRATEGIES = ['sticky', 'round-robin'];

function assertPoolStrategy(strategy) {
  const normalized = String(strategy === undefined || strategy === null ? 'sticky' : strategy).trim().toLowerCase();
  if (!POOL_STRATEGIES.includes(normalized)) {
    const err = new Error("Pool strategy must be 'sticky' or 'round-robin'");
    err.code = 'invalid_pool_strategy';
    throw err;
  }
  return normalized;
}

// Members are stored as a JSON array of { interfaceIndex, bindIP, weight }.
// Zero/empty values are kept as sent so an omitted bind IP never turns into a
// fabricated '0.0.0.0' rule.
function normalizePoolMembers(value) {
  if (value === undefined || value === null) return [];
  let raw = value;
  if (typeof raw === 'string') {
    const text = raw.trim();
    if (!text) return [];
    try { raw = JSON.parse(text); } catch (err) { raw = splitList(text); }
  }
  if (!Array.isArray(raw)) {
    const err = new Error('Pool members must be an array');
    err.code = 'invalid_pool_member';
    throw err;
  }
  const out = [];
  for (const item of raw) {
    let entry = item;
    if (typeof entry === 'string') entry = { bindIP: entry };
    if (!entry || typeof entry !== 'object') {
      const err = new Error('Pool members must be objects');
      err.code = 'invalid_pool_member';
      throw err;
    }
    const interfaceIndex = Number(entry.interfaceIndex ?? entry.interface_index ?? 0) || 0;
    const interfaceName = String(entry.interfaceName ?? entry.interface_name ?? '').trim().slice(0, 128);
    const bindIP = String(entry.bindIP ?? entry.bindIp ?? entry.bind_ip ?? entry.ip ?? '').trim();
    const rawWeight = entry.weight;
    const weight = rawWeight === undefined || rawWeight === null || rawWeight === '' ? 1 : Number(rawWeight);
    if (!Number.isInteger(interfaceIndex) || interfaceIndex < 0 || interfaceIndex > 65535) {
      const err = new Error('Pool member interfaceIndex must be an integer between 0 and 65535');
      err.code = 'invalid_pool_member';
      throw err;
    }
    if (!Number.isInteger(weight) || weight < 1 || weight > 1000) {
      const err = new Error('Pool member weight must be an integer between 1 and 1000');
      err.code = 'invalid_pool_member';
      throw err;
    }
    out.push({ interfaceIndex, interfaceName, bindIP, weight });
  }
  return out;
}

function formatEgressPool(row) {
  if (!row) return null;
  let members = [];
  try { members = normalizePoolMembers(row.members || '[]'); } catch (err) { members = []; }
  return {
    id: row.id,
    name: row.name,
    strategy: assertPoolStrategy(row.strategy),
    enabled: row.enabled === undefined ? true : !!Number(row.enabled),
    members,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

function poolsAll() {
  return handle()
    .prepare('SELECT * FROM egress_pools ORDER BY id ASC')
    .all()
    .map(formatEgressPool);
}

function poolById(id) {
  const numId = Number(id);
  if (!Number.isInteger(numId) || numId <= 0) return null;
  const row = handle().prepare('SELECT * FROM egress_pools WHERE id = ?').get(numId);
  return formatEgressPool(row);
}

function poolByName(name) {
  const row = handle().prepare('SELECT * FROM egress_pools WHERE name = ? COLLATE NOCASE').get(String(name));
  return formatEgressPool(row);
}

// Non-silent deletion support: who currently references this pool?
function poolReferences(id) {
  const numId = Number(id);
  const filters = handle().prepare('SELECT id, name FROM web_filters WHERE egress_pool_id = ?').all(numId)
    .map((row) => ({ id: row.id, name: row.name }));
  const accounts = handle().prepare('SELECT id, username FROM accounts WHERE egress_pool_id = ?').all(numId)
    .map((row) => ({ id: row.id, username: row.username }));
  return { filters, accounts };
}

function clearPoolReference(id) {
  const numId = Number(id);
  const stamp = now();
  const filters = handle().prepare('SELECT id, name FROM web_filters WHERE egress_pool_id = ?').all(numId)
    .map((row) => ({ id: row.id, name: row.name }));
  const accounts = handle().prepare('SELECT id, username FROM accounts WHERE egress_pool_id = ?').all(numId)
    .map((row) => ({ id: row.id, username: row.username }));
  if (filters.length) handle().prepare('UPDATE web_filters SET egress_pool_id = 0, updated_at = ? WHERE egress_pool_id = ?').run(stamp, numId);
  if (accounts.length) handle().prepare('UPDATE accounts SET egress_pool_id = 0, updated_at = ? WHERE egress_pool_id = ?').run(stamp, numId);
  return { filters, accounts };
}

function poolCreate(data) {
  const stamp = now();
  const name = String((data && (data.name ?? data.title)) || '').trim();
  if (!name) throw new Error('Pool name is required');
  const strategy = assertPoolStrategy(data.strategy);
  const enabled = data.enabled !== undefined ? (data.enabled ? 1 : 0) : 1;
  const members = normalizePoolMembers(data.members);
  const info = handle()
    .prepare('INSERT INTO egress_pools (name, strategy, enabled, members, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(name, strategy, enabled, JSON.stringify(members), stamp, stamp);
  return poolById(Number(info.lastInsertRowid));
}

function poolUpdate(id, data) {
  const existing = handle().prepare('SELECT * FROM egress_pools WHERE id = ?').get(Number(id));
  if (!existing) return null;
  const name = data.name !== undefined && data.name !== null ? String(data.name).trim() : existing.name;
  if (!name) throw new Error('Pool name is required');
  const strategy = assertPoolStrategy(data.strategy !== undefined && data.strategy !== null ? data.strategy : existing.strategy);
  const enabled = data.enabled !== undefined && data.enabled !== null ? (data.enabled ? 1 : 0) : Number(existing.enabled);
  const members = normalizePoolMembers(data.members !== undefined ? data.members : (data.members_json !== undefined ? data.members_json : existing.members));
  handle()
    .prepare('UPDATE egress_pools SET name = ?, strategy = ?, enabled = ?, members = ?, updated_at = ? WHERE id = ?')
    .run(name, strategy, enabled, JSON.stringify(members), now(), Number(id));
  return poolById(Number(id));
}

// Deletes the pool and un-binds every filter/account from it, returning exactly
// which records lost their egress pool so the API can report it.
function poolDelete(id) {
  const numId = Number(id);
  return transaction(() => {
    const info = handle().prepare('DELETE FROM egress_pools WHERE id = ?').run(numId);
    const unbound = Number(info.changes) > 0 ? clearPoolReference(numId) : { filters: [], accounts: [] };
    return { removed: Number(info.changes) > 0, ...unbound };
  });
}

// ------------------------------------------------------------------ accounts

function formatAccount(row) {
  if (!row) return null;
  const ports = splitList(row.allowed_ports);
  const filterIds = row.web_filter_ids
    ? splitList(row.web_filter_ids).map(Number).filter((n) => Number.isInteger(n) && n > 0)
    : (row.web_filter_id != null && Number(row.web_filter_id) > 0 ? [Number(row.web_filter_id)] : []);
  return {
    id: row.id,
    username: row.username,
    hasPassword: !!(row.password_hash && row.password_hash.length > 0),
    ipLow: row.ip_low || '',
    ipHigh: row.ip_high || '',
    networks: splitList(row.networks),
    webFilterId: filterIds[0] || (row.web_filter_id != null ? Number(row.web_filter_id) : 0),
    webFilterIds: filterIds,
    outgoingIp: row.outgoing_ip || '0.0.0.0',
    gatewayId: Number(row.gateway_id) > 0 ? Number(row.gateway_id) : 0,
    egressPoolId: Number(row.egress_pool_id) > 0 ? Number(row.egress_pool_id) : 0,
    // Blank legacy values mean unrestricted. Keep that distinct from a
    // restricted account whose stored values need validation.
    allowedPorts: ports.length
      ? ports.map((p) => parseInt(p, 10)).filter((p) => Number.isInteger(p) && p > 0 && p <= 65535)
      : null,
    allowHttp: !!row.allow_http,
    allowSocks: !!row.allow_socks,
    enabled: !!row.enabled,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

function accountsAll() {
  return handle()
    .prepare('SELECT * FROM accounts ORDER BY id ASC')
    .all()
    .map(formatAccount);
}

// Internal-only engine generation boundary. Never return these rows from an API.
function accountsForEngine() {
  return handle()
    .prepare('SELECT * FROM accounts ORDER BY id ASC')
    .all()
    .map((row) => {
      const ports = splitList(row.allowed_ports);
      return Object.assign(formatAccount(row), {
        passwordHash: row.password_hash || '',
        // null is the unrestricted sentinel. Preserve every non-empty legacy
        // value so malformed restrictions fail closed in engine generation.
        allowedPorts: ports.length ? ports.map((port) => Number(port)) : null
      });
    });
}

function accountById(id) {
  const row = handle().prepare('SELECT * FROM accounts WHERE id = ?').get(Number(id));
  return formatAccount(row);
}

function accountByUsername(username) {
  const row = handle().prepare('SELECT * FROM accounts WHERE username = ?').get(String(username));
  return formatAccount(row);
}

function accountCreate(data) {
  const stamp = now();
  const username = String(data.username || '').trim();
  if (!username) throw new Error('Account username is required');
  const passwordHash = data.passwordHash != null ? String(data.passwordHash).trim() : String(data.password_hash || '').trim();
  const ipLow = data.ipLow != null ? String(data.ipLow).trim() : String(data.ip_low || '').trim();
  const ipHigh = data.ipHigh != null ? String(data.ipHigh).trim() : String(data.ip_high || '').trim();
  const networks = Array.isArray(data.networks) ? data.networks.join(', ') : String(data.networks || '');
  let filterIds = [];
  if (Array.isArray(data.webFilterIds)) {
    filterIds = data.webFilterIds.map(Number).filter((n) => Number.isInteger(n) && n > 0);
  } else if (data.webFilterId != null && data.webFilterId !== '' && Number(data.webFilterId) > 0) {
    filterIds = [Number(data.webFilterId)];
  }
  const webFilterId = filterIds[0] || null;
  const webFilterIdsStr = filterIds.join(', ');
  const outgoingIp = data.outgoingIp != null ? String(data.outgoingIp || '0.0.0.0').trim() : String(data.outgoing_ip || '0.0.0.0').trim();
  const gatewayId = Number(data.gatewayId ?? data.gateway_id ?? 0) > 0 ? Number(data.gatewayId ?? data.gateway_id) : 0;
  const requestedPool = resolvePoolId(data, ['egressPoolId', 'egress_pool_id']);
  const egressPoolId = requestedPool && requestedPool > 0 ? requestedPool : 0;
  if (egressPoolId && !poolById(egressPoolId)) {
    const err = new Error('Unknown egress pool id: ' + egressPoolId);
    err.code = 'invalid_egress_pool';
    throw err;
  }
  const portsArr = Array.isArray(data.allowedPorts)
    ? data.allowedPorts.map((p) => parseInt(p, 10)).filter((p) => Number.isInteger(p) && p > 0)
    : splitList(data.allowedPorts || data.allowed_ports || '80,443,8080,8443').map((p) => parseInt(p, 10)).filter((p) => Number.isInteger(p) && p > 0);
  const allowedPorts = portsArr.join(',');
  const allowHttp = data.allowHttp != null ? (data.allowHttp ? 1 : 0) : data.allow_http != null ? (data.allow_http ? 1 : 0) : 1;
  const allowSocks = data.allowSocks != null ? (data.allowSocks ? 1 : 0) : data.allow_socks != null ? (data.allow_socks ? 1 : 0) : 1;
  const enabled = data.enabled != null ? (data.enabled ? 1 : 0) : data.enabled === 0 ? 0 : 1;

  const info = handle()
    .prepare(
      `INSERT INTO accounts (username, password_hash, ip_low, ip_high, networks, web_filter_id, web_filter_ids, outgoing_ip, gateway_id, egress_pool_id, allowed_ports, allow_http, allow_socks, enabled, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(username, passwordHash, ipLow, ipHigh, networks, webFilterId, webFilterIdsStr, outgoingIp, gatewayId, egressPoolId, allowedPorts, allowHttp, allowSocks, enabled, stamp, stamp);
  return accountById(Number(info.lastInsertRowid));
}

function accountUpdate(id, data) {
  const existing = handle().prepare('SELECT * FROM accounts WHERE id = ?').get(Number(id));
  if (!existing) return null;
  const username = data.username != null ? String(data.username).trim() : existing.username;
  let passwordHash = existing.password_hash;
  if (data.passwordHash != null) passwordHash = String(data.passwordHash).trim();
  else if (data.password_hash != null) passwordHash = String(data.password_hash).trim();
  const ipLow = data.ipLow != null ? String(data.ipLow).trim() : data.ip_low != null ? String(data.ip_low).trim() : existing.ip_low;
  const ipHigh = data.ipHigh != null ? String(data.ipHigh).trim() : data.ip_high != null ? String(data.ip_high).trim() : existing.ip_high;
  const networks = data.networks != null
    ? (Array.isArray(data.networks) ? data.networks.join(', ') : String(data.networks || ''))
    : existing.networks;
  let filterIds = existing.web_filter_ids ? splitList(existing.web_filter_ids).map(Number).filter((n) => Number.isInteger(n) && n > 0) : (existing.web_filter_id ? [existing.web_filter_id] : []);
  if (Array.isArray(data.webFilterIds)) {
    filterIds = data.webFilterIds.map(Number).filter((n) => Number.isInteger(n) && n > 0);
  } else if (data.webFilterId !== undefined) {
    filterIds = data.webFilterId && Number(data.webFilterId) > 0 ? [Number(data.webFilterId)] : [];
  } else if (Array.isArray(data.web_filter_ids)) {
    filterIds = data.web_filter_ids.map(Number).filter((n) => Number.isInteger(n) && n > 0);
  }
  const webFilterId = filterIds[0] || null;
  const webFilterIdsStr = filterIds.join(', ');
  const outgoingIp = data.outgoingIp != null ? String(data.outgoingIp || '0.0.0.0').trim() : data.outgoing_ip != null ? String(data.outgoing_ip).trim() : existing.outgoing_ip;
  const gatewayId = data.gatewayId !== undefined
    ? (Number(data.gatewayId) > 0 ? Number(data.gatewayId) : 0)
    : data.gateway_id !== undefined ? (Number(data.gateway_id) > 0 ? Number(data.gateway_id) : 0) : existing.gateway_id;
  const requestedPool = resolvePoolId(data, ['egressPoolId', 'egress_pool_id']);
  const egressPoolId = requestedPool === null ? (Number(existing.egress_pool_id) || 0) : (requestedPool > 0 ? requestedPool : 0);
  if (egressPoolId && !poolById(egressPoolId)) {
    const err = new Error('Unknown egress pool id: ' + egressPoolId);
    err.code = 'invalid_egress_pool';
    throw err;
  }
  let allowedPorts = existing.allowed_ports;
  if (data.allowedPorts != null) {
    const portsArr = Array.isArray(data.allowedPorts)
      ? data.allowedPorts.map((p) => parseInt(p, 10)).filter((p) => Number.isInteger(p) && p > 0)
      : splitList(data.allowedPorts).map((p) => parseInt(p, 10)).filter((p) => Number.isInteger(p) && p > 0);
    allowedPorts = portsArr.join(',');
  } else if (data.allowed_ports != null) {
    const portsArr = Array.isArray(data.allowed_ports)
      ? data.allowed_ports.map((p) => parseInt(p, 10)).filter((p) => Number.isInteger(p) && p > 0)
      : splitList(data.allowed_ports).map((p) => parseInt(p, 10)).filter((p) => Number.isInteger(p) && p > 0);
    allowedPorts = portsArr.join(',');
  }
  const allowHttp = data.allowHttp != null ? (data.allowHttp ? 1 : 0) : data.allow_http != null ? (data.allow_http ? 1 : 0) : existing.allow_http;
  const allowSocks = data.allowSocks != null ? (data.allowSocks ? 1 : 0) : data.allow_socks != null ? (data.allow_socks ? 1 : 0) : existing.allow_socks;
  const enabled = data.enabled != null ? (data.enabled ? 1 : 0) : existing.enabled;

  handle()
    .prepare(
      `UPDATE accounts
       SET username = ?, password_hash = ?, ip_low = ?, ip_high = ?, networks = ?, web_filter_id = ?, web_filter_ids = ?,
           outgoing_ip = ?, gateway_id = ?, egress_pool_id = ?, allowed_ports = ?, allow_http = ?, allow_socks = ?, enabled = ?, updated_at = ?
       WHERE id = ?`
    )
    .run(username, passwordHash, ipLow, ipHigh, networks, webFilterId, webFilterIdsStr, outgoingIp, gatewayId, egressPoolId, allowedPorts, allowHttp, allowSocks, enabled, now(), Number(id));
  return accountById(Number(id));
}

function accountDelete(id) {
  const info = handle().prepare('DELETE FROM accounts WHERE id = ?').run(Number(id));
  return Number(info.changes) > 0;
}

module.exports = {
  open,
  handle,
  transaction,
  migrateDatabase,
  validateDatabaseModes,
  assertWebFilterMode,
  assertGatewayType,
  getPath: () => dbPath,
  now,
  settingGet,
  settingSet,
  settingsAll,
  listAll,
  listByName,
  listById,
  listCreate,
  listRename,
  listDelete,
  renameListReferences,
  listTouch,
  entryAdd,
  entryRemove,
  entryExists,
  entriesPage,
  entriesAll,
  entriesCount,
  listsHaving,
  duplicateReport,
  stats,
  mappingAll,
  mappingSet,
  mappingClear,
  auditAdd,
  auditList,
  auditPrune,
  attemptPrune,
  backupRowsPrune,
  sessionAdd,
  sessionGet,
  sessionDelete,
  sessionDeleteById,
  sessionRevokeOthers,
  sessionRevokeAll,
  sessionPurge,
  sessionAll,
  attemptGet,
  attemptFail,
  attemptReset,
  backupAdd,
  backupList,
  gatewaysAll,
  gatewaysForEngine,
  gatewayById,
  gatewayByIdWithSecret,
  gatewayByName,
  gatewayCreate,
  gatewayUpdate,
  gatewayDelete,
  webFiltersAll,
  webFilterById,
  webFilterByName,
  webFilterAccounts,
  webFilterCreate,
  webFilterUpdate,
  webFilterDelete,
  poolsAll,
  poolById,
  poolByName,
  poolCreate,
  poolUpdate,
  poolDelete,
  poolReferences,
  clearPoolReference,
  normalizePoolMembers,
  assertPoolStrategy,
  accountsAll,
  accountsForEngine,
  accountById,
  accountByUsername,
  accountCreate,
  accountUpdate,
  accountDelete
};
