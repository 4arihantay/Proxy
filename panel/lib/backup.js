'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const databaseFile = path.join(__dirname, 'db.js');
const databaseStore = fs.existsSync(databaseFile) ? require(databaseFile) : require(path.join(__dirname, 'atproxy-db.js'));
const configFile = path.join(__dirname, 'config.js');
const { validatePanelConfig } = fs.existsSync(configFile) ? require(configFile) : require(path.join(__dirname, 'atproxy-config.js'));

const PENDING_FILE = 'pending-restore.json';
const ROLLBACK_DIR = 'restore-rollback';

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function syncFile(file) {
  let fd;
  try {
    fd = fs.openSync(file, 'r+');
    fs.fsyncSync(fd);
  } catch (err) { /* volume rejects explicit sync */ }
  finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch (err) { /* ignore */ } } }
}

function atomicWrite(file, data) {
  ensureDir(path.dirname(file));
  const temp = file + '.tmp-' + process.pid + '-' + crypto.randomBytes(6).toString('hex');
  fs.writeFileSync(temp, data, { mode: 0o600 });
  // Flush to disk before the rename so a power cut cannot lose the file that
  // the atomic rename already "committed".
  syncFile(temp);
  fs.renameSync(temp, file);
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function backupStamp() {
  return new Date().toISOString().replace(/[:.]/g, '-') + '-' + process.pid + '-' + crypto.randomBytes(3).toString('hex');
}

function snapshot(source, targetName, dataDir, store, reason) {
  if (!fs.existsSync(source)) return null;
  const dir = path.join(dataDir, 'backups');
  ensureDir(dir);
  const target = path.join(dir, targetName + '.' + backupStamp() + '.bak');
  const bytes = fs.readFileSync(source);
  fs.writeFileSync(target, bytes, { mode: 0o600, flag: 'wx' });
  syncFile(target);
  // Verify SQLite snapshots at creation time, not only at restore time: a
  // corrupt backup discovered during an outage is worse than no backup.
  if (targetName.endsWith('.db') || path.basename(targetName) === 'atproxy.db') quickCheck(target);
  store.backupAdd(path.basename(target), targetName, reason || 'manual backup', bytes.length);
  return { name: path.basename(target), target: targetName, size: bytes.length, path: target };
}

function createBackups(options) {
  const store = options.store;
  const dataDir = options.dataDir;
  const dir = path.join(dataDir, 'backups');
  ensureDir(dir);
  const dbTarget = path.join(dir, 'atproxy.db.' + backupStamp() + '.bak');
  // VACUUM INTO uses SQLite's online backup path and includes committed WAL data.
  store.handle().prepare('VACUUM INTO ?').run(dbTarget);
  quickCheck(dbTarget);
  const size = fs.statSync(dbTarget).size;
  store.backupAdd(path.basename(dbTarget), 'atproxy.db', options.reason || 'manual backup', size);
  const created = [{ name: path.basename(dbTarget), target: 'atproxy.db', size, path: dbTarget }];
  const panel = snapshot(options.configPath, 'panel.config.json', dataDir, store, options.reason || 'manual backup');
  if (panel) created.push(panel);
  const engineConfig = snapshot(options.engineConfigPath, 'engine.config.json', dataDir, store, options.reason || 'manual backup');
  if (engineConfig) created.push(engineConfig);
  return created;
}

function quickCheck(file) {
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    db.exec('PRAGMA foreign_keys = ON');
    const row = db.prepare('PRAGMA quick_check').get();
    if (!row || String(Object.values(row)[0]).toLowerCase() !== 'ok') throw new Error('SQLite integrity check failed');
  } finally {
    db.close();
  }
}

function validBackupName(name) {
  return typeof name === 'string' && /^[A-Za-z0-9._-]+\.bak$/i.test(name) && !name.includes('..');
}

function replaceFile(source, target) {
  const token = process.pid + '-' + crypto.randomBytes(6).toString('hex');
  const stage = target + '.restore-' + token;
  const previous = target + '.previous-' + token;
  fs.copyFileSync(source, stage);
  let movedPrevious = false;
  try {
    if (fs.existsSync(target)) {
      fs.renameSync(target, previous);
      movedPrevious = true;
    }
    fs.renameSync(stage, target);
  } catch (err) {
    try { fs.unlinkSync(stage); } catch (cleanupErr) { /* ignore */ }
    if (movedPrevious) fs.renameSync(previous, target);
    throw err;
  }
  try { fs.unlinkSync(previous); } catch (err) { /* ignore */ }
}

function inside(file, dir) {
  const relative = path.relative(path.resolve(dir), path.resolve(file));
  return relative && !relative.startsWith('..') && !path.isAbsolute(relative);
}

function resolveDbPath(options) {
  let dbPath = options.dbPath;
  if (dbPath === undefined) {
    if (!options.store || typeof options.store.getPath !== 'function') throw new Error('Database restore path is unavailable');
    dbPath = options.store.getPath();
  }
  if (typeof dbPath !== 'string' || !dbPath.trim()) throw new Error('Invalid database restore path');
  return path.resolve(dbPath);
}

function removeDatabaseSidecars(file) {
  for (const suffix of ['-wal', '-shm']) {
    try { fs.unlinkSync(file + suffix); } catch (err) { /* ignore */ }
  }
}

function cleanupPreflight(file) {
  removeDatabaseSidecars(file);
  try { fs.unlinkSync(file); } catch (err) { /* ignore */ }
}

function preflight(item, options) {
  const backupsDir = path.join(options.dataDir, 'backups');
  if (!item || typeof item.source !== 'string' || typeof item.target !== 'string' ||
    !inside(item.source, backupsDir) || !validBackupName(path.basename(item.source))) {
    throw new Error('Invalid restore source');
  }
  const allowed = new Map([
    [resolveDbPath(options), 'atproxy.db'],
    [path.resolve(options.configPath), 'panel.config.json']
  ]);
  if (allowed.get(path.resolve(item.target)) !== item.kind) throw new Error('Pending restore target is not allowed');
  if (!fs.existsSync(item.source)) throw new Error(path.basename(item.source) + ' not found');
  if (sha256(item.source) !== item.sha256) throw new Error('Pending restore checksum mismatch');

  if (item.kind === 'atproxy.db') {
    quickCheck(item.source);
    // Boot applies pending restores before the singleton store is open; these
    // migration helpers operate only on the explicit temporary handle.
    const migrationStore = options.store || databaseStore;
    if (typeof migrationStore.migrateDatabase !== 'function' || typeof migrationStore.validateDatabaseModes !== 'function') {
      throw new Error('Database migration validation is unavailable');
    }
    const temp = path.join(options.dataDir, '.restore-preflight-' + process.pid + '-' + crypto.randomBytes(8).toString('hex') + '.db');
    let database = null;
    try {
      fs.copyFileSync(item.source, temp);
      database = new DatabaseSync(temp);
      database.exec('PRAGMA foreign_keys = ON');
      database.exec('PRAGMA busy_timeout = 5000');
      migrationStore.migrateDatabase(database);
      migrationStore.validateDatabaseModes(database);
      database.close();
      database = null;
      quickCheck(temp);
      if (typeof options.validateDatabase === 'function') options.validateDatabase(item.source, temp);
    } finally {
      if (database) {
        try { database.close(); } catch (err) { /* preserve original failure */ }
      }
      cleanupPreflight(temp);
    }
  } else if (item.kind === 'panel.config.json') {
    const parsed = JSON.parse(fs.readFileSync(item.source, 'utf8').replace(/^\uFEFF/, ''));
    validatePanelConfig(parsed, options.configBaseDir || path.dirname(options.configPath));
    if (typeof options.validateConfig === 'function') options.validateConfig(parsed, item.source);
  }
}

function stageRestore(options) {
  if (typeof options.name !== 'string') throw new Error('Invalid backup name');
  const name = options.name;
  if (!validBackupName(name)) throw new Error('Invalid backup name');
  if (fs.existsSync(path.join(options.dataDir, PENDING_FILE))) throw new Error('A restore is already pending');
  const store = options.store;
  const record = store.backupList().find((row) => row.file === name);
  if (!record) throw new Error(name + ' not found');
  const source = path.join(options.dataDir, 'backups', name);
  if (!fs.existsSync(source)) throw new Error(name + ' not found');
  const targetName = String(record.target || '');
  if (targetName !== 'atproxy.db' && targetName !== 'panel.config.json') {
    throw new Error('Only SQLite and panel configuration snapshots can be staged for restore');
  }
  const dbPath = resolveDbPath(options);
  const target = targetName === 'atproxy.db' ? dbPath : options.configPath;
  const item = { source: path.resolve(source), target: path.resolve(target), kind: targetName, sha256: sha256(source) };
  try {
    preflight(item, Object.assign({}, options, { dbPath }));
  } catch (err) {
    err.statusCode = 400;
    err.code = 'invalid_restore';
    throw err;
  }
  const pending = {
    version: 1,
    phase: 'staged',
    createdAt: new Date().toISOString(),
    files: [item]
  };
  atomicWrite(path.join(options.dataDir, PENDING_FILE), JSON.stringify(pending, null, 2) + '\r\n');
  return { pendingRestart: true, target: targetName, name };
}

function hasPendingRestore(dataDir) {
  return fs.existsSync(path.join(dataDir, PENDING_FILE));
}

function loadPending(dataDir) {
  const file = path.join(dataDir, PENDING_FILE);
  if (!fs.existsSync(file)) return null;
  const pending = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!pending || pending.version !== 1 || !['staged', 'applied'].includes(pending.phase) ||
    !Array.isArray(pending.files) || pending.files.length !== 1) {
    throw new Error('Invalid pending restore descriptor: exactly one staged file is required');
  }
  for (const item of pending.files) {
    if (!item || typeof item.source !== 'string' || typeof item.target !== 'string' ||
      typeof item.sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(item.sha256)) {
      throw new Error('Invalid pending restore file descriptor');
    }
  }
  return pending;
}

function validatePendingTargets(pending, options) {
  const allowed = new Map([
    [resolveDbPath(options), 'atproxy.db'],
    [path.resolve(options.configPath), 'panel.config.json']
  ]);
  for (const item of pending.files) {
    if (!inside(item.source, path.join(options.dataDir, 'backups'))) {
      throw new Error('Pending restore source is outside the backup directory');
    }
    if (allowed.get(path.resolve(item.target)) !== item.kind) throw new Error('Pending restore target is not allowed');
  }
}

function snapshotConfig(target, file) {
  if (!fs.existsSync(target)) return { target: path.resolve(target), existed: false };
  fs.copyFileSync(target, file);
  return { target: path.resolve(target), path: path.resolve(file), existed: true, sha256: sha256(file) };
}

function createRollbackMarker(pending, options) {
  const directory = path.join(options.dataDir, ROLLBACK_DIR + '-' + backupStamp());
  const dbPath = resolveDbPath(options);
  ensureDir(directory);
  try {
    const dbFile = path.join(directory, 'atproxy.db.bak');
    const db = fs.existsSync(dbPath)
      ? (() => {
          const current = new DatabaseSync(dbPath);
          try { current.prepare('VACUUM INTO ?').run(dbFile); } finally { current.close(); }
          return { target: dbPath, path: dbFile, existed: true, sha256: sha256(dbFile) };
        })()
      : { target: dbPath, existed: false };
    const config = snapshotConfig(options.configPath, path.join(directory, 'panel.config.json.bak'));
    const marker = Object.assign({}, pending, {
      phase: 'applied',
      rollback: { directory: path.resolve(directory), db, config }
    });
    atomicWrite(path.join(options.dataDir, PENDING_FILE), JSON.stringify(marker, null, 2) + '\r\n');
    return marker;
  } catch (err) {
    try { fs.rmSync(directory, { recursive: true, force: true }); } catch (cleanupErr) { /* ignore */ }
    throw err;
  }
}

function validateRollbackMarker(pending, options) {
  const rollback = pending.rollback;
  if (!rollback || typeof rollback.directory !== 'string' || !inside(rollback.directory, options.dataDir) ||
    path.dirname(path.resolve(rollback.directory)) !== path.resolve(options.dataDir) ||
    !path.basename(rollback.directory).startsWith(ROLLBACK_DIR + '-')) {
    throw new Error('Pending restore has no valid rollback marker');
  }
  if (!rollback.db || !rollback.config || rollback.db.target !== resolveDbPath(options) ||
    rollback.config.target !== path.resolve(options.configPath)) {
    throw new Error('Pending restore rollback targets do not match');
  }
  for (const item of [rollback.db, rollback.config]) {
    if (typeof item.existed !== 'boolean') throw new Error('Invalid rollback marker');
    if (item.existed && (!inside(item.path, rollback.directory) || sha256(item.path) !== item.sha256)) {
      throw new Error('Pending restore rollback checksum mismatch');
    }
  }
}

function cleanupRestore(dataDir, pending) {
  try { fs.unlinkSync(path.join(dataDir, PENDING_FILE)); } catch (err) { if (err.code !== 'ENOENT') throw err; }
  if (pending.rollback && pending.rollback.directory) {
    try { fs.rmSync(pending.rollback.directory, { recursive: true, force: true }); } catch (err) { /* cleanup is best effort */ }
  }
}

function rollbackPendingRestore(options) {
  const pending = loadPending(options.dataDir);
  if (!pending) return null;
  if (pending.phase !== 'applied') throw new Error('Restore has not been applied');
  validateRollbackMarker(pending, options);
  if (typeof options.beforeRollback === 'function') options.beforeRollback();
  const errors = [];
  for (const key of ['db', 'config']) {
    const item = pending.rollback[key];
    try {
      if (item.existed) replaceFile(item.path, item.target);
      else {
        try { fs.unlinkSync(item.target); } catch (err) { if (err.code !== 'ENOENT') throw err; }
      }
      if (key === 'db') removeDatabaseSidecars(item.target);
    } catch (err) {
      errors.push(key + ': ' + err.message);
    }
  }
  if (errors.length) throw new Error('Restore rollback failed; marker retained: ' + errors.join('; '));
  cleanupRestore(options.dataDir, pending);
  return pending;
}

function completePendingRestore(options) {
  const pending = loadPending(options.dataDir);
  if (!pending) return null;
  if (pending.phase !== 'applied') throw new Error('Restore has not been applied');
  validateRollbackMarker(pending, options);
  cleanupRestore(options.dataDir, pending);
  return pending;
}

function applyPendingRestore(options) {
  const pending = loadPending(options.dataDir);
  if (!pending) return null;
  if (pending.phase === 'applied') {
    // A prior process stopped after replacement but before startup validation.
    // Restore the referenced originals instead of applying the snapshot twice.
    rollbackPendingRestore(options);
    return null;
  }
  validatePendingTargets(pending, options);
  for (const item of pending.files) preflight(item, options);
  const marker = createRollbackMarker(pending, options);
  try {
    for (const item of marker.files) {
      replaceFile(item.source, item.target);
      if (item.kind === 'atproxy.db') removeDatabaseSidecars(item.target);
    }
    if (typeof options.afterApply === 'function') options.afterApply(marker);
  } catch (err) {
    try {
      rollbackPendingRestore(Object.assign({}, options, { beforeRollback: options.beforeRollback }));
    } catch (rollbackErr) {
      err.rollbackError = rollbackErr.message;
    }
    throw err;
  }
  return marker;
}

function restoreEngineConfig(options) {
  const name = String(options.name || '');
  if (!validBackupName(name)) throw new Error('Invalid backup name');
  const record = options.store.backupList().find((row) => row.file === name);
  if (!record || record.target !== 'engine.config.json') throw new Error('Engine configuration snapshot not found');
  const source = path.join(options.dataDir, 'backups', name);
  if (!fs.existsSync(source)) throw new Error(name + ' not found');
  if (typeof options.validateEngineConfig !== 'function') throw new Error('Engine configuration validation is unavailable');
  const parsed = JSON.parse(fs.readFileSync(source, 'utf8').replace(/^\uFEFF/, ''));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid engine configuration snapshot');
  options.validateEngineConfig(parsed, source);

  const target = path.resolve(options.engineConfigPath);
  const rollback = fs.existsSync(target)
    ? { existed: true, bytes: fs.readFileSync(target) }
    : { existed: false };
  replaceFile(source, target);
  try {
    if (typeof options.afterApply === 'function') options.afterApply();
  } catch (err) {
    try {
      if (rollback.existed) atomicWrite(target, rollback.bytes);
      else {
        try { fs.unlinkSync(target); } catch (cleanupErr) { if (cleanupErr.code !== 'ENOENT') throw cleanupErr; }
      }
    } catch (rollbackErr) {
      err.rollbackError = rollbackErr.message;
    }
    throw err;
  }
  return { restored: 'engine.config.json', restartRequired: true };
}

// pruneBackups keeps the newest keepPerTarget snapshot files per logical
// target (atproxy.db, panel.config.json, engine.config.json) and deletes the
// rest. Without this, every auto backup adds ~400 KB forever and slows
// startup, backup, and restore. Returns the removed file names.
function pruneBackups(options) {
  const dir = path.join(options.dataDir, 'backups');
  const keep = Math.max(1, Number(options.keepPerTarget) || 5);
  if (!fs.existsSync(dir)) return [];
  const byTarget = new Map();
  for (const entry of fs.readdirSync(dir)) {
    if (!/\.bak$/i.test(entry)) continue;
    const match = /^(.*)\.[0-9T:.-]+-\d+-[a-f0-9]+\.bak$/i.exec(entry);
    const target = match ? match[1] : entry;
    const list = byTarget.get(target) || [];
    list.push(entry);
    byTarget.set(target, list);
  }
  const removed = [];
  for (const [, names] of byTarget) {
    // Snapshot names embed an ISO timestamp; lexical order matches time order.
    names.sort();
    for (const stale of names.slice(0, Math.max(0, names.length - keep))) {
      try {
        fs.unlinkSync(path.join(dir, stale));
        removed.push(stale);
      } catch (err) { /* concurrent maintenance may already have removed it */ }
    }
  }
  return removed;
}

module.exports = {
  PENDING_FILE,
  atomicWrite,
  createBackups,
  pruneBackups,
  quickCheck,
  validBackupName,
  hasPendingRestore,
  stageRestore,
  applyPendingRestore,
  rollbackPendingRestore,
  completePendingRestore,
  restoreEngineConfig
};
