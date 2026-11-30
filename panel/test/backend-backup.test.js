'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const store = require('../lib/db');
const backup = require('../lib/backup');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atproxy-backup-'));
  const configPath = path.join(dir, 'panel.config.json');
  const engineConfigPath = path.join(dir, 'engine.config.json');
  fs.writeFileSync(configPath, JSON.stringify({
    passwordHash: 'scrypt$' + '11'.repeat(16) + '$' + '22'.repeat(64),
    forcePasswordChange: false
  }));
  fs.writeFileSync(engineConfigPath, JSON.stringify({ admin: { token: 'engine-secret', listen: '127.0.0.1:18080' } }));
  let database = store.open(path.join(dir, 'data'));
  t.after(() => {
    try { database.close(); } catch (err) { /* already closed */ }
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return {
    dir,
    dataDir: path.join(dir, 'data'),
    configPath,
    engineConfigPath,
    dbPath: path.join(dir, 'data', 'atproxy.db'),
    close: () => database.close(),
    reopen: () => { database = store.open(path.join(dir, 'data')); }
  };
}

function restoreOptions(context) {
  return {
    dataDir: context.dataDir,
    dbPath: context.dbPath,
    configPath: context.configPath,
    engineConfigPath: context.engineConfigPath
  };
}

function readPending(context) {
  return JSON.parse(fs.readFileSync(path.join(context.dataDir, backup.PENDING_FILE), 'utf8'));
}

function rollbackDirectories(context) {
  return fs.readdirSync(context.dataDir).filter((name) => name.startsWith('restore-rollback-'));
}

test('manual backups contain a consistent SQLite image and both config snapshots', (t) => {
  const context = fixture(t);
  store.handle().exec('PRAGMA wal_autocheckpoint = 0');
  store.settingSet('marker', 'before-backup');
  store.listCreate('Backed Up', 'Backed Up.txt');
  assert.ok(fs.existsSync(context.dbPath + '-wal'), 'committed data should still be in the WAL');
  const created = backup.createBackups({
    store,
    dataDir: context.dataDir,
    configPath: context.configPath,
    engineConfigPath: context.engineConfigPath,
    reason: 'test backup'
  });
  assert.deepEqual(created.map((item) => item.target).sort(), ['atproxy.db', 'engine.config.json', 'panel.config.json']);
  const dbBackup = created.find((item) => item.target === 'atproxy.db');
  assert.doesNotThrow(() => backup.quickCheck(dbBackup.path));
  const image = new DatabaseSync(dbBackup.path, { readOnly: true });
  try {
    assert.equal(JSON.parse(image.prepare('SELECT value FROM settings WHERE key = ?').get('marker').value), 'before-backup');
    assert.equal(image.prepare('SELECT name FROM lists WHERE file = ?').get('Backed Up.txt').name, 'Backed Up');
  } finally {
    image.close();
  }
  assert.deepEqual(fs.readFileSync(created.find((item) => item.target === 'panel.config.json').path, 'utf8'), fs.readFileSync(context.configPath, 'utf8'));
  assert.deepEqual(fs.readFileSync(created.find((item) => item.target === 'engine.config.json').path, 'utf8'), fs.readFileSync(context.engineConfigPath, 'utf8'));
  assert.equal(store.backupList().length, 3);
});

test('DB restore is staged until apply and restores data after a controlled restart', (t) => {
  const context = fixture(t);
  store.listCreate('Before Backup', 'Before Backup.txt');
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const dbBackup = created.find((item) => item.target === 'atproxy.db');
  store.accountCreate({ username: 'after-backup', passwordHash: 'pbkdf2$sha256$10000$' + '11'.repeat(16) + '$' + '22'.repeat(32) });
  const stagingStore = Object.assign({}, store, { getPath: () => path.join(context.dir, 'ignored.db') });
  const stageOptions = {
    store: stagingStore,
    dataDir: context.dataDir,
    dbPath: context.dbPath,
    configPath: context.configPath,
    name: dbBackup.name
  };
  const staged = backup.stageRestore(stageOptions);
  assert.deepEqual(staged, { pendingRestart: true, target: 'atproxy.db', name: dbBackup.name });
  const pendingFile = path.join(context.dataDir, backup.PENDING_FILE);
  const descriptorText = fs.readFileSync(pendingFile, 'utf8');
  const descriptor = readPending(context);
  assert.equal(descriptor.version, 1);
  assert.equal(descriptor.phase, 'staged');
  assert.equal(descriptor.files.length, 1);
  assert.equal(descriptor.files[0].kind, 'atproxy.db');
  assert.equal(descriptor.files[0].source, path.join(context.dataDir, 'backups', dbBackup.name));
  assert.equal(descriptor.files[0].target, context.dbPath, 'an explicit dbPath must take precedence over store.getPath()');
  assert.match(descriptor.files[0].sha256, /^[a-f0-9]{64}$/);
  assert.equal(store.accountByUsername('after-backup').username, 'after-backup');
  assert.throws(() => backup.stageRestore(stageOptions), /already pending/);
  assert.equal(fs.readFileSync(pendingFile, 'utf8'), descriptorText);

  const options = restoreOptions(context);
  assert.throws(() => backup.completePendingRestore(options), /Restore has not been applied/);
  assert.throws(() => backup.rollbackPendingRestore(options), /Restore has not been applied/);
  assert.equal(fs.readFileSync(pendingFile, 'utf8'), descriptorText);
  assert.equal(store.accountByUsername('after-backup').username, 'after-backup');

  context.close();
  const pending = backup.applyPendingRestore(options);
  assert.equal(pending.phase, 'applied');
  assert.equal(pending.files.length, 1);
  assert.equal(pending.files[0].target, context.dbPath);
  assert.equal(pending.rollback.db.existed, true);
  assert.equal(pending.rollback.db.target, context.dbPath);
  assert.equal(pending.rollback.config.existed, true);
  assert.equal(readPending(context).phase, 'applied');
  assert.equal(rollbackDirectories(context).length, 1);
  assert.ok(fs.existsSync(pendingFile));
  context.reopen();
  assert.equal(store.accountByUsername('after-backup'), null);
  assert.equal(store.listByName('Before Backup').name, 'Before Backup');
  const completed = backup.completePendingRestore(options);
  assert.equal(completed.phase, 'applied');
  assert.ok(!fs.existsSync(pendingFile));
  assert.ok(!fs.existsSync(pending.rollback.directory));
  assert.deepEqual(rollbackDirectories(context), []);
  assert.equal(backup.completePendingRestore(options), null);
  assert.equal(backup.applyPendingRestore(options), null);
});

test('staging rejects invalid explicit database paths instead of falling back', (t) => {
  const context = fixture(t);
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const dbBackup = created.find((item) => item.target === 'atproxy.db');
  for (const dbPath of ['', null, 42]) {
    assert.throws(() => backup.stageRestore({
      store, dataDir: context.dataDir, dbPath, configPath: context.configPath, name: dbBackup.name
    }), /Invalid database restore path/);
  }
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
  assert.equal(store.settingGet('marker', 'unchanged'), 'unchanged');
});

test('staging rejects invalid names and corrupt snapshots without changing the target', (t) => {
  const context = fixture(t);
  assert.throws(() => backup.stageRestore({
    store, dataDir: context.dataDir, configPath: context.configPath, name: '../secret.bak'
  }), /Invalid backup name/);
  assert.throws(() => backup.stageRestore({
    store, dataDir: context.dataDir, configPath: context.configPath, name: 'missing.bak'
  }), /not found/);

  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const panel = created.find((item) => item.target === 'panel.config.json');
  const source = path.join(context.dataDir, 'backups', panel.name);
  fs.writeFileSync(source, '{broken json');
  assert.throws(() => backup.stageRestore({
    store, dataDir: context.dataDir, configPath: context.configPath, name: panel.name
  }), SyntaxError);
  assert.equal(JSON.parse(fs.readFileSync(context.configPath, 'utf8')).forcePasswordChange, false);
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
});

test('restore preflight rejects semantically invalid database modes', (t) => {
  const context = fixture(t);
  store.settingSet('live', 'unchanged');
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const dbBackup = created.find((item) => item.target === 'atproxy.db');
  const source = path.join(context.dataDir, 'backups', dbBackup.name);
  const damaged = new DatabaseSync(source);
  try {
    damaged.prepare('INSERT INTO web_filters (name, mode, created_at, updated_at) VALUES (?, ?, ?, ?)')
      .run('Broken Filter', 'invalid-mode', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  } finally {
    damaged.close();
  }
  assert.throws(() => backup.stageRestore({
    store, dataDir: context.dataDir, configPath: context.configPath, name: dbBackup.name
  }), (err) => err.statusCode === 400 && err.code === 'invalid_restore' && /Invalid stored web filter mode/.test(err.message));
  assert.equal(store.settingGet('live'), 'unchanged');
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
  assert.ok(!fs.readdirSync(context.dataDir).some((name) => name.startsWith('.restore-preflight-')));
});

test('restore preflight migrates a temporary database image without mutating the snapshot', (t) => {
  const context = fixture(t);
  store.settingSet('live', 'unchanged');
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const dbBackup = created.find((item) => item.target === 'atproxy.db');
  const source = path.join(context.dataDir, 'backups', dbBackup.name);
  const legacy = new DatabaseSync(source);
  try {
    legacy.exec("DROP TABLE sessions; CREATE TABLE sessions (token TEXT PRIMARY KEY, created_at TEXT NOT NULL, expires_at INTEGER NOT NULL, ip TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '')");
    legacy.prepare("DELETE FROM schema_meta WHERE key = 'session_token_hash'").run();
  } finally {
    legacy.close();
  }
  let validated = false;
  const staged = backup.stageRestore({
    store,
    dataDir: context.dataDir,
    configPath: context.configPath,
    name: dbBackup.name,
    validateDatabase: (sourcePath, tempPath) => {
      validated = true;
      assert.equal(sourcePath, source);
      const migrated = new DatabaseSync(tempPath, { readOnly: true });
      try {
        const columns = migrated.prepare('PRAGMA table_info(sessions)').all().map((column) => column.name);
        assert.ok(columns.includes('token_hash'));
        assert.ok(columns.includes('id'));
        assert.ok(!columns.includes('token'));
      } finally {
        migrated.close();
      }
    }
  });
  assert.equal(staged.target, 'atproxy.db');
  assert.equal(validated, true);
  const unchanged = new DatabaseSync(source, { readOnly: true });
  try {
    const columns = unchanged.prepare('PRAGMA table_info(sessions)').all().map((column) => column.name);
    assert.ok(columns.includes('token'));
    assert.ok(!columns.includes('token_hash'));
  } finally {
    unchanged.close();
  }
  assert.equal(store.settingGet('live'), 'unchanged');
  assert.equal(readPending(context).phase, 'staged');
  assert.ok(!fs.readdirSync(context.dataDir).some((name) => name.startsWith('.restore-preflight-')));
});

test('restore preflight rejects semantically invalid panel configuration', (t) => {
  const context = fixture(t);
  const original = fs.readFileSync(context.configPath, 'utf8');
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const panel = created.find((item) => item.target === 'panel.config.json');
  fs.writeFileSync(path.join(context.dataDir, 'backups', panel.name), JSON.stringify({ port: 'not-a-port' }));
  assert.throws(() => backup.stageRestore({
    store, dataDir: context.dataDir, configPath: context.configPath, name: panel.name
  }), (err) => err.statusCode === 400 && err.code === 'invalid_restore' && /port/i.test(err.message));
  assert.equal(fs.readFileSync(context.configPath, 'utf8'), original);
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
});

test('post-replacement validation failure rolls back both database and config', (t) => {
  const context = fixture(t);
  store.settingSet('live', 'before');
  const originalConfig = fs.readFileSync(context.configPath, 'utf8');
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const panel = created.find((item) => item.target === 'panel.config.json');
  const liveConfig = JSON.parse(originalConfig);
  liveConfig.pacProxyHost = 'live.example';
  fs.writeFileSync(context.configPath, JSON.stringify(liveConfig));
  backup.stageRestore({ store, dataDir: context.dataDir, configPath: context.configPath, name: panel.name });
  context.close();
  const options = restoreOptions(context);
  let rollbackDirectory;

  assert.throws(() => backup.applyPendingRestore(Object.assign({}, options, {
    afterApply: (marker) => {
      rollbackDirectory = marker.rollback.directory;
      assert.equal(marker.phase, 'applied');
      assert.equal(marker.files[0].kind, 'panel.config.json');
      assert.equal(marker.files[0].target, context.configPath);
      assert.equal(readPending(context).phase, 'applied');
      fs.writeFileSync(context.configPath, '{broken after replacement');
      const changed = new DatabaseSync(context.dbPath);
      try {
        changed.prepare('UPDATE settings SET value = ? WHERE key = ?').run(JSON.stringify('after'), 'live');
      } finally {
        changed.close();
      }
      throw new Error('startup validation failed');
    }
  })), /startup validation failed/);
  assert.equal(fs.readFileSync(context.configPath, 'utf8'), JSON.stringify(liveConfig));
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
  assert.ok(rollbackDirectory);
  assert.ok(!fs.existsSync(rollbackDirectory));
  assert.deepEqual(rollbackDirectories(context), []);
  context.reopen();
  assert.equal(store.settingGet('live'), 'before');
});

test('an applied database restore can be explicitly rolled back until completion', (t) => {
  const context = fixture(t);
  store.settingSet('live', 'before');
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const dbBackup = created.find((item) => item.target === 'atproxy.db');
  store.settingSet('live', 'after');
  backup.stageRestore({ store, dataDir: context.dataDir, configPath: context.configPath, name: dbBackup.name });
  context.close();
  const options = restoreOptions(context);
  const marker = backup.applyPendingRestore(options);
  assert.equal(marker.phase, 'applied');
  assert.equal(marker.rollback.db.existed, true);
  assert.ok(fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));

  context.reopen();
  assert.equal(store.settingGet('live'), 'before');
  context.close();
  const rolledBack = backup.rollbackPendingRestore(options);
  assert.equal(rolledBack.phase, 'applied');
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
  assert.ok(!fs.existsSync(marker.rollback.directory));
  assert.deepEqual(rollbackDirectories(context), []);
  context.reopen();
  assert.equal(store.settingGet('live'), 'after');
  assert.equal(backup.completePendingRestore(options), null);
});

test('an applied marker from a crashed process automatically restores the prior live state', (t) => {
  const context = fixture(t);
  store.settingSet('live', 'before');
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const dbBackup = created.find((item) => item.target === 'atproxy.db');
  store.settingSet('live', 'after');
  backup.stageRestore({ store, dataDir: context.dataDir, configPath: context.configPath, name: dbBackup.name });
  context.close();
  const options = restoreOptions(context);
  const marker = backup.applyPendingRestore(options);
  assert.equal(marker.phase, 'applied');
  assert.equal(readPending(context).phase, 'applied');
  context.reopen();
  assert.equal(store.settingGet('live'), 'before');
  context.close();

  const crashed = new DatabaseSync(context.dbPath);
  try {
    crashed.prepare('UPDATE settings SET value = ? WHERE key = ?').run(JSON.stringify('crashed-live-state'), 'live');
  } finally {
    crashed.close();
  }
  assert.equal(backup.applyPendingRestore(options), null);
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
  assert.ok(!fs.existsSync(marker.rollback.directory));
  assert.deepEqual(rollbackDirectories(context), []);
  context.reopen();
  assert.equal(store.settingGet('live'), 'after');
});

test('a corrupt rollback marker is retained without replacing the applied database', (t) => {
  const context = fixture(t);
  store.settingSet('live', 'before');
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const dbBackup = created.find((item) => item.target === 'atproxy.db');
  store.settingSet('live', 'after');
  backup.stageRestore({ store, dataDir: context.dataDir, configPath: context.configPath, name: dbBackup.name });
  context.close();
  const options = restoreOptions(context);
  const marker = backup.applyPendingRestore(options);
  fs.appendFileSync(marker.rollback.db.path, 'corrupt');

  assert.throws(() => backup.applyPendingRestore(options), /rollback checksum mismatch/);
  assert.equal(readPending(context).phase, 'applied');
  assert.ok(fs.existsSync(marker.rollback.directory));
  const live = new DatabaseSync(context.dbPath, { readOnly: true });
  try {
    assert.equal(JSON.parse(live.prepare("SELECT value FROM settings WHERE key = 'live'").get().value), 'before');
  } finally {
    live.close();
  }
});

test('pending checksum mismatch leaves both the live config and pending descriptor intact', (t) => {
  const context = fixture(t);
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const panel = created.find((item) => item.target === 'panel.config.json');
  backup.stageRestore({ store, dataDir: context.dataDir, configPath: context.configPath, name: panel.name });
  const original = fs.readFileSync(context.configPath, 'utf8');
  const pendingFile = path.join(context.dataDir, backup.PENDING_FILE);
  const descriptorText = fs.readFileSync(pendingFile, 'utf8');
  fs.appendFileSync(path.join(context.dataDir, 'backups', panel.name), '\n');
  assert.throws(() => backup.applyPendingRestore(restoreOptions(context)), /checksum mismatch/);
  assert.equal(fs.readFileSync(context.configPath, 'utf8'), original);
  assert.equal(fs.readFileSync(pendingFile, 'utf8'), descriptorText);
  assert.deepEqual(rollbackDirectories(context), []);
});

test('pending source and target tampering is rejected without changing live files', (t) => {
  const context = fixture(t);
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const panel = created.find((item) => item.target === 'panel.config.json');
  const source = path.join(context.dataDir, 'backups', panel.name);
  backup.stageRestore({ store, dataDir: context.dataDir, configPath: context.configPath, name: panel.name });
  const original = fs.readFileSync(context.configPath, 'utf8');
  const pendingFile = path.join(context.dataDir, backup.PENDING_FILE);
  const descriptorText = fs.readFileSync(pendingFile, 'utf8');

  const outside = path.join(context.dir, 'outside.bak');
  fs.copyFileSync(source, outside);
  const outsideDescriptor = JSON.parse(descriptorText);
  outsideDescriptor.files[0].source = outside;
  const outsideText = JSON.stringify(outsideDescriptor);
  fs.writeFileSync(pendingFile, outsideText);
  assert.throws(() => backup.applyPendingRestore(restoreOptions(context)), /outside the backup directory/);
  assert.equal(fs.readFileSync(context.configPath, 'utf8'), original);
  assert.equal(fs.readFileSync(pendingFile, 'utf8'), outsideText);

  fs.writeFileSync(pendingFile, descriptorText);
  const targetDescriptor = JSON.parse(descriptorText);
  targetDescriptor.files[0].target = path.join(context.dir, 'not-allowed.json');
  const targetText = JSON.stringify(targetDescriptor);
  fs.writeFileSync(pendingFile, targetText);
  assert.throws(() => backup.applyPendingRestore(restoreOptions(context)), /target is not allowed/);
  assert.equal(fs.readFileSync(context.configPath, 'utf8'), original);
  assert.equal(fs.readFileSync(pendingFile, 'utf8'), targetText);
  assert.deepEqual(rollbackDirectories(context), []);
});

test('engine config restore is atomic and does not touch the database or panel config', (t) => {
  const context = fixture(t);
  const engineBefore = fs.readFileSync(context.engineConfigPath, 'utf8');
  const panelBefore = fs.readFileSync(context.configPath, 'utf8');
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const engineBackup = created.find((item) => item.target === 'engine.config.json');
  const source = path.join(context.dataDir, 'backups', engineBackup.name);
  fs.writeFileSync(context.engineConfigPath, '{invalid live config');
  let validated = false;
  let afterApplied = false;
  const result = backup.restoreEngineConfig({
    store,
    dataDir: context.dataDir,
    engineConfigPath: context.engineConfigPath,
    name: engineBackup.name,
    validateEngineConfig: (parsed, sourcePath) => {
      validated = true;
      assert.equal(sourcePath, source);
      assert.equal(parsed.admin.token, 'engine-secret');
      assert.equal(fs.readFileSync(context.engineConfigPath, 'utf8'), '{invalid live config');
    },
    afterApply: () => {
      afterApplied = true;
      assert.deepEqual(fs.readFileSync(context.engineConfigPath), fs.readFileSync(source));
    }
  });
  assert.deepEqual(result, { restored: 'engine.config.json', restartRequired: true });
  assert.equal(validated, true);
  assert.equal(afterApplied, true);
  assert.equal(fs.readFileSync(context.engineConfigPath, 'utf8'), engineBefore);
  assert.equal(fs.readFileSync(context.configPath, 'utf8'), panelBefore);
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
});

test('engine config restore fails closed when the semantic validator is missing', (t) => {
  const context = fixture(t);
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const engineBackup = created.find((item) => item.target === 'engine.config.json');
  const prior = Buffer.from('\uFEFF{\r\n  "admin": { "token": "live-secret" }\r\n}\r\n');
  fs.writeFileSync(context.engineConfigPath, prior);

  assert.throws(() => backup.restoreEngineConfig({
    store, dataDir: context.dataDir, engineConfigPath: context.engineConfigPath, name: engineBackup.name
  }), /validation is unavailable/);
  assert.deepEqual(fs.readFileSync(context.engineConfigPath), prior);
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
});

test('engine config restore rejects malformed and semantically invalid snapshots before replacement', (t) => {
  const context = fixture(t);
  const prior = Buffer.from('\uFEFF{\r\n  "admin": { "token": "live-secret" }\r\n}\r\n');
  fs.writeFileSync(context.engineConfigPath, prior);
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const engineBackup = created.find((item) => item.target === 'engine.config.json');
  const source = path.join(context.dataDir, 'backups', engineBackup.name);
  let validations = 0;
  const options = {
    store,
    dataDir: context.dataDir,
    engineConfigPath: context.engineConfigPath,
    name: engineBackup.name,
    validateEngineConfig: (parsed, sourcePath) => {
      validations += 1;
      assert.equal(sourcePath, source);
      if (!parsed.admin || parsed.admin.token !== 'engine-secret') throw new Error('Invalid engine admin token');
    }
  };

  for (const snapshot of ['{broken json', 'null', '[]', '"text"', '42', 'false']) {
    fs.writeFileSync(source, snapshot);
    assert.throws(() => backup.restoreEngineConfig(options), snapshot === '{broken json' ? SyntaxError : /Invalid engine configuration snapshot/);
    assert.deepEqual(fs.readFileSync(context.engineConfigPath), prior);
  }
  assert.equal(validations, 0);

  fs.writeFileSync(source, JSON.stringify({ admin: { token: '' } }));
  assert.throws(() => backup.restoreEngineConfig(options), /Invalid engine admin token/);
  assert.equal(validations, 1);
  assert.deepEqual(fs.readFileSync(context.engineConfigPath), prior);
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
});

test('engine config restore restores exact prior bytes when afterApply fails', (t) => {
  const context = fixture(t);
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const engineBackup = created.find((item) => item.target === 'engine.config.json');
  const source = path.join(context.dataDir, 'backups', engineBackup.name);
  const replacement = fs.readFileSync(source);
  const prior = Buffer.from('\uFEFF{\r\n\t"admin": { "token": "prior-secret" },\r\n\t"marker": "keep"\r\n}\r\n');
  fs.writeFileSync(context.engineConfigPath, prior);
  const failure = new Error('engine post-apply validation failed');
  let afterApplyCalls = 0;

  assert.throws(() => backup.restoreEngineConfig({
    store,
    dataDir: context.dataDir,
    engineConfigPath: context.engineConfigPath,
    name: engineBackup.name,
    validateEngineConfig: (parsed, sourcePath) => {
      assert.equal(sourcePath, source);
      assert.equal(parsed.admin.token, 'engine-secret');
    },
    afterApply: () => {
      afterApplyCalls += 1;
      assert.deepEqual(fs.readFileSync(context.engineConfigPath), replacement);
      fs.writeFileSync(context.engineConfigPath, Buffer.from([0x00, 0xff, 0x0a]));
      throw failure;
    }
  }), (err) => err === failure);
  assert.equal(afterApplyCalls, 1);
  assert.deepEqual(fs.readFileSync(context.engineConfigPath), prior);
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
});

test('engine config restore removes a newly created target when afterApply fails', (t) => {
  const context = fixture(t);
  const created = backup.createBackups({
    store, dataDir: context.dataDir, configPath: context.configPath, engineConfigPath: context.engineConfigPath
  });
  const engineBackup = created.find((item) => item.target === 'engine.config.json');
  fs.unlinkSync(context.engineConfigPath);
  const failure = new Error('engine post-apply validation failed');

  assert.throws(() => backup.restoreEngineConfig({
    store,
    dataDir: context.dataDir,
    engineConfigPath: context.engineConfigPath,
    name: engineBackup.name,
    validateEngineConfig: () => assert.ok(!fs.existsSync(context.engineConfigPath)),
    afterApply: () => {
      assert.ok(fs.existsSync(context.engineConfigPath));
      fs.writeFileSync(context.engineConfigPath, '{changed after replacement');
      throw failure;
    }
  }), (err) => err === failure);
  assert.ok(!fs.existsSync(context.engineConfigPath));
  assert.ok(!fs.existsSync(path.join(context.dataDir, backup.PENDING_FILE)));
});
