'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const store = require('../lib/db');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atproxy-db-'));
  let database = store.open(dir);
  t.after(() => {
    try { database.close(); } catch (err) { /* already closed */ }
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return {
    dir,
    handle: () => database,
    reopen: () => { database.close(); database = store.open(dir); return database; }
  };
}

test('session bearer tokens are hashed at rest and revocation uses opaque IDs', (t) => {
  const { handle } = fixture(t);
  const firstToken = crypto.randomBytes(32).toString('hex');
  const secondToken = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + 60000;
  const firstId = store.sessionAdd(firstToken, expiresAt, '127.0.0.1', 'first-agent');
  const secondId = store.sessionAdd(secondToken, expiresAt, '127.0.0.1', 'second-agent');
  assert.match(firstId, /^sess_[A-Za-z0-9_-]+$/);
  assert.notEqual(firstId, firstToken);
  assert.notEqual(firstId, secondId);
  assert.equal(store.sessionGet(firstToken).id, firstId);

  const columns = handle().prepare('PRAGMA table_info(sessions)').all().map((column) => column.name);
  assert.ok(columns.includes('token_hash'));
  assert.ok(columns.includes('id'));
  assert.ok(!columns.includes('token'));
  const row = handle().prepare('SELECT token_hash FROM sessions WHERE id = ?').get(firstId);
  assert.equal(row.token_hash, crypto.createHash('sha256').update(firstToken).digest('hex'));
  assert.notEqual(row.token_hash, firstToken);
  const dto = store.sessionAll();
  assert.equal(dto.length, 2);
  for (const session of dto) {
    assert.ok(!Object.prototype.hasOwnProperty.call(session, 'token'));
    assert.ok(!Object.prototype.hasOwnProperty.call(session, 'token_hash'));
  }

  assert.equal(store.sessionRevokeOthers(firstId), 1);
  assert.equal(store.sessionGet(firstToken).id, firstId);
  assert.equal(store.sessionGet(secondToken), null);
  assert.equal(store.sessionRevokeAll(), 1);
  assert.equal(store.sessionGet(firstToken), null);
});

test('legacy raw-token sessions migrate transactionally and remain usable across reopen', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atproxy-db-legacy-'));
  let database;
  t.after(() => { try { if (database) database.close(); } catch (err) { /* already closed */ } });
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const token = crypto.randomBytes(32).toString('hex');
  const legacy = new DatabaseSync(path.join(dir, 'atproxy.db'));
  legacy.exec(`CREATE TABLE sessions (
    token TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT ''
  )`);
  legacy.prepare('INSERT INTO sessions (token, created_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?)')
    .run(token, new Date().toISOString(), Date.now() + 60000, '127.0.0.1', 'legacy-agent');
  legacy.close();

  database = store.open(dir);
  assert.equal(store.sessionGet(token).ip, '127.0.0.1');
  assert.match(store.sessionGet(token).id, /^sess_/);
  const names = database.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((row) => row.name);
  assert.ok(!names.includes('sessions_legacy_raw'));
  const stored = database.prepare('SELECT token_hash FROM sessions').get();
  assert.equal(stored.token_hash, crypto.createHash('sha256').update(token).digest('hex'));

  database.close();
  database = store.open(dir);
  assert.equal(store.sessionGet(token).id, store.sessionAll()[0].id);
  const version = database.prepare("SELECT version FROM schema_meta WHERE key = 'session_token_hash'").get();
  assert.equal(Number(version.version), 1);
});

test('open rejects malformed sessions columns even when the migration marker is current', (t) => {
  const { dir, handle, reopen } = fixture(t);
  handle().exec(`
    DROP TABLE sessions;
    CREATE TABLE sessions (
      token_hash TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      ip TEXT NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT ''
    );
  `);
  const marker = handle().prepare("SELECT version FROM schema_meta WHERE key = 'session_token_hash'").get();
  assert.equal(Number(marker.version), 1);

  assert.throws(() => reopen(), (err) => (
    err.code === 'invalid_database_schema' && /sessions.*id/.test(err.message)
  ));

  const raw = new DatabaseSync(path.join(dir, 'atproxy.db'), { readOnly: true });
  try {
    const columns = raw.prepare('PRAGMA table_info(sessions)').all().map((column) => column.name);
    assert.ok(!columns.includes('id'));
    const version = raw.prepare("SELECT version FROM schema_meta WHERE key = 'session_token_hash'").get();
    assert.equal(Number(version.version), 1);
  } finally {
    raw.close();
  }
});

test('transactions roll back outer changes and preserve successful nested savepoints', (t) => {
  const { handle } = fixture(t);
  const list = store.listCreate('Atomic', 'Atomic.txt');
  assert.throws(() => store.transaction(() => {
    store.entryAdd(list.id, 'kept.example', 'kept.example', 'domain');
    store.transaction(() => {
      store.entryAdd(list.id, 'discarded.example', 'discarded.example', 'domain');
    });
    throw new Error('abort outer');
  }), /abort outer/);
  assert.equal(store.entriesCount(list.id), 0);

  store.transaction(() => {
    store.entryAdd(list.id, 'kept.example', 'kept.example', 'domain');
    assert.throws(() => store.transaction(() => {
      store.entryAdd(list.id, 'discarded.example', 'discarded.example', 'domain');
      throw new Error('abort inner');
    }), /abort inner/);
  });
  assert.deepEqual(store.entriesAll(list.id).map((entry) => entry.value), ['kept.example']);
  assert.equal(handle().prepare('SELECT COUNT(*) AS count FROM lists').get().count, 1);
});

test('lockout increments atomically and expired locks reset the failure window', (t) => {
  const { handle } = fixture(t);
  assert.deepEqual(store.attemptFail('192.0.2.10', 2, 60000), {
    fails: 1,
    lockedUntil: 0
  });
  const locked = store.attemptFail('192.0.2.10', 2, 60000);
  assert.equal(locked.fails, 2);
  assert.ok(locked.lockedUntil > Date.now());
  handle().prepare('UPDATE attempts SET locked_until = ? WHERE ip = ?').run(Date.now() - 1, '192.0.2.10');
  const retry = store.attemptFail('192.0.2.10', 2, 60000);
  assert.equal(retry.fails, 1);
  assert.equal(retry.lockedUntil, 0);
  store.attemptReset('192.0.2.10');
  assert.equal(store.attemptGet('192.0.2.10'), undefined);
});

test('list rename updates filter references inside the same transaction', (t) => {
  fixture(t);
  const list = store.listCreate('Old List', 'Old List.txt');
  store.webFilterCreate({ name: 'Filter', mode: 'block', lists: [list.file] });
  store.transaction(() => {
    store.listRename(list.id, 'New List', 'New List.txt');
    store.renameListReferences(list.file, 'New List.txt', list.name, 'New List');
  });
  assert.equal(store.listByName('Old List'), undefined);
  assert.equal(store.listByName('New List').id, list.id);
  assert.deepEqual(store.webFiltersAll()[0].lists, ['New List.txt']);
});

test('account DTOs redact hashes while the internal engine boundary preserves them', (t) => {
  fixture(t);
  const passwordHash = 'pbkdf2$sha256$10000$' + '11'.repeat(16) + '$' + '22'.repeat(32);
  store.accountCreate({ username: 'alice', passwordHash, allowedPorts: [80, 443] });
  const dto = store.accountsAll()[0];
  assert.equal(dto.hasPassword, true);
  assert.ok(!Object.prototype.hasOwnProperty.call(dto, 'passwordHash'));
  assert.ok(!JSON.stringify(dto).includes(passwordHash));
  assert.equal(store.accountsForEngine()[0].passwordHash, passwordHash);
});

test('zero web filter IDs mean no filter on account creation and update', (t) => {
  const { handle } = fixture(t);
  const account = store.accountCreate({ username: 'default-lan', webFilterId: 0 });
  assert.equal(account.webFilterId, 0);
  assert.equal(handle().prepare('SELECT web_filter_id FROM accounts WHERE id = ?').get(account.id).web_filter_id, null);

  const filter = store.webFilterCreate({ name: 'Allow', mode: 'allow', lists: [] });
  assert.equal(store.accountUpdate(account.id, { webFilterId: filter.id }).webFilterId, filter.id);
  assert.equal(store.accountUpdate(account.id, { webFilterId: 0 }).webFilterId, 0);
  assert.equal(handle().prepare('SELECT web_filter_id FROM accounts WHERE id = ?').get(account.id).web_filter_id, null);
  assert.deepEqual(handle().prepare('PRAGMA foreign_key_check').all(), []);
});

test('blank legacy ports use null while restricted ports retain their integer array', (t) => {
  const { handle } = fixture(t);
  const unrestricted = store.accountCreate({ username: 'legacy-unrestricted' });
  const restricted = store.accountCreate({ username: 'restricted', allowedPorts: [8443, 80, 443] });
  handle().prepare('UPDATE accounts SET allowed_ports = ? WHERE id = ?').run('', unrestricted.id);
  assert.equal(handle().prepare('SELECT allowed_ports FROM accounts WHERE id = ?').get(unrestricted.id).allowed_ports, '');

  assert.equal(store.accountById(unrestricted.id).allowedPorts, null);
  assert.equal(store.accountsAll().find((account) => account.id === unrestricted.id).allowedPorts, null);
  assert.deepEqual(store.accountById(restricted.id).allowedPorts, [8443, 80, 443]);

  const engineRows = store.accountsForEngine();
  assert.equal(engineRows.find((account) => account.id === unrestricted.id).allowedPorts, null);
  assert.deepEqual(engineRows.find((account) => account.id === restricted.id).allowedPorts, [8443, 80, 443]);
});

test('filter modes fail closed at creation, update, and stored-row formatting', (t) => {
  const { handle } = fixture(t);
  assert.throws(() => store.webFilterCreate({ name: 'Bad', mode: 'permit', lists: [] }), (err) => err.code === 'invalid_stored_mode');
  const filter = store.webFilterCreate({ name: 'Valid', mode: 'allow', lists: [] });
  assert.throws(() => store.webFilterUpdate(filter.id, { mode: null }), (err) => err.code === 'invalid_stored_mode');
  handle().prepare('UPDATE web_filters SET mode = ? WHERE id = ?').run('permit', filter.id);
  assert.throws(() => store.webFiltersAll(), (err) => err.code === 'invalid_stored_mode');
  assert.throws(() => store.webFilterUpdate(filter.id, { name: 'Still Bad' }), (err) => err.code === 'invalid_stored_mode');
});
