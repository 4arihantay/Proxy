'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createLogger, redact, MAX_LOG_BYTES, MAX_ROTATIONS } = require('../lib/logging');

test('log redaction covers headers, JSON keys, hashes, and session cookies', () => {
  const input = [
    'Authorization: Bearer bearer-secret',
    JSON.stringify({
      password: 'json-password',
      currentPassword: 'old-password',
      newPassword: 'new-password',
      token: 'json-token',
      nested: { access_token: 'access-secret', secret: 'nested-secret' },
      adminToken: 'admin-secret',
      passwordHash: 'scrypt$' + 'ab'.repeat(16) + '$' + 'cd'.repeat(64)
    }),
    'Cookie: atproxy_session=cookie-secret; other=value',
    'https://url-user:url-password@proxy.example:8443/path',
    '//relative-user:relative-password@proxy.example:8443/path',
    'https://:empty-user@proxy.example:8443/path',
    'stored=scrypt$' + 'ab'.repeat(16) + '$' + 'cd'.repeat(64)
  ].join('\n');
  const output = redact(input);
  for (const secret of [
    'bearer-secret', 'json-password', 'old-password', 'new-password', 'json-token',
    'access-secret', 'nested-secret', 'admin-secret', 'scrypt$', 'cookie-secret',
    'url-user', 'url-password', 'relative-user', 'relative-password', 'empty-user'
  ]) {
    assert.ok(!output.includes(secret), secret);
  }
  assert.ok(output.includes('[REDACTED]'));
  assert.ok(output.includes('[REDACTED HASH]'));
  assert.ok(output.includes('https://[REDACTED]@proxy.example:8443/path'));
  assert.ok(redact('x'.repeat(20000)).endsWith('…[truncated]'));
});

test('log writes rotate at one MiB and retain only three rotated files', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atproxy-log-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'panel.log');
  const logger = createLogger(file);
  for (let index = 0; index < MAX_ROTATIONS + 1; index += 1) {
    fs.writeFileSync(file, 'x'.repeat(MAX_LOG_BYTES));
    await logger.write('iteration=' + index + ' password=do-not-log-' + index);
  }
  assert.equal(MAX_LOG_BYTES, 1024 * 1024);
  assert.equal(MAX_ROTATIONS, 3);
  for (let index = 1; index <= MAX_ROTATIONS; index += 1) {
    assert.ok(fs.existsSync(file + '.' + index));
    assert.ok(fs.statSync(file + '.' + index).size <= MAX_LOG_BYTES);
  }
  assert.ok(!fs.existsSync(file + '.' + (MAX_ROTATIONS + 1)));
  const current = fs.readFileSync(file, 'utf8');
  assert.ok(current.includes('iteration=3'));
  assert.ok(current.includes('[REDACTED]'));
  assert.ok(!current.includes('do-not-log-3'));
  assert.ok(fs.statSync(file).size < 1024);
});

test('rotation failures fall back to bounded truncation and redacted append', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atproxy-log-fallback-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'panel.log');
  const logger = createLogger(file);
  const originalRename = fs.rename;
  fs.rename = (from, to, callback) => callback(Object.assign(new Error('rotation denied'), { code: 'EACCES' }));
  t.after(() => { fs.rename = originalRename; });
  fs.writeFileSync(file, 'x'.repeat(MAX_LOG_BYTES));
  await logger.write('https://fallback-user:fallback-password@proxy.example:8443 password=fallback-secret');
  assert.ok(fs.statSync(file).size <= MAX_LOG_BYTES);
  const current = fs.readFileSync(file, 'utf8');
  assert.ok(current.includes('proxy.example:8443'));
  assert.ok(!current.includes('fallback-user'));
  assert.ok(!current.includes('fallback-password'));
  assert.ok(!current.includes('fallback-secret'));
  assert.ok(current.includes('[REDACTED]'));
});
