'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const auth = require('../lib/auth');

const tick = () => new Promise((resolve) => setImmediate(resolve));

test('password hashing is asynchronous, bounded in length, and verifies constant-size keys', async () => {
  let returned = false;
  const pending = auth.hashPassword('correct horse battery staple');
  returned = true;
  const stored = await pending;
  assert.equal(returned, true);
  assert.match(stored, /^scrypt\$[a-f0-9]{32}\$[a-f0-9]{128}$/);
  assert.equal(await auth.verifyPassword('correct horse battery staple', stored), true);
  assert.equal(await auth.verifyPassword('incorrect', stored), false);
  assert.equal(await auth.verifyPassword('x'.repeat(auth.MAX_PASSWORD_LENGTH + 1), stored), false);
  await assert.rejects(auth.hashPassword('short'), (err) => err.code === 'invalid_password');
  await assert.rejects(auth.hashPassword('x'.repeat(auth.MAX_PASSWORD_LENGTH + 1)), (err) => err.code === 'invalid_password');
  const legacy = await auth.hashPassword('x', 1);
  assert.equal(await auth.verifyPassword('x', legacy), true);
  assert.deepEqual(auth.queueStats(), { active: 0, queued: 0, maxConcurrent: 2, maxQueued: 64 });
});

test('the global KDF queue admits two active jobs, 64 waiting jobs, then fails with 429', async (t) => {
  const original = crypto.scrypt;
  const completions = [];
  let active = 0;
  let maximumActive = 0;
  crypto.scrypt = (_password, _salt, keyBytes, _params, callback) => {
    active += 1;
    maximumActive = Math.max(maximumActive, active);
    completions.push(() => {
      active -= 1;
      callback(null, Buffer.alloc(keyBytes, 7));
    });
  };
  t.after(() => { crypto.scrypt = original; });

  const salt = Buffer.alloc(16, 3).toString('hex');
  const derived = Buffer.alloc(64, 7).toString('hex');
  const stored = 'scrypt$' + salt + '$' + derived;
  const promises = Array.from({ length: 67 }, () =>
    auth.verifyPassword('password', stored).then(() => 'ok', (err) => err.code)
  );
  await tick();
  assert.equal(maximumActive, 2);
  assert.deepEqual(auth.queueStats(), { active: 2, queued: 64, maxConcurrent: 2, maxQueued: 64 });

  while (completions.length) {
    completions.shift()();
    await tick();
  }
  const results = await Promise.all(promises);
  assert.equal(results.filter((value) => value === 'ok').length, 66);
  assert.equal(results.filter((value) => value === 'auth_busy').length, 1);
  assert.equal(maximumActive, 2);
  assert.deepEqual(auth.queueStats(), { active: 0, queued: 0, maxConcurrent: 2, maxQueued: 64 });
});

test('lockout is rechecked only when a queued KDF obtains an active slot', async (t) => {
  const original = crypto.scrypt;
  const completions = [];
  let kdfCalls = 0;
  let locked = false;
  crypto.scrypt = (_password, _salt, keyBytes, _params, callback) => {
    kdfCalls += 1;
    completions.push(() => callback(null, Buffer.alloc(keyBytes, 9)));
  };
  t.after(() => { crypto.scrypt = original; });

  const stored = 'scrypt$' + Buffer.alloc(16, 4).toString('hex') + '$' + Buffer.alloc(64, 9).toString('hex');
  let rechecks = 0;
  const beforeKdf = () => {
    rechecks += 1;
    if (locked) throw auth.authError('Locked out', 429, 'locked_out');
  };
  const jobs = Array.from({ length: 3 }, () =>
    auth.verifyPassword('password', stored, beforeKdf).then(() => 'ok', (err) => err.code)
  );
  await tick();
  assert.equal(kdfCalls, 2);
  assert.equal(rechecks, 2);
  locked = true;
  completions.shift()();
  completions.shift()();
  await tick();
  const results = await Promise.all(jobs);
  assert.deepEqual(results, ['ok', 'ok', 'locked_out']);
  assert.equal(rechecks, 3);
  assert.equal(kdfCalls, 2);
  assert.deepEqual(auth.queueStats(), { active: 0, queued: 0, maxConcurrent: 2, maxQueued: 64 });
});
