'use strict';

const crypto = require('crypto');

const MAX_PASSWORD_LENGTH = 1024;
const MIN_PASSWORD_LENGTH = 8;
const MAX_CONCURRENT_KDF = 2;
const MAX_QUEUED_KDF = 64;
const KEY_BYTES = 64;
// Pinned scrypt cost parameters. Existing stored hashes (scrypt$salt$derived)
// carry no parameters, so silently inheriting Node defaults would break every
// login when Node changes them. N=2^14/r=8/p=1 is what current installs use.
const SCRYPT_PARAMS = { N: 1 << 14, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

let active = 0;
const queue = [];

function authError(message, statusCode, code) {
  const err = new Error(message);
  err.statusCode = statusCode || 400;
  err.code = code || 'invalid_request';
  return err;
}

function checkPassword(value, name, minimum) {
  if (typeof value !== 'string') throw authError(name + ' must be a string', 400, 'invalid_password');
  if (value.length > MAX_PASSWORD_LENGTH) {
    throw authError(name + ' must be at most ' + MAX_PASSWORD_LENGTH + ' characters', 400, 'invalid_password');
  }
  if (value.length < minimum) {
    throw authError(name + ' must be at least ' + minimum + ' characters', 400, 'invalid_password');
  }
  return value;
}

function scrypt(password, salt, keyBytes) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, keyBytes, SCRYPT_PARAMS, (err, derived) => err ? reject(err) : resolve(derived));
  });
}

function pump() {
  while (active < MAX_CONCURRENT_KDF && queue.length) {
    const job = queue.shift();
    active += 1;
    Promise.resolve()
      .then(() => (job.beforeKdf ? job.beforeKdf() : undefined))
      .then(() => scrypt(job.password, job.salt, job.keyBytes))
      .then(job.resolve, job.reject)
      .finally(() => {
        active -= 1;
        pump();
      });
  }
}

function enqueue(password, salt, keyBytes, beforeKdf) {
  if (queue.length >= MAX_QUEUED_KDF) {
    return Promise.reject(authError('Authentication is busy; try again shortly', 429, 'auth_busy'));
  }
  return new Promise((resolve, reject) => {
    queue.push({ password, salt, keyBytes, beforeKdf, resolve, reject });
    pump();
  });
}

async function hashPassword(value, minimum) {
  checkPassword(value, 'Password', minimum === undefined ? MIN_PASSWORD_LENGTH : minimum);
  const salt = crypto.randomBytes(16);
  const derived = await enqueue(value, salt, KEY_BYTES);
  return 'scrypt$' + salt.toString('hex') + '$' + derived.toString('hex');
}

async function verifyPassword(value, stored, beforeKdf) {
  if (typeof value !== 'string' || value.length < 1 || value.length > MAX_PASSWORD_LENGTH) return false;
  const parts = typeof stored === 'string' ? stored.split('$') : [];
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  if (!/^[a-f0-9]{32,128}$/i.test(parts[1]) || !/^[a-f0-9]{128}$/i.test(parts[2])) return false;
  const salt = Buffer.from(parts[1], 'hex');
  const expected = Buffer.from(parts[2], 'hex');
  if (salt.length < 16 || salt.length > 64 || expected.length !== KEY_BYTES) return false;
  const actual = await enqueue(value, salt, KEY_BYTES, beforeKdf);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function queueStats() {
  return { active, queued: queue.length, maxConcurrent: MAX_CONCURRENT_KDF, maxQueued: MAX_QUEUED_KDF };
}

module.exports = {
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  hashPassword,
  verifyPassword,
  checkPassword,
  authError,
  queueStats
};

// Installer-only credential helper. The password is read from stdin so it
// never appears in a command line, process listing, or temporary script.
if (require.main === module) {
  const chunks = [];
  let size = 0;
  process.stdin.on('data', (chunk) => {
    size += chunk.length;
    if (size > 8192) {
      process.stderr.write('Credential input is too large\n');
      process.exitCode = 2;
      process.stdin.destroy();
      return;
    }
    chunks.push(chunk);
  });
  process.stdin.on('end', async () => {
    try {
      const password = Buffer.concat(chunks).toString('utf8');
      const hash = await hashPassword(password, 1);
      process.stdout.write(hash + '\n');
    } catch (err) {
      process.stderr.write('Could not hash panel credential: ' + err.message + '\n');
      process.exitCode = 1;
    }
  });
}
