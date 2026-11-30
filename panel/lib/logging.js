'use strict';

const fs = require('fs');
const path = require('path');

const MAX_LOG_BYTES = 1024 * 1024;
const MAX_ROTATIONS = 3;
const MAX_LINE_CHARS = 16384;
const FALLBACK_LOG_BYTES = MAX_LOG_BYTES - 128 * 1024;

function redact(value) {
  let text = typeof value === 'string' ? value : String(value == null ? '' : value);
  text = text.replace(
    /((?:"|')?(?:authorization|password|passwd|currentPassword|newPassword|passwordHash|token|tokenHash|access[_-]?token|refresh[_-]?token|secret|adminToken|api[_-]?key)(?:"|')?\s*[:=]\s*)("(?:\\.|[^"])*"|'(?:\\.|[^'])*'|(?:bearer\s+)?[^\s,;}"']+)/gi,
    '$1[REDACTED]'
  );
  text = text.replace(/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/]*@/gi, '$1[REDACTED]@');
  text = text.replace(/(^|[\s("'=])(\/\/)[^\s/]*@/gi, '$1$2[REDACTED]@');
  text = text.replace(/\b(scrypt|pbkdf2)\$[^\s,;"']+/gi, '[REDACTED HASH]');
  text = text.replace(/(atproxy_session=)[a-zA-Z0-9._~-]+/gi, '$1[REDACTED]');
  if (text.length > MAX_LINE_CHARS) text = text.slice(0, MAX_LINE_CHARS) + '…[truncated]';
  return text;
}

function truncateBounded(file) {
  try {
    fs.truncateSync(file, FALLBACK_LOG_BYTES);
    return true;
  } catch (truncateErr) {
    try {
      fs.writeFileSync(file, '', { mode: 0o600 });
      return true;
    } catch (writeErr) {
      return false;
    }
  }
}

function createLogger(filePath) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  let chain = Promise.resolve();

  function rotate() {
    return new Promise((resolve) => {
      const finish = (ok) => {
        if (!ok && !truncateBounded(filePath)) return resolve(false);
        resolve(true);
      };
      fs.stat(filePath, (statErr, stat) => {
        if (statErr) return finish(statErr.code !== 'ENOENT');
        if (!stat.isFile()) return finish(false);
        if (stat.size < MAX_LOG_BYTES) return resolve(true);
        fs.unlink(filePath + '.' + MAX_ROTATIONS, (unlinkErr) => {
          if (unlinkErr && unlinkErr.code !== 'ENOENT') return finish(false);
          let index = MAX_ROTATIONS - 1;
          const next = () => {
            if (index < 1) {
              return fs.rename(filePath, filePath + '.1', (renameErr) => finish(!renameErr));
            }
            const from = filePath + '.' + index;
            const to = filePath + '.' + (index + 1);
            fs.rename(from, to, (renameErr) => {
              if (renameErr && renameErr.code !== 'ENOENT') return finish(false);
              index -= 1;
              next();
            });
          };
          next();
        });
      });
    });
  }

  function write(value) {
    const line = redact(value) + '\r\n';
    chain = chain.then(() => rotate()).then((canWrite) => {
      if (!canWrite) return;
      return new Promise((resolve) => {
        fs.appendFile(filePath, line, (appendErr) => {
          if (appendErr) truncateBounded(filePath);
          resolve();
        });
      });
    });
    return chain;
  }

  function installConsoleMirror() {
    for (const level of ['log', 'error', 'warn']) {
      const original = console[level].bind(console);
      console[level] = (...args) => {
        const line = args.map((item) => item && item.stack ? item.stack : String(item)).join(' ');
        const safe = redact(line);
        original(safe);
        write(new Date().toISOString() + ' ' + safe);
      };
    }
  }

  return { write, redact, installConsoleMirror, maxBytes: MAX_LOG_BYTES, maxRotations: MAX_ROTATIONS };
}

module.exports = { createLogger, redact, MAX_LOG_BYTES, MAX_ROTATIONS };
