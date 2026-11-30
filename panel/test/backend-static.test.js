'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { ASSET_FILES, resolveStaticAsset } = require('../lib/static');

function fixture(t, flat) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atproxy-static-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const root = flat ? dir : path.join(dir, 'public');
  fs.mkdirSync(root, { recursive: true });
  for (const name of ASSET_FILES) fs.writeFileSync(path.join(root, name), 'asset:' + name);
  for (const name of ['server.js', 'atproxy-auth.js', 'package.json', 'panel.config.json', 'atproxy.db', 'panel.log', 'engine.exe', 'setup.ps1', 'old.bak']) {
    fs.writeFileSync(path.join(flat ? dir : path.join(dir, 'public'), name), 'private');
  }
  return { dir, root };
}

test('repository static layout serves only the exact public asset allowlist', (t) => {
  const { dir, root } = fixture(t, false);
  assert.equal(resolveStaticAsset(dir, '/').layout, 'repository');
  for (const name of ASSET_FILES) {
    const asset = resolveStaticAsset(dir, '/' + name);
    assert.equal(asset.layout, 'repository');
    assert.equal(asset.path, path.join(root, name));
  }
  for (const pathname of [
    '/server.js', '/lib/auth.js', '/atproxy-auth.js', '/package.json', '/package-lock.json',
    '/panel.config.json', '/data/atproxy.db', '/panel.log', '/engine.exe', '/setup.ps1',
    '/backups/atproxy.db.bak', '/old.bak', '/public/index.html', '/app.js.map', '/favicon.ico',
    '/index.html/extra', '/../server.js', '/%2e%2e/server.js', '/%2e%2e%2fserver.js',
    '/..%5cserver.js', '/app.js%00', '/%E0%A4%A', '/%'
  ]) {
    assert.equal(resolveStaticAsset(dir, pathname), null, pathname);
  }
});

test('flat installed layout keeps source and configuration beside assets private', (t) => {
  const { dir, root } = fixture(t, true);
  const index = resolveStaticAsset(dir, '/index.html');
  assert.equal(index.layout, 'flat');
  assert.equal(index.path, path.join(root, 'index.html'));
  assert.equal(resolveStaticAsset(dir, '/app.js').layout, 'flat');
  for (const pathname of ['/server.js', '/atproxy-db.js', '/atproxy-engine.exe', '/panel.config.json', '/atproxy.db', '/panel.log', '/payload.bak']) {
    assert.equal(resolveStaticAsset(dir, pathname), null, pathname);
  }
});

test('static assets cannot be symlinks to private files', (t) => {
  const { dir, root } = fixture(t, true);
  const privateFile = path.join(dir, 'private.txt');
  fs.writeFileSync(privateFile, 'secret');
  fs.unlinkSync(path.join(root, 'app.js'));
  fs.symlinkSync(privateFile, path.join(root, 'app.js'));
  assert.equal(resolveStaticAsset(dir, '/app.js'), null);
});
