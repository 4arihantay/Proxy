'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const { spawn } = require('child_process');

const PANEL = path.resolve(__dirname, '..');
const auth = require('../lib/auth');

async function ephemeralPort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

async function request(base, pathname, options) {
  const opts = options || {};
  const headers = Object.assign({}, opts.headers || {});
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  if (opts.cookie) headers.Cookie = opts.cookie;
  if (opts.origin !== undefined) headers.Origin = opts.origin;
  const response = await fetch(base + pathname, {
    method: opts.method || 'GET',
    headers,
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
    signal: AbortSignal.timeout(3000)
  });
  const cookies = response.headers.getSetCookie ? response.headers.getSetCookie() : [];
  let data = null;
  try { data = await response.json(); } catch (err) { data = null; }
  return { status: response.status, data, cookie: cookies.length ? cookies[0].split(';')[0] : '' };
}

async function startFixture(t, storedHash, layout = 'source', options = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atproxy-bootstrap-'));
  let panelDir = PANEL;
  if (layout === 'flat') {
    panelDir = path.join(dir, 'payload');
    fs.mkdirSync(panelDir, { recursive: true });
    for (const name of ['server.js', 'package.json']) {
      fs.copyFileSync(path.join(PANEL, name), path.join(panelDir, name));
    }
    for (const name of fs.readdirSync(path.join(PANEL, 'lib'))) {
      if (!name.endsWith('.js')) continue;
      fs.copyFileSync(path.join(PANEL, 'lib', name), path.join(panelDir, 'atproxy-' + name));
    }
    fs.cpSync(path.join(PANEL, 'public'), path.join(panelDir, 'public'), { recursive: true });
  } else if (layout !== 'source') {
    throw new Error('Unknown panel test layout: ' + layout);
  }
  const dataDir = path.join(dir, 'data');
  const filterDir = path.join(dir, 'sites');
  const configPath = options.runtimeConfig ? path.join(dataDir, 'panel.config.json') : path.join(dir, 'panel.config.json');
  const appConfigPath = options.runtimeConfig ? path.join(panelDir, 'panel.config.json') : configPath;
  let child = null;
  const stop = async () => {
    const running = () => child && child.exitCode === null && child.signalCode === null;
    if (!running()) return;
    if (!Number.isInteger(child.pid) || child.pid <= 0) throw new Error('Refusing to stop an unverified panel PID');
    const exited = new Promise((resolve) => child.once('exit', resolve));
    child.kill('SIGTERM');
    await Promise.race([exited, new Promise((resolve) => setTimeout(resolve, 3000))]);
    if (running()) {
      child.kill('SIGKILL');
      await exited;
    }
  };
  t.after(async () => {
    try { await stop(); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  const port = await ephemeralPort();
  const [httpPort, socksPort, adminPort] = await Promise.all([ephemeralPort(), ephemeralPort(), ephemeralPort()]);
  const config = {
    port,
    bind: '127.0.0.1',
    dataDir,
    filterDir,
    autoStartEngineOnBoot: false,
    restartTimeoutMs: 1500,
    httpListen: '127.0.0.1:' + httpPort,
    socksListen: '127.0.0.1:' + socksPort,
    adminListen: '127.0.0.1:' + adminPort,
    engineConfigPath: path.join(dir, 'engine.config.json'),
    engineBin: path.join(dir, 'missing-test-engine.exe')
  };
  if (storedHash !== undefined) config.passwordHash = storedHash;
  if (options.legacyRuntimePassword !== undefined) config.password = options.legacyRuntimePassword;
  fs.mkdirSync(filterDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.writeFileSync(configPath, JSON.stringify(config, null, 2));
  if (options.runtimeConfig) {
    const seed = Object.assign({}, config);
    delete seed.password;
    if (storedHash === undefined) seed.passwordHash = 'scrypt$' + '11'.repeat(16) + '$' + '22'.repeat(64);
    fs.writeFileSync(appConfigPath, JSON.stringify(seed, null, 2));
  }
  if (options.prepareRuntime) options.prepareRuntime({ dir, dataDir, configPath, appConfigPath, panelDir });

  let output = '';
  const env = Object.assign({}, process.env, {
    ATP_DATA_DIR: dataDir,
    ATP_AUTO_START_ENGINE: '0'
  });
  if (options.runtimeConfig) delete env.ATP_CONFIG_PATH;
  else env.ATP_CONFIG_PATH = configPath;
  child = spawn(process.execPath, [path.join(panelDir, 'server.js')], {
    env,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe']
  });
  const collect = (chunk) => { output = (output + chunk.toString()).slice(-65536); };
  child.stdout.on('data', collect);
  child.stderr.on('data', collect);
  const base = 'http://127.0.0.1:' + port;
  const needsBootstrap = options.legacyRuntimePassword === undefined && (storedHash === undefined || !String(storedHash).trim());
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (child.exitCode !== null || child.signalCode !== null) throw new Error('panel exited during bootstrap: ' + output);
    try {
      const ping = await request(base, '/api/ping');
      if (ping.status === 200 && (!needsBootstrap || /initial panel password/.test(output))) break;
    } catch (err) { /* not listening yet */ }
    if (attempt === 99) throw new Error('panel did not start: ' + output);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return { base, configPath, appConfigPath, panelDir, output: () => output };
}

test('flat installer payload resolves prefixed sibling modules and serves the panel', async (t) => {
  const storedHash = 'scrypt$' + '11'.repeat(16) + '$' + '22'.repeat(64);
  const fixture = await startFixture(t, storedHash, 'flat');
  const ping = await request(fixture.base, '/api/ping');
  assert.equal(ping.status, 200);
  assert.equal(ping.data.signedIn, false);
  const page = await fetch(fixture.base + '/', { signal: AbortSignal.timeout(3000) });
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-type') || '', /^text\/html/);
  assert.match(await page.text(), /ATProxy/);
});

test('installer credential helper hashes stdin without echoing the password', async () => {
  const password = 'installer-helper-test-password';
  const child = spawn(process.execPath, [path.join(PANEL, 'lib', 'auth.js')], {
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe']
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => { stdout += chunk.toString(); });
  child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
  child.stdin.end(password);
  const code = await new Promise((resolve) => child.once('exit', resolve));
  assert.equal(code, 0, stderr);
  const hash = stdout.trim();
  assert.match(hash, /^scrypt\$[a-f0-9]{32,128}\$[a-f0-9]{128}$/i);
  assert.ok(!stdout.includes(password));
  assert.ok(!stderr.includes(password));
  assert.equal(await auth.verifyPassword(password, hash), true);
});

test('installed legacy runtime credential migrates without writing the application config', async (t) => {
  const password = 'legacy-runtime-password';
  const fixture = await startFixture(t, undefined, 'flat', { runtimeConfig: true, legacyRuntimePassword: password });
  const appBefore = fs.readFileSync(fixture.appConfigPath);
  const runtime = JSON.parse(fs.readFileSync(fixture.configPath, 'utf8'));
  assert.match(runtime.passwordHash, /^scrypt\$[a-f0-9]{32,128}\$[a-f0-9]{128}$/i);
  assert.ok(!Object.prototype.hasOwnProperty.call(runtime, 'password'));
  assert.deepEqual(fs.readFileSync(fixture.appConfigPath), appBefore);
  assert.ok(!fs.readdirSync(fixture.panelDir).some((name) => name.startsWith('panel.config.json.tmp-')));
  const login = await request(fixture.base, '/api/login', { method: 'POST', origin: fixture.base, body: { password } });
  assert.equal(login.status, 200);
});

test('an applied runtime config restore rolls back before dataDir mismatch rejection', async (t) => {
  const storedHash = 'scrypt$' + '11'.repeat(16) + '$' + '22'.repeat(64);
  const fixture = await startFixture(t, storedHash, 'flat', {
    runtimeConfig: true,
    prepareRuntime({ dir, dataDir, configPath }) {
      const original = fs.readFileSync(configPath);
      const rollbackDir = path.join(dataDir, 'restore-rollback-test');
      fs.mkdirSync(rollbackDir, { recursive: true });
      const snapshot = path.join(rollbackDir, 'panel.config.json.bak');
      fs.writeFileSync(snapshot, original);
      const changed = JSON.parse(original.toString('utf8'));
      changed.dataDir = path.join(dir, 'wrong-data-dir');
      fs.writeFileSync(configPath, JSON.stringify(changed, null, 2));
      const sha256 = (file) => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
      fs.writeFileSync(path.join(dataDir, 'pending-restore.json'), JSON.stringify({
        version: 1,
        phase: 'applied',
        createdAt: new Date().toISOString(),
        files: [{
          source: path.join(dataDir, 'backups', 'runtime-config.bak'),
          target: configPath,
          kind: 'panel.config.json',
          sha256: '11'.repeat(32)
        }],
        rollback: {
          directory: rollbackDir,
          db: { target: path.join(dataDir, 'atproxy.db'), existed: false },
          config: { target: configPath, path: snapshot, existed: true, sha256: sha256(snapshot) }
        }
      }));
    }
  });
  assert.equal((await request(fixture.base, '/api/ping')).status, 200);
  const runtime = JSON.parse(fs.readFileSync(fixture.configPath, 'utf8'));
  assert.equal(runtime.dataDir, path.join(path.dirname(path.dirname(fixture.configPath)), 'data'));
  assert.ok(!fs.existsSync(path.join(path.dirname(fixture.configPath), 'pending-restore.json')));
});

test('installed settings persist only in protected runtime config', async (t) => {
  const password = 'runtime-settings-password';
  const storedHash = await auth.hashPassword(password);
  const fixture = await startFixture(t, storedHash, 'flat', { runtimeConfig: true });
  const appBefore = fs.readFileSync(fixture.appConfigPath);
  const login = await request(fixture.base, '/api/login', { method: 'POST', origin: fixture.base, body: { password } });
  assert.equal(login.status, 200);
  const changed = await request(fixture.base, '/api/settings/password', {
    method: 'POST', origin: fixture.base, cookie: login.cookie,
    body: { currentPassword: password, newPassword: 'runtime-settings-password-changed' }
  });
  assert.equal(changed.status, 200);
  const runtime = JSON.parse(fs.readFileSync(fixture.configPath, 'utf8'));
  assert.notEqual(runtime.passwordHash, storedHash);
  assert.equal(runtime.forcePasswordChange, false);
  assert.ok(!Object.prototype.hasOwnProperty.call(runtime, 'password'));
  assert.deepEqual(fs.readFileSync(fixture.appConfigPath), appBefore);
  assert.ok(!fs.readdirSync(fixture.panelDir).some((name) => name.startsWith('panel.config.json.tmp-')));
  assert.equal((await request(fixture.base, '/api/login', {
    method: 'POST', origin: fixture.base, body: { password: 'runtime-settings-password-changed' }
  })).status, 200);
});

for (const [label, storedHash] of [['missing', undefined], ['blank', '   ']]) {
  test('fresh ' + label + ' password hash bootstraps securely and enforces enrollment', async (t) => {
    const fixture = await startFixture(t, storedHash);
    const match = fixture.output().match(/ATProxy initial panel password \(shown once\): ([A-Za-z0-9_-]+)/);
    assert.ok(match, fixture.output());
    const generated = match[1];
    assert.ok(generated.length >= 18);
    const saved = JSON.parse(fs.readFileSync(fixture.configPath, 'utf8'));
    assert.match(saved.passwordHash, /^scrypt\$[a-f0-9]{32,128}\$[a-f0-9]{128}$/i);
    assert.equal(saved.forcePasswordChange, true);
    assert.ok(!Object.prototype.hasOwnProperty.call(saved, 'password'));
    assert.ok(!JSON.stringify(saved).includes(generated));

    const login = await request(fixture.base, '/api/login', {
      method: 'POST', origin: fixture.base, body: { password: generated }
    });
    assert.equal(login.status, 200);
    assert.equal(login.data.mustChangePassword, true);
    assert.ok(login.cookie);
    const ping = await request(fixture.base, '/api/ping', { cookie: login.cookie });
    assert.equal(ping.data.signedIn, true);
    assert.equal(ping.data.mustChangePassword, true);
    const blocked = await request(fixture.base, '/api/lists', { cookie: login.cookie });
    assert.equal(blocked.status, 403);
    assert.equal(blocked.data.code, 'password_change_required');

    const changed = await request(fixture.base, '/api/settings/password', {
      method: 'POST', origin: fixture.base, cookie: login.cookie,
      body: { currentPassword: generated, newPassword: 'enrolled-bootstrap-password' }
    });
    assert.equal(changed.status, 200);
    assert.equal(changed.data.mustChangePassword, false);
    const enrolled = JSON.parse(fs.readFileSync(fixture.configPath, 'utf8'));
    assert.equal(enrolled.forcePasswordChange, false);
    assert.notEqual(enrolled.passwordHash, saved.passwordHash);
    assert.ok(!JSON.stringify(enrolled).includes('enrolled-bootstrap-password'));
    const currentSession = await request(fixture.base, '/api/lists', { cookie: login.cookie });
    assert.equal(currentSession.status, 200);
    const currentPing = await request(fixture.base, '/api/ping', { cookie: login.cookie });
    assert.equal(currentPing.data.signedIn, true);
    assert.equal(currentPing.data.mustChangePassword, false);

    const newLogin = await request(fixture.base, '/api/login', {
      method: 'POST', origin: fixture.base, body: { password: 'enrolled-bootstrap-password' }
    });
    assert.equal(newLogin.status, 200);
    assert.equal(newLogin.data.mustChangePassword, false);
    assert.equal((await request(fixture.base, '/api/login', {
      method: 'POST', origin: fixture.base, body: { password: generated }
    })).status, 401);
    assert.equal((fixture.output().match(/initial panel password/g) || []).length, 1);
  });
}
