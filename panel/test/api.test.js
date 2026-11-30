'use strict';

// Run with: node --test panel/test
// Starts a real server on a scratch port with a throwaway SQLite database and
// filter folder, exercising the ATProxy 4.0 Go engine orchestration endpoints.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const http = require('http');
const { spawn } = require('child_process');
const { normalizeEntry, normalizeBatch } = require('../lib/normalize');

const ROOT = path.resolve(__dirname, '..', '..');
const PANEL = path.join(ROOT, 'panel');
const WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'atproxy-test-'));
const SITES = path.join(WORK, 'sites');
const DATA = path.join(WORK, 'data');
const CONFIG = path.join(WORK, 'panel.config.json');
const PASSWORD = 'test-password-123';

let currentPassword = PASSWORD;
let PORT = 0;
let BASE = '';
let child = null;
let childOutput = '';
let cookie = '';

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

async function writeFixture() {
  PORT = await ephemeralPort();
  BASE = 'http://127.0.0.1:' + PORT;
  const [httpPort, socksPort, adminPort] = await Promise.all([
    ephemeralPort(), ephemeralPort(), ephemeralPort()
  ]);
  fs.mkdirSync(SITES, { recursive: true });
  fs.writeFileSync(
    path.join(SITES, 'Allow.txt'),
    ['example.com;', 'https://Sub.Example.com/x;', '*.wild.test;', '1.2.3.0/24;'].join('\r\n')
  );
  fs.writeFileSync(path.join(SITES, 'Block.txt'), ['example.com;', 'only-b.test;'].join('\r\n'));
  fs.writeFileSync(
    CONFIG,
    JSON.stringify({
      port: PORT,
      bind: '127.0.0.1',
      password: PASSWORD,
      dataDir: DATA,
      filterDir: SITES,
      autoStartEngineOnBoot: false,
      restartTimeoutMs: 1500,
      httpListen: '127.0.0.1:' + httpPort,
      socksListen: '127.0.0.1:' + socksPort,
      adminListen: '127.0.0.1:' + adminPort,
      engineConfigPath: path.join(WORK, 'engine.config.json'),
      engineBin: path.join(WORK, 'missing-test-engine.exe'),
      allowedOrigins: ['https://panel.example.test']
    }, null, 2)
  );
}

async function call(pathname, options) {
  const opts = Object.assign({ method: 'GET', headers: {} }, options || {});
  const explicitCookie = opts.sessionCookie;
  delete opts.sessionCookie;
  if (opts.body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  if (opts.method !== 'GET') opts.headers.Origin = BASE;
  const selectedCookie = explicitCookie === undefined ? cookie : explicitCookie;
  if (selectedCookie) opts.headers.Cookie = selectedCookie;
  const response = await fetch(BASE + pathname, opts);
  const setCookie = response.headers.getSetCookie ? response.headers.getSetCookie() : [];
  if (setCookie.length && explicitCookie === undefined) cookie = setCookie[0].split(';')[0];
  let data = null;
  try { data = await response.json(); } catch (err) { data = null; }
  return { status: response.status, data };
}

async function loginWith(password) {
  const response = await fetch(BASE + '/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: BASE },
    body: JSON.stringify({ password })
  });
  const cookies = response.headers.getSetCookie ? response.headers.getSetCookie() : [];
  let data = null;
  try { data = await response.json(); } catch (err) { data = null; }
  return { status: response.status, data, cookie: cookies.length ? cookies[0].split(';')[0] : '' };
}

async function waitForServer() {
  for (let i = 0; i < 80; i++) {
    if (child && (child.exitCode !== null || child.signalCode !== null)) throw new Error('panel exited: ' + childOutput);
    try {
      const response = await fetch(BASE + '/api/ping');
      if (response.ok) return;
    } catch (err) { /* not up yet */ }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error('server did not start: ' + childOutput);
}

function startPanel() {
  childOutput = '';
  child = spawn(process.execPath, [path.join(PANEL, 'server.js')], {
    env: Object.assign({}, process.env, {
      ATP_CONFIG_PATH: CONFIG,
      ATP_DATA_DIR: DATA,
      ATP_AUTO_START_ENGINE: '0'
    }),
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe']
  });
  const collect = (chunk) => { childOutput = (childOutput + chunk.toString()).slice(-65536); };
  child.stdout.on('data', collect);
  child.stderr.on('data', collect);
  return waitForServer();
}

async function stopPanel() {
  const running = () => child && child.exitCode === null && child.signalCode === null;
  if (!running()) return;
  const pid = child.pid;
  if (!Number.isInteger(pid) || pid <= 0) throw new Error('Refusing to stop an unverified panel PID');
  const exited = new Promise((resolve) => child.once('exit', resolve));
  child.kill('SIGTERM');
  await Promise.race([exited, new Promise((resolve) => setTimeout(resolve, 3000))]);
  if (running()) {
    child.kill('SIGKILL');
    await exited;
  }
}

test.before(async () => {
  await writeFixture();
  await startPanel();
});

test.after(async () => {
  try {
    // The fixture points engineBin at a nonexistent scratch path, so no real
    // engine process is started or stopped by this integration harness.
    await stopPanel();
  } finally {
    try { fs.rmSync(WORK, { recursive: true, force: true }); } catch (err) { /* windows locks */ }
  }
});

test('normalizer accepts messy paste formats', () => {
  assert.strictEqual(normalizeEntry('https://WWW.Example.com:443/a?b=1#c').value, 'www.example.com');
  assert.strictEqual(normalizeEntry('*.Example.COM.').value, '*.example.com');
  assert.strictEqual(normalizeEntry('0.0.0.0 ads.example.net').value, 'ads.example.net');
  assert.strictEqual(normalizeEntry('[x](https://foo.bar/baz)').value, 'foo.bar');
  assert.strictEqual(normalizeEntry('1.2.3.0/24').kind, 'cidr');
  assert.strictEqual(normalizeEntry('[2001:db8::1]:8080').value, '[2001:db8::1]:8080');
  assert.strictEqual(normalizeEntry('münchen.de').value, 'xn--mnchen-3ya.de');
  assert.strictEqual(normalizeEntry('example.com:8080').value, 'example.com:8080');
  assert.strictEqual(normalizeEntry('http://example.com:80/').value, 'example.com');
  assert.strictEqual(normalizeEntry('not a domain!!').ok, false);
  assert.strictEqual(normalizeEntry('# comment').ok, false);
  const batch = normalizeBatch('https://a.com/x, b.com; https://A.com');
  assert.deepStrictEqual(batch.filter((item) => item.ok).map((item) => item.value), ['a.com', 'b.com']);
});

test('API refuses unauthenticated access', async () => {
  const response = await call('/api/lists');
  assert.strictEqual(response.status, 401);
});

test('Host allowlist rejects attacker-selected authorities before API routing', async () => {
  // Fetch implementations may replace a supplied Host header with the URL
  // authority. Use a raw loopback request so the tested header reaches Node.
  const rawRequest = (pathname, options) => new Promise((resolve, reject) => {
    const request = http.request({
      host: '127.0.0.1', port: PORT, path: pathname,
      method: options.method || 'GET', headers: options.headers || {}
    }, (response) => {
      let body = '';
      response.setEncoding('utf8');
      response.on('data', (chunk) => { body += chunk; });
      response.on('end', () => {
        let payload = null;
        try { payload = JSON.parse(body); } catch (err) { /* non-JSON response */ }
        resolve({ status: response.statusCode, payload });
      });
    });
    request.once('error', reject);
    if (options.body !== undefined) request.write(options.body);
    request.end();
  });

  const rejected = await rawRequest('/api/lists', { headers: { Host: 'attacker.example' } });
  assert.strictEqual(rejected.status, 403);
  assert.strictEqual(rejected.payload.code, 'request_origin_rejected');
  assert.match(rejected.payload.error, /Host header is not allowed/);

  // An explicitly configured reverse-proxy origin and its Host authority are
  // accepted even though the panel itself remains on loopback HTTP.
  const proxiedPing = await rawRequest('/api/ping', { headers: { Host: 'panel.example.test' } });
  assert.strictEqual(proxiedPing.status, 200);
  const proxiedLogin = await rawRequest('/api/login', {
    method: 'POST',
    headers: {
      Host: 'panel.example.test',
      Origin: 'https://panel.example.test',
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ password: 'definitely-wrong' })
  });
  assert.strictEqual(proxiedLogin.status, 401);
  const wrongHost = await rawRequest('/api/login', {
    method: 'POST',
    headers: {
      Host: 'attacker.example',
      Origin: 'https://panel.example.test',
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ password: currentPassword })
  });
  assert.strictEqual(wrongHost.status, 403);
});

test('login rejects a wrong password and accepts the right one', async () => {
  for (const origin of [undefined, 'http://evil.example', 'https://127.0.0.1:' + PORT, 'null']) {
    const headers = { 'Content-Type': 'application/json' };
    if (origin !== undefined) headers.Origin = origin;
    const rejected = await fetch(BASE + '/api/login', {
      method: 'POST', headers, body: JSON.stringify({ password: currentPassword })
    });
    assert.strictEqual(rejected.status, 403, String(origin));
    const payload = await rejected.json();
    assert.strictEqual(payload.ok, false);
    assert.strictEqual((rejected.headers.getSetCookie ? rejected.headers.getSetCookie() : []).length, 0);
  }
  assert.strictEqual((await loginWith('nope')).status, 401);
  const ok = await loginWith(currentPassword);
  assert.strictEqual(ok.status, 200);
  assert.strictEqual(ok.data.ok, true);
  assert.strictEqual(ok.data.mustChangePassword, false);
  assert.ok(!JSON.stringify(ok.data).includes(ok.cookie));
  cookie = ok.cookie;
});

test('web filters and accounts CRUD work via SQLite and generate engine.config.json', async () => {
  const overview = await call('/api/overview');
  assert.strictEqual(overview.status, 200);
  assert.ok(overview.data.version === '4.0.0' || overview.data.version.startsWith('4.'));
  assert.ok(overview.data.counts.filters >= 1);
  assert.ok(overview.data.counts.accounts >= 1);

  const filterList = await call('/api/filters');
  assert.strictEqual(filterList.status, 200);
  assert.ok(Array.isArray(filterList.data.filters));

  const created = await call('/api/filters', {
    method: 'POST',
    body: {
      name: 'Strict Allow',
      mode: 'allow',
      lists: ['Allow.txt'],
      wildcards: ['*.corp.test'],
      blockedDomains: ['mail.corp.test'],
      blockedWildcards: ['*.chat.corp.test']
    }
  });
  assert.strictEqual(created.status, 200);
  assert.strictEqual(created.data.filter.mode, 'allow');
  assert.deepStrictEqual(created.data.filter.blockedDomains, ['mail.corp.test']);
  assert.deepStrictEqual(created.data.filter.blockedWildcards, ['*.chat.corp.test']);
  const filterId = created.data.filter.id;

  const engineCfgPath = path.join(WORK, 'engine.config.json');
  assert.ok(fs.existsSync(engineCfgPath), 'engine.config.json should be written to the data dir');
  const engineCfg = JSON.parse(fs.readFileSync(engineCfgPath, 'utf8'));
  const payloadFilter = engineCfg.webFilters.find((f) => f.id === filterId);
  assert.deepStrictEqual(payloadFilter.blockDomains, ['mail.corp.test']);
  assert.deepStrictEqual(payloadFilter.blockWildcards, ['*.chat.corp.test']);

  const updated = await call('/api/filters/' + filterId, {
    method: 'POST',
    body: { mode: 'block', domains: ['adserver.test'] }
  });
  assert.strictEqual(updated.status, 200);
  assert.strictEqual(updated.data.filter.mode, 'block');

  const routeCreated = await call('/api/filters', {
    method: 'POST',
    body: { name: 'USA Route', mode: 'route', domains: ['us-bank.test'], interfaceIndex: 12, outgoingIp: '10.8.0.2' }
  });
  assert.strictEqual(routeCreated.status, 200);
  assert.strictEqual(routeCreated.data.filter.mode, 'route');
  assert.strictEqual(routeCreated.data.filter.interfaceIndex, 12);
  assert.strictEqual(routeCreated.data.filter.outgoingIp, '10.8.0.2');

  const accList = await call('/api/accounts');
  assert.strictEqual(accList.status, 200);

  const accCreated = await call('/api/accounts', {
    method: 'POST',
    body: {
      username: 'QA User',
      password: 'secure-pass-42',
      ipLow: '192.168.50.10',
      ipHigh: '192.168.50.20',
      webFilterId: filterId,
      outgoingIp: '0.0.0.0',
      allowedPorts: [80, 443]
    }
  });
  assert.strictEqual(accCreated.status, 200);
  assert.strictEqual(accCreated.data.account.username, 'QA User');
  assert.strictEqual(accCreated.data.account.hasPassword, true);
  assert.strictEqual(accCreated.data.account.passwordHash, undefined);
  assert.deepStrictEqual(accCreated.data.account.allowedPorts, [80, 443]);
  assert.strictEqual(JSON.stringify(accCreated.data).includes('pbkdf2$'), false);

  const eng = await call('/api/engine');
  assert.strictEqual(eng.status, 200);
  assert.ok(eng.data.current.accounts.some((a) => a.username === 'QA User'));
  assert.deepStrictEqual(eng.data.current.accounts.find((a) => a.username === 'QA User').allowedPorts, [80, 443]);
  assert.deepStrictEqual(eng.data.current.accounts.find((a) => a.username === 'Default LAN').allowedPorts, [80, 443, 8080, 8443]);
  assert.ok(eng.data.current.webFilters.some((f) => f.name === 'Strict Allow'));
  assert.ok(fs.existsSync(eng.data.configPath));
  assert.strictEqual(eng.data.current.admin.token, undefined);
  assert.strictEqual(eng.data.current.accounts.some((a) => a.passwordHash), false);

  const settings = await call('/api/settings', {
    method: 'POST',
    body: { engineMaxConns: 4096, engineIdleSeconds: 600 }
  });
  assert.strictEqual(settings.status, 200);
  for (const body of [{ automation: null }, { automation: { watchdog: 'yes' } }]) {
    const invalid = await call('/api/settings', { method: 'POST', body });
    assert.strictEqual(invalid.status, 400);
    assert.strictEqual(invalid.data.ok, false);
  }

  const beforeListeners = JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  for (const body of [{ httpListen: ['127.0.0.1:18081'] }, { socksListen: { port: 1080 } }, { httpListen: null }]) {
    const invalid = await call('/api/engine', { method: 'POST', body });
    assert.strictEqual(invalid.status, 400, JSON.stringify(body));
    assert.strictEqual(invalid.data.ok, false);
  }
  const afterListeners = JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  assert.strictEqual(afterListeners.httpListen, beforeListeners.httpListen);
  assert.strictEqual(afterListeners.socksListen, beforeListeners.socksListen);
});

test('lists and entries are served from SQLite with pagination', async () => {
  const lists = await call('/api/lists');
  assert.strictEqual(lists.status, 200);
  const allow = lists.data.lists.find((list) => list.name === 'Allow');
  assert.ok(allow);
  assert.strictEqual(allow.entries, 4);

  const page = await call('/api/lists/' + encodeURIComponent('Allow') + '?limit=2&offset=0');
  assert.strictEqual(page.data.total, 4);
  assert.strictEqual(page.data.items.length, 2);
});

test('adapter preview and summary respond cleanly', async () => {
  const response = await call('/api/adapters/preview', {
    method: 'POST',
    body: { mapping: { filters: { Filter1: { adapter: 'Ethernet0', ip: '192.168.10.15' } } } }
  });
  assert.strictEqual(response.status, 200);
  assert.strictEqual(response.data.preview, true);
  assert.ok(Array.isArray(response.data.diff.changes));
});

test('mutations require a complete same origin and safe fetch metadata', async () => {
  for (const origin of ['http://evil.example', 'https://127.0.0.1:' + PORT, 'not-a-url']) {
    const response = await fetch(BASE + '/api/lists', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: origin },
      body: JSON.stringify({ name: 'evil' })
    });
    assert.strictEqual(response.status, 403);
  }
  const missing = await fetch(BASE + '/api/lists', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({ name: 'evil' })
  });
  assert.strictEqual(missing.status, 403);
  const crossSite = await call('/api/lists', {
    method: 'POST', headers: { 'Sec-Fetch-Site': 'cross-site' }, body: { name: 'evil' }
  });
  assert.strictEqual(crossSite.status, 403);
});

test('session survives a panel-only server restart', async () => {
  await stopPanel();
  await startPanel();
  const response = await call('/api/lists');
  assert.strictEqual(response.status, 200);
});

test('validation fails closed for unknown lists, empty policies, and malformed accounts', async () => {
  const engineConfigBefore = fs.readFileSync(path.join(WORK, 'engine.config.json'), 'utf8');
  const invalidFilters = [
    { name: 'Unknown List', mode: 'block', lists: ['Missing.txt'] },
    { name: 'Empty Allow', mode: 'allow', lists: [], domains: [], wildcards: [] },
    { name: 'Empty Route', mode: 'route', lists: [], domains: [], wildcards: [] },
    { name: 'Bad Egress', mode: 'block', outgoingIp: 'not-an-ip' },
    { name: 'Null Mode', mode: null, lists: [] }
  ];
  for (const body of invalidFilters) {
    const response = await call('/api/filters', { method: 'POST', body });
    assert.strictEqual(response.status, 400, JSON.stringify(body));
  }
  assert.strictEqual((await call('/api/lists', { method: 'POST', body: { name: 'Empty' } })).status, 200);
  assert.strictEqual((await call('/api/filters', {
    method: 'POST', body: { name: 'Allow Empty File', mode: 'allow', lists: ['Empty.txt'] }
  })).status, 400);

  const invalidAccounts = [
    { username: 'No Auth' },
    { username: 'Bad IP', password: 'password', ipLow: '999.1.2.3' },
    { username: 'Bad Port', password: 'password', allowedPorts: [true] },
    { username: 'Empty Port', password: 'password', allowedPorts: [] },
    { username: 'Bad Egress', password: 'password', outgoingIp: 'invalid' },
    { username: 'Bad Filter', password: 'password', webFilterId: 999999 },
    { username: 'Hash Injection', passwordHash: 'pbkdf2$not-allowed' },
    { username: 'Both Disabled', password: 'password', allowHttp: false, allowSocks: false },
    { username: 42, password: 'password' }
  ];
  for (const body of invalidAccounts) {
    const response = await call('/api/accounts', { method: 'POST', body });
    assert.strictEqual(response.status, 400, JSON.stringify(body));
    assert.strictEqual(response.data.ok, false);
  }
  assert.ok(!(await call('/api/accounts')).data.accounts.some((account) => account.username === 'Both Disabled'));
  for (const body of [{ values: [['nested.example']] }, { text: null }]) {
    const invalidEntries = await call('/api/lists/Allow/entries', { method: 'POST', body });
    assert.strictEqual(invalidEntries.status, 400);
    assert.strictEqual(invalidEntries.data.ok, false);
  }
  assert.strictEqual(fs.readFileSync(path.join(WORK, 'engine.config.json'), 'utf8'), engineConfigBefore);
  assert.strictEqual((await call('/api/adapters/preview', {
    method: 'POST', body: { mapping: { filters: { Filter999999: { ip: '192.0.2.10' } } } }
  })).status, 400);
});

test('list rename updates files and filter references transactionally', async () => {
  assert.strictEqual((await call('/api/lists', { method: 'POST', body: { name: 'Rename Me' } })).status, 200);
  const added = await call('/api/lists/Rename%20Me/entries', {
    method: 'POST', body: { values: ['rename.example'] }
  });
  assert.strictEqual(added.status, 200);
  assert.strictEqual(added.data.added, 1);
  const filter = await call('/api/filters', {
    method: 'POST', body: { name: 'Rename Filter', mode: 'block', lists: ['Rename Me.txt'] }
  });
  assert.strictEqual(filter.status, 200);

  fs.writeFileSync(path.join(SITES, 'Taken.txt'), 'taken.example;\r\n');
  assert.strictEqual((await call('/api/lists/Rename%20Me', {
    method: 'PUT', body: { name: 'Taken' }
  })).status, 409);
  fs.unlinkSync(path.join(SITES, 'Taken.txt'));

  const renamed = await call('/api/lists/Rename%20Me', {
    method: 'PUT', body: { name: 'Renamed List' }
  });
  assert.strictEqual(renamed.status, 200);
  assert.strictEqual(renamed.data.list.name, 'Renamed List');
  assert.strictEqual((await call('/api/lists/Rename%20Me')).status, 404);
  assert.strictEqual((await call('/api/lists/Renamed%20List')).status, 200);
  assert.ok(!fs.existsSync(path.join(SITES, 'Rename Me.txt')));
  assert.ok(fs.existsSync(path.join(SITES, 'Renamed List.txt')));
  const filters = await call('/api/filters');
  assert.deepStrictEqual(filters.data.filters.find((item) => item.id === filter.data.filter.id).lists, ['Renamed List.txt']);
});

test('operation failures use non-2xx statuses and PAC output uses the configured host', async () => {
  const start = await call('/api/start', { method: 'POST', body: {} });
  assert.strictEqual(start.status, 502);
  assert.strictEqual(start.data.ok, false);
  assert.match(start.data.error, /Engine binary not found/);

  const settings = await call('/api/settings', {
    method: 'POST', body: { pacProxyHost: '192.168.77.50' }
  });
  assert.strictEqual(settings.status, 200);
  assert.strictEqual((await call('/api/pac', { method: 'POST', body: {} })).status, 200);
  const pac = fs.readFileSync(path.join(SITES, 'proxy.pac'), 'utf8');
  const savedConfig = JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  assert.ok(pac.includes('PROXY 192.168.77.50:' + Number(savedConfig.httpListen.split(':').pop()) + '; DIRECT'));
  assert.ok(!pac.includes('PROXY 127.0.0.1'));
  assert.strictEqual((await call('/api/settings', {
    method: 'POST', body: { pacProxyHost: 'http://invalid.example' }
  })).status, 400);
});

test('import results count collapsed duplicates and invalid entries accurately', async () => {
  const before = await call('/api/lists');
  const previousEntries = before.data.lists.reduce((sum, list) => sum + list.entries, 0);
  fs.writeFileSync(path.join(SITES, 'ImportCounts.txt'), 'unique-import.example\r\nunique-import.example\r\nbad_host\r\n');
  const imported = await call('/api/import', { method: 'POST', body: {} });
  assert.strictEqual(imported.status, 200);
  assert.strictEqual(imported.data.ok, true);
  assert.strictEqual(imported.data.imported, 1);
  assert.strictEqual(imported.data.lists, 1);
  assert.strictEqual(imported.data.duplicates, previousEntries + 1);
  assert.strictEqual(imported.data.skipped, 1);
});

test('entry audits store normalized values without pasted URL credentials', async () => {
  const added = await call('/api/lists/Allow/entries', {
    method: 'POST',
    body: { values: ['https://audit-user:audit-password@audit.example/private?token=query-secret'] }
  });
  assert.strictEqual(added.status, 200);
  assert.deepStrictEqual(added.data.items, ['audit.example']);
  const audit = await call('/api/audit');
  assert.strictEqual(audit.status, 200);
  const entry = audit.data.audit.find((row) => row.action === 'entry.add' && row.target === 'Allow');
  assert.ok(entry);
  assert.strictEqual(entry.detail, 'audit.example');
  assert.ok(!JSON.stringify(audit.data).includes('audit-user'));
  assert.ok(!JSON.stringify(audit.data).includes('audit-password'));
  assert.ok(!JSON.stringify(audit.data).includes('query-secret'));
});

test('security DTOs expose opaque IDs and forced password change revokes other sessions', async () => {
  const secondLogin = await loginWith(currentPassword);
  assert.strictEqual(secondLogin.status, 200);
  const security = await call('/api/security');
  assert.strictEqual(security.status, 200);
  assert.ok(security.data.sessions.length >= 2);
  assert.ok(!JSON.stringify(security.data).includes(cookie));
  assert.ok(!JSON.stringify(security.data).includes('token_hash'));
  for (const session of security.data.sessions) assert.match(session.id, /^sess_[A-Za-z0-9_-]+$/);
  const other = security.data.sessions.find((session) => !session.current);
  assert.ok(other);
  assert.strictEqual((await call('/api/security/revoke', { method: 'POST', body: { id: other.id } })).status, 200);
  assert.strictEqual((await call('/api/ping', { sessionCookie: secondLogin.cookie })).data.signedIn, false);

  await stopPanel();
  const raw = JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  raw.forcePasswordChange = true;
  fs.writeFileSync(CONFIG, JSON.stringify(raw, null, 2));
  await startPanel();
  const forcedPing = await call('/api/ping');
  assert.strictEqual(forcedPing.status, 200);
  assert.strictEqual(forcedPing.data.mustChangePassword, true);
  const blocked = await call('/api/lists');
  assert.strictEqual(blocked.status, 403);
  assert.strictEqual(blocked.data.code, 'password_change_required');

  const forcedSecond = await loginWith(currentPassword);
  assert.strictEqual(forcedSecond.status, 200);
  assert.strictEqual(forcedSecond.data.mustChangePassword, true);
  const wrongCurrentPassword = await call('/api/settings/password', {
    method: 'POST', body: { currentPassword: 'wrong-password', newPassword: 'replacement-password-456' }
  });
  assert.strictEqual(wrongCurrentPassword.status, 401);
  assert.strictEqual(wrongCurrentPassword.data.code, 'invalid_current_password');
  assert.strictEqual((await call('/api/settings/password', {
    method: 'POST', body: { currentPassword, newPassword: 'short' }
  })).status, 400);
  const changed = await call('/api/settings/password', {
    method: 'POST', body: { currentPassword, newPassword: 'replacement-password-456' }
  });
  assert.strictEqual(changed.status, 200);
  assert.strictEqual(changed.data.mustChangePassword, false);
  currentPassword = 'replacement-password-456';
  assert.strictEqual((await call('/api/ping', { sessionCookie: forcedSecond.cookie })).data.signedIn, false);
  assert.strictEqual((await call('/api/lists', { sessionCookie: forcedSecond.cookie })).status, 401);
  assert.strictEqual((await call('/api/lists')).status, 200);
  assert.strictEqual((await call('/api/ping')).data.mustChangePassword, false);
});

test('DB backup restore is staged across restart and revokes restored sessions', async () => {
  const created = await call('/api/backups', { method: 'POST', body: {} });
  assert.strictEqual(created.status, 201);
  const dbBackup = created.data.backups.find((item) => item.target === 'atproxy.db');
  assert.ok(dbBackup);
  const account = await call('/api/accounts', {
    method: 'POST', body: { username: 'After Backup', password: 'temporary-password' }
  });
  assert.strictEqual(account.status, 200);
  const engineBefore = fs.readFileSync(path.join(WORK, 'engine.config.json'), 'utf8');
  assert.strictEqual((await call('/api/restore', { method: 'POST', body: { name: 'missing.bak' } })).status, 400);
  const staged = await call('/api/restore', { method: 'POST', body: { name: dbBackup.name } });
  assert.strictEqual(staged.status, 202);
  assert.strictEqual(staged.data.pendingRestart, true);
  assert.ok(fs.existsSync(path.join(DATA, 'pending-restore.json')));
  assert.ok((await call('/api/accounts')).data.accounts.some((item) => item.username === 'After Backup'));

  await stopPanel();
  await startPanel();
  assert.strictEqual((await call('/api/lists')).status, 401);
  assert.strictEqual(fs.readFileSync(path.join(WORK, 'engine.config.json'), 'utf8'), engineBefore);
  assert.ok(!fs.existsSync(path.join(DATA, 'pending-restore.json')));
  const login = await loginWith(currentPassword);
  assert.strictEqual(login.status, 200);
  cookie = login.cookie;
  assert.ok(!(await call('/api/accounts')).data.accounts.some((item) => item.username === 'After Backup'));
});

test('concurrent login failures lock the IP before queued KDF work and recover after expiry', async () => {
  const reset = await loginWith(currentPassword);
  assert.strictEqual(reset.status, 200);
  cookie = reset.cookie;
  await stopPanel();
  const raw = JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  raw.maxLoginFailures = 2;
  raw.lockoutMinutes = 0.05;
  fs.writeFileSync(CONFIG, JSON.stringify(raw, null, 2));
  await startPanel();
  const ready = await loginWith(currentPassword);
  assert.strictEqual(ready.status, 200);
  cookie = ready.cookie;

  const attempts = await Promise.all(Array.from({ length: 6 }, () => loginWith('definitely-wrong')));
  const statuses = attempts.map((attempt) => attempt.status);
  assert.ok(statuses.includes(401));
  assert.ok(statuses.includes(429));
  assert.ok(!statuses.includes(200));
  assert.strictEqual((await loginWith(currentPassword)).status, 429);
  const security = await call('/api/security');
  assert.ok(security.data.lockedUntil > Date.now());
  await new Promise((resolve) => setTimeout(resolve, Math.max(0, security.data.lockedUntil - Date.now()) + 150));
  const recovered = await loginWith(currentPassword);
  assert.strictEqual(recovered.status, 200);
  cookie = recovered.cookie;
  assert.strictEqual((await call('/api/security')).data.failures, 0);
});

test('multi-gateway CRUD, connectivity test, CIDR subnet accounts, filter blockLists, and live monitor quick-rules work end-to-end', async () => {
  // Start a tiny local SOCKS5 echo handshake server to test /api/gateways/:id/test offline
  const mockSocks = net.createServer((socket) => {
    socket.once('data', () => {
      socket.write(Buffer.from([0x05, 0x00]));
      socket.end();
    });
  });
  await new Promise((resolve) => mockSocks.listen(0, '127.0.0.1', resolve));
  const mockSocksPort = mockSocks.address().port;

  try {
    const gwCreated = await call('/api/gateways', {
      method: 'POST',
      body: {
        name: 'Branch SOCKS5 Gateway',
        type: 'socks5',
        upstreamAddr: '127.0.0.1:' + mockSocksPort,
        username: '',
        lists: ['Allow.txt'],
        domains: ['*.branch.example'],
        failoverDirect: true,
        priority: 10,
        setAsDefault: true
      }
    });
    assert.strictEqual(gwCreated.status, 200);
    assert.strictEqual(gwCreated.data.gateway.name, 'Branch SOCKS5 Gateway');
    assert.strictEqual(gwCreated.data.defaultGatewayId, gwCreated.data.gateway.id);
    const gwId = gwCreated.data.gateway.id;

    const gwTest = await call('/api/gateways/' + gwId + '/test', { method: 'POST', body: {} });
    assert.strictEqual(gwTest.status, 200);
    assert.strictEqual(gwTest.data.ok, true);

    // Filter combining Allow.txt + Block.txt + gatewayId
    const filterRes = await call('/api/filters', {
      method: 'POST',
      body: {
        name: 'Hybrid Allow+Block Filter',
        mode: 'allow',
        lists: ['Allow.txt'],
        blockedLists: ['Block.txt'],
        gatewayId: gwId
      }
    });
    assert.strictEqual(filterRes.status, 200);
    assert.deepStrictEqual(filterRes.data.filter.blockedLists, ['Block.txt']);
    assert.strictEqual(filterRes.data.filter.gatewayId, gwId);

    // Passwordless CIDR + Subnet Mask + Single IP account
    const cidrAcc = await call('/api/accounts', {
      method: 'POST',
      body: {
        username: 'Multi-Subnet LAN',
        networks: ['10.0.0.0/8', '192.168.20.0/255.255.255.0', '127.0.0.1'],
        webFilterId: filterRes.data.filter.id,
        gatewayId: gwId
      }
    });
    assert.strictEqual(cidrAcc.status, 200);
    assert.deepStrictEqual(cidrAcc.data.account.networks, ['10.0.0.0/8', '192.168.20.0/24', '127.0.0.1']);

    // Reject overly broad public CIDR on passwordless account
    const badCidr = await call('/api/accounts', {
      method: 'POST',
      body: { username: 'Open Internet Bug', networks: ['8.0.0.0/8'] }
    });
    assert.strictEqual(badCidr.status, 400);

    // Verify engine.config.json contains gateways, defaultGatewayId, blockLists, and networks without any JSON nulls
    const rawEngineCfg = fs.readFileSync(path.join(WORK, 'engine.config.json'), 'utf8');
    assert.ok(!rawEngineCfg.includes(': null'));
    const engineCfg = JSON.parse(rawEngineCfg);
    assert.strictEqual(engineCfg.defaultGatewayId, gwId);
    assert.ok(engineCfg.gateways.some((g) => g.id === gwId && g.type === 'socks5'));
    assert.deepStrictEqual(
      engineCfg.webFilters.find((f) => f.id === filterRes.data.filter.id).blockLists,
      ['Block.txt']
    );
    assert.deepStrictEqual(
      engineCfg.accounts.find((a) => a.id === cidrAcc.data.account.id).networks,
      ['10.0.0.0/8', '192.168.20.0/24', '127.0.0.1']
    );

    // Quick-rule Allow & Block from Live Monitor
    const quickAllow = await call('/api/monitor/quick-rule', {
      method: 'POST',
      body: { action: 'allow', host: 'portal.corp.example:443', filterName: 'Hybrid Allow+Block Filter' }
    });
    assert.strictEqual(quickAllow.status, 200);
    assert.strictEqual(quickAllow.data.rule, 'portal.corp.example');

    const quickBlock = await call('/api/monitor/quick-rule', {
      method: 'POST',
      body: { action: 'block', host: 'https://malware.bad.example/path' }
    });
    assert.strictEqual(quickBlock.status, 200);
    assert.strictEqual(quickBlock.data.rule, 'malware.bad.example');

    const quickCache = await call('/api/monitor/quick-rule', {
      method: 'POST',
      body: { action: 'cache', host: 'cdn.assets.example:443', filterName: 'Hybrid Allow+Block Filter' }
    });
    assert.strictEqual(quickCache.status, 200);
    assert.strictEqual(quickCache.data.action, 'cache');

    const clearMon = await call('/api/monitor/clear', { method: 'POST', body: {} });
    assert.strictEqual(clearMon.status, 200);

    // Deleting gateway cleans up defaultGatewayId and filter/account references
    const delGw = await call('/api/gateways/' + gwId, { method: 'DELETE' });
    assert.strictEqual(delGw.status, 200);
    assert.strictEqual(delGw.data.defaultGatewayId, 0);
  } finally {
    await new Promise((resolve) => mockSocks.close(resolve));
  }
});

// A blocked activity row only carries the account's filter display name, which is
// a comma-joined list once a client is governed by several filters. Quick rules
// must therefore name a filter instead of silently writing to the global list.
test('quick rules target the chosen filter and report linked block lists', async () => {
  const list = await call('/api/lists', { method: 'POST', body: { name: 'QA Quick Block List' } });
  assert.strictEqual(list.status, 200, JSON.stringify(list.data));
  const seeded = await call('/api/lists/' + encodeURIComponent('QA Quick Block List') + '/entries', {
    method: 'POST',
    body: { values: ['linked.pick.test'] }
  });
  assert.strictEqual(seeded.status, 200, JSON.stringify(seeded.data));

  const first = await call('/api/filters', {
    method: 'POST',
    body: { name: 'QA Quick Pick A', mode: 'allow', domains: ['a.pick.test'] }
  });
  assert.strictEqual(first.status, 200, JSON.stringify(first.data));
  const second = await call('/api/filters', {
    method: 'POST',
    body: { name: 'QA Quick Pick B', mode: 'allow', domains: ['b.pick.test'], blockedLists: ['QA Quick Block List.txt'] }
  });
  assert.strictEqual(second.status, 200, JSON.stringify(second.data));

  // Two allow filters and no named target: refuse rather than report a global action.
  const ambiguous = await call('/api/monitor/quick-rule', { method: 'POST', body: { action: 'allow', host: 'picked.test' } });
  assert.strictEqual(ambiguous.status, 400, JSON.stringify(ambiguous.data));
  assert.strictEqual(ambiguous.data.code, 'filter_required');
  assert.match(String(ambiguous.data.error), /choose the web filter/i);

  const chosen = await call('/api/monitor/quick-rule', {
    method: 'POST',
    body: { action: 'allow', host: 'picked.test', filterId: second.data.filter.id }
  });
  assert.strictEqual(chosen.status, 200, JSON.stringify(chosen.data));
  assert.match(String(chosen.data.summary), /QA Quick Pick B/);

  const after = (await call('/api/filters')).data.filters;
  assert.deepStrictEqual(
    after.find((item) => item.id === second.data.filter.id).domains.slice().sort(),
    ['b.pick.test', 'picked.test']
  );
  assert.deepStrictEqual(after.find((item) => item.id === first.data.filter.id).domains, ['a.pick.test']);

  // The linked block list still denies the host, so the summary has to say so.
  const linked = await call('/api/monitor/quick-rule', {
    method: 'POST',
    body: { action: 'allow', host: 'linked.pick.test', filterId: second.data.filter.id }
  });
  assert.strictEqual(linked.status, 200, JSON.stringify(linked.data));
  assert.match(String(linked.data.summary), /still listed in the linked block list/i);
  assert.match(String(linked.data.summary), /QA Quick Block List/);

  // No target on a block still means the global list, and the summary is explicit.
  const globalBlock = await call('/api/monitor/quick-rule', { method: 'POST', body: { action: 'block', host: 'global.pick.test' } });
  assert.strictEqual(globalBlock.status, 200, JSON.stringify(globalBlock.data));
  assert.match(String(globalBlock.data.summary), /global block list/i);
  // The entry only matters when the engine config enforces the list globally.
  const enginePayload = await engineConfigFile();
  assert.ok(enginePayload.globalBlockList.includes('Block.txt'), 'the Block list must stay the enforced global block list');
  assert.ok(enginePayload.lists['Block.txt'].includes('global.pick.test'));

  assert.strictEqual((await call('/api/filters/' + first.data.filter.id, { method: 'DELETE' })).status, 200);
  assert.strictEqual((await call('/api/filters/' + second.data.filter.id, { method: 'DELETE' })).status, 200);
  const listDelete = await call('/api/lists/' + encodeURIComponent('QA Quick Block List'), { method: 'DELETE' });
  assert.strictEqual(listDelete.status, 200, JSON.stringify(listDelete.data));
});

// ---------------------------------------------------------------------------
// Backend contract tests: egress settings round-trip, absent-vs-empty updates,
// pool CRUD, non-silent deletions, and pre-commit engine payload validation.
// ---------------------------------------------------------------------------

async function engineConfigFile() {
  const eng = await call('/api/engine');
  assert.strictEqual(eng.status, 200);
  return JSON.parse(fs.readFileSync(eng.data.configPath, 'utf8'));
}

test('route filter round-trips mode, interface index, gateway, cache timer and autoLease into the engine payload', async () => {
  const gateway = await call('/api/gateways', {
    method: 'POST',
    body: { name: 'QA Route Gateway', type: 'direct', bindIp: '10.8.0.2' }
  });
  assert.strictEqual(gateway.status, 200, JSON.stringify(gateway.data));
  const gatewayId = gateway.data.gateway.id;

  const pool = await call('/api/pools', {
    method: 'POST',
    body: { name: 'QA Round Trip Pool', strategy: 'round-robin', enabled: true, members: [{ interfaceIndex: 11, bindIP: '', weight: 3 }] }
  });
  assert.strictEqual(pool.status, 200, JSON.stringify(pool.data));
  assert.strictEqual(pool.data.pool.strategy, 'round-robin');
  assert.strictEqual(typeof pool.data.pool.members[0].interfaceName, 'string');
  assert.deepStrictEqual(pool.data.pool.members.map(({ interfaceName, ...member }) => member), [{ interfaceIndex: 11, bindIP: '', weight: 3 }]);

  const created = await call('/api/filters', {
    method: 'POST',
    body: {
      name: 'QA Route Filter',
      mode: 'route',
      domains: ['route-only.test'],
      blockedDomains: ['route-blocked.test'],
      blockedWildcards: ['*.route-blocked.test'],
      cacheDomains: ['route-cache.test'],
      cacheWildcards: ['*.route-cache.test'],
      cacheTtl: 300,
      cacheSessionTTL: 1800,
      autoLease: false,
      interfaceIndex: 11,
      gatewayId,
      egressPoolId: pool.data.pool.id
    }
  });
  assert.strictEqual(created.status, 200, JSON.stringify(created.data));
  const filter = created.data.filter;
  assert.strictEqual(filter.mode, 'route');
  assert.strictEqual(filter.interfaceIndex, 11);
  assert.strictEqual(filter.gatewayId, gatewayId);
  assert.strictEqual(filter.cacheTTL, 300);
  assert.strictEqual(filter.cacheSessionTTL, 1800);
  assert.strictEqual(filter.autoLease, false);
  assert.strictEqual(filter.egressPoolId, pool.data.pool.id);
  assert.deepStrictEqual(filter.blockedDomains, ['route-blocked.test']);
  assert.deepStrictEqual(filter.blockedWildcards, ['*.route-blocked.test']);
  assert.deepStrictEqual(filter.cacheDomains, ['route-cache.test']);
  assert.deepStrictEqual(filter.cacheWildcards, ['*.route-cache.test']);

  const readBack = await call('/api/filters');
  assert.deepStrictEqual(readBack.data.filters.find((item) => item.id === filter.id), filter);

  const account = await call('/api/accounts', {
    method: 'POST',
    body: { username: 'QA Route User', password: 'route-pass-123', webFilterId: filter.id, egressPoolId: pool.data.pool.id }
  });
  assert.strictEqual(account.status, 200, JSON.stringify(account.data));
  assert.strictEqual(account.data.account.egressPoolId, pool.data.pool.id);

  const payload = await engineConfigFile();
  const payloadFilter = payload.webFilters.find((item) => item.id === filter.id);
  assert.strictEqual(payloadFilter.mode, 'route');
  assert.strictEqual(payloadFilter.interfaceIndex, 11);
  assert.strictEqual(payloadFilter.gatewayId, gatewayId);
  assert.strictEqual(payloadFilter.cacheTTL, 300);
  assert.strictEqual(payloadFilter.cacheSessionTTL, 1800);
  assert.strictEqual(payloadFilter.autoLease, false);
  assert.strictEqual(payloadFilter.egressPoolId, pool.data.pool.id);
  assert.deepStrictEqual(payloadFilter.blockDomains, ['route-blocked.test']);
  assert.deepStrictEqual(payloadFilter.blockWildcards, ['*.route-blocked.test']);
  assert.deepStrictEqual(payloadFilter.cacheDomains, ['route-cache.test']);
  assert.deepStrictEqual(payloadFilter.cacheWildcards, ['*.route-cache.test']);
  const payloadAccount = payload.accounts.find((item) => item.id === account.data.account.id);
  assert.strictEqual(payloadAccount.egressPoolId, pool.data.pool.id);
  for (const key of ['id', 'username', 'passwordHash', 'enabled', 'webFilterId']) {
    assert.ok(Object.prototype.hasOwnProperty.call(payloadAccount, key), 'engine account missing ' + key);
  }

  const overview = await call('/api/overview');
  assert.strictEqual(overview.status, 200);
  assert.deepStrictEqual(overview.data.filters.find((item) => item.id === filter.id), filter, 'overview must return the full filter record');
  const overviewAccount = overview.data.accounts.find((item) => item.id === account.data.account.id);
  assert.strictEqual(overviewAccount.egressPoolId, pool.data.pool.id);
  assert.strictEqual(overviewAccount.webFilterId, filter.id);
  assert.strictEqual(overviewAccount.enabled, true);
  assert.deepStrictEqual(overviewAccount.networks, []);
  assert.ok(overview.data.counts.pools >= 1);
  assert.ok(Array.isArray(overview.data.pools));
  assert.strictEqual(overview.data.accounts.some((item) => JSON.stringify(item).includes('pbkdf2$')), false);

  assert.strictEqual((await call('/api/accounts/' + account.data.account.id, { method: 'DELETE' })).status, 200);
  assert.strictEqual((await call('/api/filters/' + filter.id, { method: 'DELETE' })).status, 200);
  assert.strictEqual((await call('/api/pools/' + pool.data.pool.id, { method: 'DELETE' })).status, 200);
  assert.strictEqual((await call('/api/gateways/' + gatewayId, { method: 'DELETE' })).status, 200);
});

test('omitted fields never overwrite stored values while submitted empty values clear them', async () => {
  const gateway = await call('/api/gateways', {
    method: 'POST',
    body: { name: 'QA Keep Gateway', type: 'direct', interfaceIndex: 9 }
  });
  assert.strictEqual(gateway.status, 200, JSON.stringify(gateway.data));
  const created = await call('/api/filters', {
    method: 'POST',
    body: {
      name: 'QA Retention Filter',
      mode: 'route',
      domains: ['keep.test'],
      blockedDomains: ['blocked.keep.test'],
      cacheTtl: 420,
      cacheSessionTTL: 1500,
      autoLease: false,
      interfaceIndex: 14,
      gatewayId: gateway.data.gateway.id,
      outgoingIp: '10.8.0.3'
    }
  });
  assert.strictEqual(created.status, 200, JSON.stringify(created.data));
  const id = created.data.filter.id;

  const renamed = await call('/api/filters/' + id, { method: 'PUT', body: { name: 'QA Retention Filter 2' } });
  assert.strictEqual(renamed.status, 200, JSON.stringify(renamed.data));
  assert.strictEqual(renamed.data.filter.mode, 'route');
  assert.strictEqual(renamed.data.filter.interfaceIndex, 14);
  assert.strictEqual(renamed.data.filter.gatewayId, gateway.data.gateway.id);
  assert.strictEqual(renamed.data.filter.cacheTTL, 420, 'cacheTtl must survive a save that omits it');
  assert.strictEqual(renamed.data.filter.cacheSessionTTL, 1500);
  assert.strictEqual(renamed.data.filter.autoLease, false);
  assert.strictEqual(renamed.data.filter.outgoingIp, '10.8.0.3');
  assert.deepStrictEqual(renamed.data.filter.blockedDomains, ['blocked.keep.test']);
  assert.deepStrictEqual(renamed.data.filter.domains, ['keep.test']);

  const sessionOnly = await call('/api/filters/' + id, { method: 'PUT', body: { cacheSessionTTL: 60 } });
  assert.strictEqual(sessionOnly.status, 200, JSON.stringify(sessionOnly.data));
  assert.strictEqual(sessionOnly.data.filter.cacheSessionTTL, 60);
  assert.strictEqual(sessionOnly.data.filter.cacheTTL, 420, 'cacheTtl is independent of cacheSessionTTL');

  const cleared = await call('/api/filters/' + id, {
    method: 'PUT',
    body: { gatewayId: '', interfaceIndex: 0, outgoingIp: '0.0.0.0', blockedDomains: [] }
  });
  assert.strictEqual(cleared.status, 200, JSON.stringify(cleared.data));
  assert.strictEqual(cleared.data.filter.gatewayId, 0);
  assert.strictEqual(cleared.data.filter.interfaceIndex, 0);
  assert.strictEqual(cleared.data.filter.outgoingIp, '0.0.0.0');
  assert.deepStrictEqual(cleared.data.filter.blockedDomains, []);
  assert.strictEqual(cleared.data.filter.cacheTTL, 420);

  const badIndex = await call('/api/filters/' + id, { method: 'PUT', body: { interfaceIndex: 'not-a-number' } });
  assert.strictEqual(badIndex.status, 400, JSON.stringify(badIndex.data));
  const unchanged = await call('/api/filters');
  assert.strictEqual(unchanged.data.filters.find((item) => item.id === id).interfaceIndex, 0);

  const account = await call('/api/accounts', {
    method: 'POST',
    body: {
      username: 'QA Retention User',
      password: 'retain-pass-123',
      networks: ['10.44.0.0/24'],
      webFilterIds: [id],
      outgoingIp: '10.8.0.4',
      gatewayId: gateway.data.gateway.id
    }
  });
  assert.strictEqual(account.status, 200, JSON.stringify(account.data));
  assert.deepStrictEqual(account.data.account.webFilterIds, [id]);
  const touched = await call('/api/accounts/' + account.data.account.id, { method: 'PUT', body: { username: 'QA Retention User 2' } });
  assert.strictEqual(touched.status, 200, JSON.stringify(touched.data));
  assert.deepStrictEqual(touched.data.account.webFilterIds, [id], 'omitted webFilterIds must be preserved');
  assert.deepStrictEqual(touched.data.account.networks, ['10.44.0.0/24'], 'omitted networks must be preserved');
  assert.strictEqual(touched.data.account.gatewayId, gateway.data.gateway.id);
  assert.strictEqual(touched.data.account.outgoingIp, '10.8.0.4');
  const unassigned = await call('/api/accounts/' + account.data.account.id, { method: 'PUT', body: { webFilterIds: [] } });
  assert.strictEqual(unassigned.status, 200, JSON.stringify(unassigned.data));
  assert.deepStrictEqual(unassigned.data.account.webFilterIds, []);

  assert.strictEqual((await call('/api/accounts/' + account.data.account.id, { method: 'DELETE' })).status, 200);
  assert.strictEqual((await call('/api/filters/' + id, { method: 'DELETE' })).status, 200);
  assert.strictEqual((await call('/api/gateways/' + gateway.data.gateway.id, { method: 'DELETE' })).status, 200);
});

test('quick rule cannot persist an allow filter with an empty allow list', async () => {
  const created = await call('/api/filters', {
    method: 'POST',
    body: { name: 'QA Quick Rule Filter', mode: 'allow', domains: ['solo.test'] }
  });
  assert.strictEqual(created.status, 200, JSON.stringify(created.data));
  const id = created.data.filter.id;

  const blocked = await call('/api/monitor/quick-rule', {
    method: 'POST',
    body: { action: 'block', host: 'solo.test', filterId: id }
  });
  assert.strictEqual(blocked.status, 400, JSON.stringify(blocked.data));
  assert.match(String(blocked.data.error), /at least one list, domain, or wildcard/i);

  const after = await call('/api/filters');
  const filter = after.data.filters.find((item) => item.id === id);
  assert.deepStrictEqual(filter.domains, ['solo.test'], 'the refused quick rule must not have mutated the filter');
  assert.deepStrictEqual(filter.blockedDomains, []);

  const route = await call('/api/filters', {
    method: 'POST',
    body: { name: 'QA Quick Route Filter', mode: 'route', domains: ['solo.route.test'] }
  });
  assert.strictEqual(route.status, 200, JSON.stringify(route.data));
  const routeBlock = await call('/api/monitor/quick-rule', {
    method: 'POST',
    body: { action: 'block', host: 'solo.route.test', filterId: route.data.filter.id }
  });
  assert.strictEqual(routeBlock.status, 400, JSON.stringify(routeBlock.data));

  const routeAllow = await call('/api/monitor/quick-rule', {
    method: 'POST',
    body: { action: 'allow', host: 'added.route.test', filterId: route.data.filter.id }
  });
  assert.strictEqual(routeAllow.status, 200, JSON.stringify(routeAllow.data));
  const routeAfter = (await call('/api/filters')).data.filters.find((item) => item.id === route.data.filter.id);
  assert.deepStrictEqual(routeAfter.domains.slice().sort(), ['added.route.test', 'solo.route.test']);

  assert.strictEqual((await call('/api/filters/' + id, { method: 'DELETE' })).status, 200);
  assert.strictEqual((await call('/api/filters/' + route.data.filter.id, { method: 'DELETE' })).status, 200);
});

test('deleting a filter or pool leaves no dangling reference', async () => {
  const pool = await call('/api/pools', {
    method: 'POST',
    body: { name: 'QA Dangling Pool', strategy: 'sticky', members: [{ interfaceIndex: 7, bindIP: '', weight: 1 }] }
  });
  assert.strictEqual(pool.status, 200, JSON.stringify(pool.data));
  const filter = await call('/api/filters', {
    method: 'POST',
    body: { name: 'QA Dangling Filter', mode: 'block', domains: ['dangling.test'], egressPoolId: pool.data.pool.id }
  });
  assert.strictEqual(filter.status, 200, JSON.stringify(filter.data));
  const account = await call('/api/accounts', {
    method: 'POST',
    body: { username: 'QA Dangling User', password: 'dangling-pass-1', webFilterIds: [filter.data.filter.id], egressPoolId: pool.data.pool.id }
  });
  assert.strictEqual(account.status, 200, JSON.stringify(account.data));

  const removedFilter = await call('/api/filters/' + filter.data.filter.id, { method: 'DELETE' });
  assert.strictEqual(removedFilter.status, 200, JSON.stringify(removedFilter.data));
  assert.strictEqual(removedFilter.data.removed, true);
  assert.deepStrictEqual(removedFilter.data.unassignedAccounts, [{ id: account.data.account.id, username: 'QA Dangling User' }]);

  const detached = (await call('/api/accounts')).data.accounts.find((item) => item.id === account.data.account.id);
  assert.ok(detached, 'the account must still exist after its filter is deleted');
  assert.strictEqual(detached.webFilterId, 0);
  assert.deepStrictEqual(detached.webFilterIds, []);
  assert.strictEqual(detached.egressPoolId, pool.data.pool.id);

  const resaved = await call('/api/accounts/' + account.data.account.id, { method: 'PUT', body: { username: 'QA Dangling User 2' } });
  assert.strictEqual(resaved.status, 200, JSON.stringify(resaved.data));

  const removedPool = await call('/api/pools/' + pool.data.pool.id, { method: 'DELETE' });
  assert.strictEqual(removedPool.status, 200, JSON.stringify(removedPool.data));
  assert.strictEqual(removedPool.data.removed, true);
  assert.deepStrictEqual(removedPool.data.detachedAccounts, [{ id: account.data.account.id, username: 'QA Dangling User 2' }]);
  assert.strictEqual((await call('/api/accounts')).data.accounts.find((item) => item.id === account.data.account.id).egressPoolId, 0);
  assert.strictEqual((await call('/api/filters')).data.filters.every((item) => item.egressPoolId !== pool.data.pool.id), true);
  const payload = await engineConfigFile();
  assert.strictEqual(payload.egressPools.some((item) => item.id === pool.data.pool.id), false);
  assert.strictEqual(payload.accounts.find((item) => item.id === account.data.account.id).egressPoolId, undefined);

  assert.strictEqual((await call('/api/accounts/' + account.data.account.id, { method: 'DELETE' })).status, 200);
});

test('an invalid engine payload rolls the database write back', async () => {
  const list = await call('/api/lists', { method: 'POST', body: { name: 'QA Gate List' } });
  assert.strictEqual(list.status, 200, JSON.stringify(list.data));
  const added = await call('/api/lists/' + encodeURIComponent('QA Gate List') + '/entries', {
    method: 'POST',
    body: { values: ['gate-only.test'] }
  });
  assert.strictEqual(added.status, 200, JSON.stringify(added.data));
  assert.strictEqual(added.data.added, 1);
  const filter = await call('/api/filters', {
    method: 'POST',
    body: { name: 'QA Empty Gate Filter', mode: 'allow', lists: ['QA Gate List.txt'] }
  });
  assert.strictEqual(filter.status, 200, JSON.stringify(filter.data));

  const removed = await call('/api/lists/' + encodeURIComponent('QA Gate List') + '/entries', {
    method: 'DELETE',
    body: { values: ['gate-only.test'] }
  });
  assert.strictEqual(removed.status, 409, JSON.stringify(removed.data));
  assert.strictEqual(removed.data.code, 'invalid_engine_payload');
  const page = await call('/api/lists/' + encodeURIComponent('QA Gate List'));
  assert.strictEqual(page.data.total, 1, 'the rolled-back entry must still exist');
  const payload = await engineConfigFile();
  assert.deepStrictEqual(payload.lists['QA Gate List.txt'], ['gate-only.test']);

  const badPool = await call('/api/filters/' + filter.data.filter.id, { method: 'PUT', body: { egressPoolId: 999999 } });
  assert.strictEqual(badPool.status, 400, JSON.stringify(badPool.data));
  assert.strictEqual((await call('/api/filters')).data.filters.find((item) => item.id === filter.data.filter.id).egressPoolId, 0);

  assert.strictEqual((await call('/api/filters/' + filter.data.filter.id, { method: 'DELETE' })).status, 200);
  const listDelete = await call('/api/lists/' + encodeURIComponent('QA Gate List'), { method: 'DELETE' });
  assert.strictEqual(listDelete.status, 200, JSON.stringify(listDelete.data));
});

test('egress pool CRUD, routeManagement setting and generated config keys', async () => {
  const pools = await call('/api/pools');
  assert.strictEqual(pools.status, 200);
  assert.ok(Array.isArray(pools.data.pools));
  assert.strictEqual(pools.data.routeManagement, 'auto');

  const badStrategy = await call('/api/pools', { method: 'POST', body: { name: 'QA Bad Pool', strategy: 'random', members: [{ interfaceIndex: 1 }] } });
  assert.strictEqual(badStrategy.status, 400, JSON.stringify(badStrategy.data));
  const noMembers = await call('/api/pools', { method: 'POST', body: { name: 'QA Bad Pool', strategy: 'sticky', members: [] } });
  assert.strictEqual(noMembers.status, 400, JSON.stringify(noMembers.data));
  const noBinding = await call('/api/pools', {
    method: 'POST',
    body: { name: 'QA Bad Pool', strategy: 'sticky', members: [{ interfaceIndex: 0, bindIP: '', weight: 1 }] }
  });
  assert.strictEqual(noBinding.status, 400, JSON.stringify(noBinding.data));
  const duplicated = await call('/api/pools', {
    method: 'POST',
    body: { name: 'QA Bad Pool', strategy: 'sticky', members: [{ interfaceIndex: 4, weight: 1 }, { interfaceIndex: 4, weight: 2 }] }
  });
  assert.strictEqual(duplicated.status, 400, JSON.stringify(duplicated.data));
  assert.match(String(duplicated.data.error), /duplicates interface index/i);
  const badWeight = await call('/api/pools', { method: 'POST', body: { name: 'QA Bad Pool', strategy: 'sticky', members: [{ interfaceIndex: 4 }] } });
  assert.strictEqual(badWeight.status, 400, JSON.stringify(badWeight.data));
  assert.strictEqual((await call('/api/pools')).data.pools.filter((item) => item.name === 'QA Bad Pool').length, 0);

  const created = await call('/api/pools', {
    method: 'POST',
    body: {
      name: 'QA VPN Pool',
      strategy: 'round-robin',
      enabled: true,
      members: [
        { interfaceIndex: 11, bindIP: '10.8.0.2', weight: 2 },
        { interfaceIndex: 0, bindIP: '10.9.0.2', weight: 1 }
      ]
    }
  });
  assert.strictEqual(created.status, 200, JSON.stringify(created.data));
  const poolId = created.data.pool.id;
  assert.strictEqual(created.data.pool.name, 'QA VPN Pool');
  assert.strictEqual(created.data.pool.enabled, true);
  assert.strictEqual(typeof created.data.pool.members[0].interfaceName, 'string');
  assert.deepStrictEqual(created.data.pool.members.map(({ interfaceName, ...member }) => member), [
    { interfaceIndex: 11, bindIP: '10.8.0.2', weight: 2 },
    { interfaceIndex: 0, bindIP: '10.9.0.2', weight: 1 }
  ]);
  assert.ok(Number.isInteger(poolId) && poolId > 0);

  const clash = await call('/api/pools', { method: 'POST', body: { name: 'QA VPN Pool', strategy: 'sticky', members: [{ interfaceIndex: 1 }] } });
  assert.strictEqual(clash.status, 400, JSON.stringify(clash.data));

  const listed = await call('/api/pools');
  const roundTripped = listed.data.pools.find((item) => item.id === poolId);
  assert.deepStrictEqual(roundTripped.members.map((member) => member.interfaceIndex), [11, 0]);
  assert.strictEqual(typeof roundTripped.members[0].adapterName, 'string');
  assert.ok(Array.isArray(listed.data.warnings));
  assert.deepStrictEqual(listed.data.usage[poolId], { filters: [], accounts: [] });

  const updated = await call('/api/pools/' + poolId, { method: 'PUT', body: { enabled: false, members: [{ interfaceIndex: 12, weight: 5 }] } });
  assert.strictEqual(updated.status, 200, JSON.stringify(updated.data));
  assert.strictEqual(updated.data.pool.enabled, false);
  assert.strictEqual(updated.data.pool.strategy, 'round-robin', 'omitted strategy keeps the stored value');
  assert.deepStrictEqual(updated.data.pool.members.map(({ interfaceName, ...member }) => member), [{ interfaceIndex: 12, bindIP: '', weight: 5 }]);

  const filter = await call('/api/filters', {
    method: 'POST',
    body: { name: 'QA Pool Filter', mode: 'block', domains: ['pool-member.test'], egressPoolId: poolId }
  });
  assert.strictEqual(filter.status, 200, JSON.stringify(filter.data));
  const account = await call('/api/accounts', {
    method: 'POST',
    body: { username: 'QA Pool User', password: 'pool-pass-123', egressPoolId: poolId }
  });
  assert.strictEqual(account.status, 200, JSON.stringify(account.data));
  const usage = (await call('/api/pools')).data.usage[poolId];
  assert.deepStrictEqual(usage.filters, [{ id: filter.data.filter.id, name: 'QA Pool Filter' }]);
  assert.deepStrictEqual(usage.accounts, [{ id: account.data.account.id, username: 'QA Pool User' }]);

  const routeMode = await call('/api/engine', { method: 'POST', body: { routeManagement: 'auto' } });
  assert.strictEqual(routeMode.status, 200, JSON.stringify(routeMode.data));
  assert.strictEqual(routeMode.data.routeManagement, 'auto');
  const badRoute = await call('/api/engine', { method: 'POST', body: { routeManagement: 'sometimes' } });
  assert.strictEqual(badRoute.status, 400, JSON.stringify(badRoute.data));
  const emptyListeners = await call('/api/engine', { method: 'POST', body: { routeManagement: 'auto', httpEnabled: false, socksEnabled: false } });
  assert.strictEqual(emptyListeners.status, 400, JSON.stringify(emptyListeners.data));
  assert.match(String(emptyListeners.data.error), /at least one proxy listener/i);
  const settingsWrite = await call('/api/settings', { method: 'POST', body: { routeManagement: 'auto' } });
  assert.strictEqual(settingsWrite.status, 200, JSON.stringify(settingsWrite.data));
  assert.strictEqual(settingsWrite.data.routeManagement, 'auto');
  assert.strictEqual((await call('/api/settings', { method: 'POST', body: { routeManagement: 'nope' } })).status, 400);

  const settings = await call('/api/settings');
  assert.strictEqual(settings.status, 200);
  assert.strictEqual(settings.data.routeManagement, 'auto');
  assert.strictEqual(settings.data.engine.routeManagement, 'auto');
  assert.strictEqual(settings.data.pools.some((item) => item.id === poolId), true);
  const overview = await call('/api/overview');
  assert.strictEqual(overview.data.routeManagement, 'auto');
  assert.strictEqual(overview.data.counts.pools, listed.data.pools.length);

  const payload = await engineConfigFile();
  assert.strictEqual(payload.routeManagement, 'auto');
  assert.ok(Array.isArray(payload.egressPools));
  assert.deepStrictEqual(payload.egressPools.find((item) => item.id === poolId), {
    id: poolId,
    name: 'QA VPN Pool',
    strategy: 'round-robin',
    enabled: false,
    members: [{ interfaceIndex: 12, bindIP: '', weight: 5 }]
  });
  assert.strictEqual(payload.webFilters.find((item) => item.id === filter.data.filter.id).egressPoolId, poolId);
  assert.strictEqual(payload.accounts.find((item) => item.id === account.data.account.id).egressPoolId, poolId);

  const backOff = await call('/api/engine', { method: 'POST', body: { routeManagement: 'off' } });
  assert.strictEqual(backOff.status, 200, JSON.stringify(backOff.data));
  assert.strictEqual((await engineConfigFile()).routeManagement, 'auto');

  assert.strictEqual((await call('/api/filters/' + filter.data.filter.id, { method: 'DELETE' })).status, 200);
  assert.strictEqual((await call('/api/accounts/' + account.data.account.id, { method: 'DELETE' })).status, 200);
  const deleted = await call('/api/pools/' + poolId, { method: 'DELETE' });
  assert.strictEqual(deleted.status, 200, JSON.stringify(deleted.data));
  assert.strictEqual((await call('/api/pools/' + poolId, { method: 'DELETE' })).status, 404);
  assert.strictEqual((await call('/api/pools')).data.pools.some((item) => item.id === poolId), false);
});
