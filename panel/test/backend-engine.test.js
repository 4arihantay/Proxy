'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { EventEmitter } = require('events');
const store = require('../lib/db');
const { createController, localDayKey, ENGINE_DRAIN_GRACE_MS, ENGINE_DRAIN_MARGIN_MS } = require('../lib/engine');

function fixture(t, overrides) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atproxy-engine-'));
  const binary = path.join(dir, 'test-engine.exe');
  const engineConfigPath = path.join(dir, 'engine.config.json');
  fs.writeFileSync(binary, 'test binary placeholder');
  store.open(path.join(dir, 'data'));
  t.after(() => {
    try { store.handle().close(); } catch (err) { /* already closed */ }
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const state = {
    pid: null,
    healthPid: undefined,
    nextPid: 1000,
    keepAfterShutdown: false,
    reloadResult: { ok: true, version: 1, accounts: 0, filters: 0 },
    reloadError: null,
    statusCounters: {},
    spawned: [],
    requests: [],
    commands: [],
    lookupError: null,
    shutdownPolls: 0,
    exitAfterShutdownPolls: 0
  };
  const config = Object.assign({
    engineBin: binary,
    engineConfigPath,
    adminToken: 'test-admin-token',
    adminListen: '127.0.0.1:18080',
    httpListen: '127.0.0.1:18081',
    socksListen: '127.0.0.1:11081',
    restartTimeoutMs: 300,
    defaultOutgoingIP: '0.0.0.0'
  }, overrides || {});
  const adminRequest = async (method, pathname) => {
    state.requests.push({ method, pathname });
    if (pathname === '/admin/health' || pathname === '/admin/status') {
      const info = { ok: true, pid: state.healthPid === undefined ? state.pid : state.healthPid, version: 1 };
      if (pathname === '/admin/status') Object.assign(info, state.statusCounters);
      return info;
    }
    if (pathname === '/admin/reload') {
      if (state.reloadError) throw state.reloadError;
      return state.reloadResult;
    }
    if (pathname === '/admin/shutdown') {
      if (!state.keepAfterShutdown) state.pid = null;
      return { ok: true };
    }
    throw new Error('Unexpected admin path ' + pathname);
  };
  const processLookup = async (requestedBinary) => {
    assert.equal(requestedBinary, binary);
    if (state.lookupError) throw state.lookupError;
    state.shutdownPolls += 1;
    if (state.exitAfterShutdownPolls && state.shutdownPolls >= state.exitAfterShutdownPolls) state.pid = null;
    const rows = state.pid ? [{ pid: state.pid, ExecutablePath: binary }] : [];
    rows.push({ pid: 9999, ExecutablePath: path.join(dir, 'unrelated-engine.exe') });
    return rows;
  };
  const spawnProcess = (_binary, args, options) => {
    const child = new EventEmitter();
    child.pid = ++state.nextPid;
    child.unref = () => {};
    state.pid = child.pid;
    state.spawned.push({ child, args, options });
    queueMicrotask(() => child.emit('spawn'));
    return child;
  };
  const runCmd = async (command, args) => {
    state.commands.push({ command, args });
    return state.commandResult || { ok: true, stdout: '', stderr: '' };
  };
  const controller = createController({ store, config, adminRequest, processLookup, spawnProcess, runCmd, installDir: dir, shutdownGraceMs: 25, shutdownPollMs: 5 });
  return { dir, binary, engineConfigPath, state, config, controller };
}

test('dashboard counters roll over at midnight and follow engine restarts', async (t) => {
  const context = fixture(t);
  context.state.pid = 111;
  context.state.statusCounters = { httpEnabled: true, totalConnections: 1425, blockedRequests: 7, bytesIn: 4096, bytesOut: 2048 };
  const now = new Date();
  const yesterday = new Date(now.getTime() - 86400000);

  // Yesterday's baseline is stale: the tiles restart at zero and the baseline
  // is re-persisted for today instead of subtracting the older window.
  store.settingSet('counterWindow', {
    date: localDayKey(yesterday),
    startedAt: yesterday.toISOString(),
    totalConnections: 100,
    blockedRequests: 1,
    bytesIn: 10,
    bytesOut: 20
  });
  const rollover = await context.controller.getEngineStatus();
  assert.equal(rollover.totalConnections, 0);
  assert.equal(rollover.blockedRequests, 0);
  assert.equal(rollover.bytesIn, 0);
  assert.equal(rollover.bytesOut, 0);
  assert.equal(rollover.counterWindow.date, localDayKey(now));
  const baseline = store.settingGet('counterWindow', null);
  assert.equal(baseline.date, localDayKey(now));
  assert.equal(baseline.totalConnections, 1425);
  assert.equal(baseline.bytesIn, 4096);

  // Same-day polls subtract that baseline and do not re-anchor it.
  context.state.statusCounters = { httpEnabled: true, totalConnections: 1500, blockedRequests: 9, bytesIn: 8192, bytesOut: 4096 };
  const sameDay = await context.controller.getEngineStatus();
  assert.equal(sameDay.totalConnections, 75);
  assert.equal(sameDay.blockedRequests, 2);
  assert.equal(sameDay.bytesIn, 4096);
  assert.equal(sameDay.bytesOut, 2048);
  assert.equal(store.settingGet('counterWindow', null).totalConnections, 1425);

  // Totals below the baseline mean the engine restarted mid-day: start over.
  context.state.statusCounters = { httpEnabled: true, totalConnections: 3, blockedRequests: 0, bytesIn: 64, bytesOut: 32 };
  const restarted = await context.controller.getEngineStatus();
  assert.equal(restarted.totalConnections, 0);
  assert.equal(restarted.bytesIn, 0);
  assert.equal(store.settingGet('counterWindow', null).totalConnections, 3);
});

test('concurrent starts are serialized and do not spawn a second engine', async (t) => {
  const { controller, state, binary } = fixture(t);
  const results = await Promise.all([controller.startEngine('first'), controller.startEngine('second')]);
  assert.equal(results.every((result) => result.ok), true);
  assert.equal(state.spawned.length, 1);
  assert.equal(state.spawned[0].child.pid, results[0].pids[0]);
  assert.equal(state.spawned[0].args[0], '-config');
  assert.equal(state.spawned[0].options.windowsHide, true);
  assert.ok(controller.engineBinaryPath().startsWith(binary));
  assert.equal(state.requests.filter((request) => request.pathname === '/admin/reload').length, 1);
});

test('already-running starts require authenticated matching health/PID verification', async (t) => {
  const context = fixture(t);
  context.state.pid = 111;
  const verified = await context.controller.startEngine();
  assert.equal(verified.ok, true);
  assert.equal(verified.verified, true);
  assert.deepEqual(verified.pids, [111]);
  assert.equal(context.state.spawned.length, 0);

  context.state.healthPid = 222;
  const mismatch = await context.controller.startEngine();
  assert.equal(mismatch.ok, false);
  assert.match(mismatch.error, /health\/PID verification/);
  assert.deepEqual(mismatch.pids, [111]);
});

test('process discovery accepts PowerShell ProcessId property casing', async (t) => {
  const context = fixture(t);
  const controller = require('../lib/engine').createController({
    store,
    config: context.config,
    installDir: context.dir,
    processLookup: async () => [
      { ProcessId: 111, ExecutablePath: context.binary },
      { ProcessId: 9999, ExecutablePath: path.join(context.dir, 'unrelated-engine.exe') }
    ]
  });
  assert.deepEqual(await controller.findEnginePids(), [111]);
});

test('spawn errors become operation failures instead of escaping the lifecycle API', async (t) => {
  const context = fixture(t);
  const controller = require('../lib/engine').createController({
    store,
    config: context.config,
    installDir: context.dir,
    processLookup: async () => [{ pid: 9999, ExecutablePath: path.join(context.dir, 'other.exe') }],
    adminRequest: async () => ({ ok: true }),
    spawnProcess: () => {
      const child = new EventEmitter();
      child.pid = 1234;
      child.unref = () => {};
      queueMicrotask(() => child.emit('error', new Error('spawn denied')));
      return child;
    }
  });
  const result = await controller.startEngine();
  assert.equal(result.ok, false);
  assert.match(result.error, /spawn denied/);
  assert.equal(store.settingGet('desiredRunning', false), false);
});

test('failed stop propagates and restart never falls back to image-name killing', async (t) => {
  const context = fixture(t);
  context.state.pid = 111;
  context.state.keepAfterShutdown = true;
  context.state.commandResult = { ok: false, stdout: '', stderr: 'access denied' };
  const result = await context.controller.restartEngine();
  assert.equal(result.ok, false);
  assert.match(result.error, /failed.*stop|stop.*failed/i);
  assert.equal(context.state.spawned.length, 0);
  assert.deepEqual(context.state.commands, [{ command: 'taskkill.exe', args: ['/F', '/PID', '111'] }]);
  assert.ok(!context.state.commands.some((command) => command.args.includes('/IM')));
});

test('engine reload restart_required fails frozen without restarting or killing', async (t) => {
  const context = fixture(t);
  context.state.pid = 111;
  context.state.reloadResult = { ok: true, code: 'restart_required' };
  const result = await context.controller.reloadEngine();
  assert.equal(result.ok, false);
  assert.equal(result.code, 'restart_required');
  assert.equal(result.reloaded, false);
  assert.equal(result.restarted, undefined);
  assert.deepEqual(result.pids, [111]);
  assert.equal(context.state.pid, 111);
  assert.equal(context.state.spawned.length, 0);
  assert.equal(context.state.commands.length, 0);
  assert.ok(!context.state.requests.some((request) => request.pathname === '/admin/shutdown'));
  assert.equal(store.settingGet('pendingRestart', false), true);
});

test('HTTP 409 restart_required also fails frozen without an implicit restart', async (t) => {
  const context = fixture(t);
  context.state.pid = 111;
  const err = new Error('listener changed');
  err.statusCode = 409;
  err.code = 'restart_required';
  context.state.reloadError = err;
  const result = await context.controller.reloadEngine();
  assert.equal(result.ok, false);
  assert.equal(result.code, 'restart_required');
  assert.equal(result.restarted, undefined);
  assert.equal(context.state.spawned.length, 0);
  assert.equal(context.state.commands.length, 0);
  assert.equal(context.state.pid, 111);
});

test('non-409 hot-reload failures keep the running engine intact until explicit restart', async (t) => {
  const context = fixture(t);
  context.state.pid = 111;
  const err = new Error('admin unavailable');
  err.statusCode = 503;
  context.state.reloadError = err;
  const result = await context.controller.reloadEngine();
  assert.equal(result.ok, false);
  assert.equal(result.code, undefined);
  assert.equal(result.reloaded, false);
  assert.match(result.error, /hot-reload failed: admin unavailable/);
  assert.equal(context.state.pid, 111);
  assert.equal(context.state.spawned.length, 0);
  assert.equal(context.state.commands.length, 0);
  assert.ok(!context.state.requests.some((request) => request.pathname === '/admin/shutdown'));
});

test('default engine snapshot validation fails closed without native validation', (t) => {
  const { controller, engineConfigPath, binary } = fixture(t);
  assert.throws(() => controller.validateEngineConfig(null, engineConfigPath), /Invalid engine configuration snapshot/);
  assert.throws(() => controller.validateEngineConfig({}, ''), /snapshot path is unavailable/);
  assert.throws(() => controller.validateEngineConfig({}, engineConfigPath), /Invalid engine configuration payload structure/);
  const valid = controller.buildEnginePayload();
  fs.writeFileSync(engineConfigPath, JSON.stringify(valid));
  fs.unlinkSync(binary);
  assert.throws(() => controller.validateEngineConfig(valid, engineConfigPath), /validation is unavailable/);
});

test('native engine check mode rejects a snapshot that passes only the panel shape check', { skip: !fs.existsSync(path.resolve(__dirname, '..', '..', 'atproxy-engine.exe')) }, (t) => {
  const nativeBinary = path.resolve(__dirname, '..', '..', 'atproxy-engine.exe');
  const { controller, engineConfigPath } = fixture(t, { engineBin: nativeBinary });
  controller.writeEngineConfig();
  const valid = JSON.parse(fs.readFileSync(engineConfigPath, 'utf8'));
  assert.equal(controller.validateEngineConfig(valid, engineConfigPath), undefined);

  const unexpected = Object.assign({}, valid, { unexpectedNativeField: true });
  fs.writeFileSync(engineConfigPath, JSON.stringify(unexpected));
  assert.throws(() => controller.validateEngineConfig(unexpected, engineConfigPath), /failed native validation/);
});

test('shutdown polls beyond the configured drain grace before PID-specific cleanup', async (t) => {
  assert.ok(ENGINE_DRAIN_GRACE_MS >= 5000);
  assert.ok(ENGINE_DRAIN_GRACE_MS + ENGINE_DRAIN_MARGIN_MS > 6100);
  const context = fixture(t);
  context.state.pid = 111;
  context.state.keepAfterShutdown = true;
  context.state.exitAfterShutdownPolls = 3;
  const result = await context.controller.stopEngine();
  assert.equal(result.ok, true);
  assert.ok(context.state.shutdownPolls >= 3);
  assert.equal(context.state.commands.length, 0);
  assert.ok(context.state.requests.some((request) => request.pathname === '/admin/shutdown'));
});

test('process enumeration failure fails closed for stop and status', async (t) => {
  const context = fixture(t);
  context.state.lookupError = new Error('CIM unavailable');
  const stopped = await context.controller.stopEngine();
  assert.equal(stopped.ok, false);
  assert.match(stopped.error, /CIM unavailable/);
  const status = await context.controller.getEngineStatus();
  assert.equal(status.running, false);
  assert.equal(status.verified, false);
  assert.match(status.error, /CIM unavailable/);
  assert.equal(context.state.commands.length, 0);
});

test('a spawned engine that fails health verification is PID-cleaned without shutting down a mismatched admin process', async (t) => {
  const context = fixture(t);
  context.state.healthPid = 777;
  const result = await context.controller.startEngine();
  const spawnedPid = context.state.spawned[0].child.pid;
  assert.equal(result.ok, false);
  assert.match(result.error, /health\/PID verification/);
  assert.deepEqual(result.pids, [spawnedPid]);
  assert.ok(!context.state.requests.some((request) => request.pathname === '/admin/shutdown'));
  assert.deepEqual(context.state.commands, [{ command: 'taskkill.exe', args: ['/F', '/PID', String(spawnedPid)] }]);
  assert.ok(result.log.some((line) => /Skipped admin shutdown/.test(line)));
});

test('restored engine config is not overwritten before explicit restart', async (t) => {
  const context = fixture(t);
  const restored = JSON.stringify({ admin: { token: 'restored-token', listen: '127.0.0.1:18080' } });
  fs.writeFileSync(context.engineConfigPath, restored);
  store.settingSet('engineConfigRestorePending', true);
  store.settingSet('pendingRestart', true);
  const blocked = await context.controller.reloadEngine();
  assert.equal(blocked.ok, false);
  assert.equal(blocked.code, 'restart_required');
  assert.equal(fs.readFileSync(context.engineConfigPath, 'utf8'), restored);

  const started = await context.controller.startEngine('restored configuration');
  assert.equal(started.ok, true);
  assert.equal(fs.readFileSync(context.engineConfigPath, 'utf8'), restored);
  assert.equal(store.settingGet('engineConfigRestorePending', false), false);
  assert.equal(store.settingGet('engineAdminToken', ''), 'restored-token');
});

test('engine payload validation fails closed for empty allow lists and unrestricted accounts', (t) => {
  const context = fixture(t);
  const list = store.listCreate('Empty', 'Empty.txt');
  store.webFilterCreate({ name: 'Allow Empty', mode: 'allow', lists: [list.file] });
  assert.throws(() => context.controller.buildEnginePayload(), /empty list/i);

  store.webFilterDelete(store.webFiltersAll()[0].id);
  store.accountCreate({ username: 'unrestricted', passwordHash: '' });
  assert.throws(() => context.controller.buildEnginePayload(), /password or an explicit IP restriction/);

  store.handle().prepare('UPDATE accounts SET password_hash = ? WHERE username = ?')
    .run('pbkdf2$sha256$1$bad$bad', 'unrestricted');
  assert.throws(() => context.controller.buildEnginePayload(), /invalid password hash/);
});

test('engine payload omits unrestricted ports and preserves restricted arrays exactly', (t) => {
  const { controller } = fixture(t);
  const passwordHash = controller.hashAccountPassword('engine-password');
  store.accountCreate({ username: 'unrestricted', passwordHash, allowedPorts: [] });
  store.accountCreate({ username: 'common', passwordHash, allowedPorts: [80, 443, 8080, 8443] });
  store.accountCreate({ username: 'restricted', passwordHash, allowedPorts: [443, 80] });

  const payload = controller.buildEnginePayload();
  const unrestricted = payload.accounts.find((account) => account.username === 'unrestricted');
  const common = payload.accounts.find((account) => account.username === 'common');
  const restricted = payload.accounts.find((account) => account.username === 'restricted');
  assert.ok(!Object.prototype.hasOwnProperty.call(unrestricted, 'allowedPorts'));
  assert.deepEqual(common.allowedPorts, [80, 443, 8080, 8443]);
  assert.deepEqual(restricted.allowedPorts, [443, 80]);
  assert.ok(!JSON.stringify(payload.accounts.find((account) => account.username === 'unrestricted')).includes('allowedPorts'));

  const publicPayload = controller.publicEnginePayload();
  assert.ok(!Object.prototype.hasOwnProperty.call(publicPayload.accounts.find((account) => account.username === 'unrestricted'), 'allowedPorts'));
  assert.deepEqual(publicPayload.accounts.find((account) => account.username === 'restricted').allowedPorts, [443, 80]);
  assert.ok(!JSON.stringify(publicPayload).includes(passwordHash));
});

test('unrestricted account updates preflight without accepting explicit empty ports', (t) => {
  const { controller } = fixture(t);
  const existing = store.accountCreate({
    username: 'unrestricted', passwordHash: controller.hashAccountPassword('engine-password'), allowedPorts: []
  });
  assert.equal(controller.validateAccountCandidate({ username: 'unrestricted' }, existing), null);
  assert.match(controller.validateAccountCandidate({ allowedPorts: [] }, existing), /at least one allowed port/i);
});

test('engine payload validation rejects corrupt stored filter modes', (t) => {
  const context = fixture(t);
  store.webFilterCreate({ name: 'Corrupt', mode: 'allow', lists: [] });
  store.handle().prepare('UPDATE web_filters SET mode = ? WHERE id = 1').run('permit');
  assert.throws(() => context.controller.buildEnginePayload(), (err) => err.code === 'invalid_stored_mode');
});

test('route-only filter payload selects egress and still rejects empty route lists', (t) => {
  const context = fixture(t);
  store.webFilterCreate({ name: 'USA Route', mode: 'route', domains: ['us-bank.com'], interfaceIndex: 12, outgoingIp: '10.8.0.2' });
  const payload = context.controller.buildEnginePayload();
  const filter = payload.webFilters.find((f) => f.name === 'USA Route');
  assert.equal(filter.mode, 'route');
  assert.equal(filter.interfaceIndex, 12);
  assert.equal(filter.outgoingIP, '10.8.0.2');
  assert.deepEqual(filter.domains, ['us-bank.com']);

  const empty = store.listCreate('EmptyRoute', 'EmptyRoute.txt');
  store.webFilterCreate({ name: 'Route Empty', mode: 'route', lists: [empty.file] });
  assert.throws(() => context.controller.buildEnginePayload(), /empty list/i);
});

test('account candidate preflight preserves restrictions and rejects disabled protocols', (t) => {
  const { controller } = fixture(t);
  const existing = store.accountCreate({
    username: 'restricted', passwordHash: '', ipLow: '192.0.2.10', ipHigh: '192.0.2.10',
    allowHttp: false, allowSocks: true
  });
  assert.equal(controller.validateAccountCandidate({ username: 'restricted' }, existing), null);
  assert.match(controller.validateAccountCandidate({
    username: 'disabled', passwordHash: '', ipLow: '192.0.2.11', ipHigh: '192.0.2.11',
    allowHttp: false, allowSocks: false
  }, null), /no enabled proxy protocol/);
});
